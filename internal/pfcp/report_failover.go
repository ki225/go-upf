package pfcp

import (
	"net"
	"slices"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/pkg/factory"
)

func (d *Dispatcher) sendSessionReport(req *message.SessionReportRequest, sess *Session, addr net.Addr) error {
	bound := &sessionReportRequest{SessionReportRequest: req, session: sess, controlVersion: sess.controlVersion}
	if peer, ok := addr.(*net.UDPAddr); ok && d.node.smfSetReportFailover && sess.association.smfSet != "" && !sess.closing {
		bound.visited = map[string]bool{peer.IP.String(): true}
		if primary, ok := sess.association.peerAddr.(*net.UDPAddr); ok {
			bound.visited[primary.IP.String()] = true
		}
	}
	return d.transport.sendReqTo(bound, addr)
}

func (d *Dispatcher) reportSession(req *sessionReportRequest) *Session {
	if req.visited == nil {
		return nil
	}
	current, err := d.node.Session(req.session.LocalID)
	if err != nil || current != req.session || current.controlVersion != req.controlVersion || current.closing {
		return nil
	}
	return current
}

// Each destination gets a new PFCP transaction. Retransmissions within that
// transaction preserve the original request, including the Report and URR sequence.
func (d *Dispatcher) retrySessionReportAtAlternate(req *sessionReportRequest, preferred []net.IP) {
	sess := d.reportSession(req)
	if sess == nil || sess.controlAddress == nil {
		return
	}
	peer := d.selectReportPeer(sess.association.smfSet, req.visited, preferred)
	if peer == nil {
		return
	}

	old := req.OldCPFSEID
	if old == nil {
		old = sess.controlFSEID
	}
	if old == nil {
		ip := sess.controlAddress.IP
		var v6 net.IP
		if ip.To4() == nil {
			v6 = ip
		}
		old = ie.NewFSEID(sess.RemoteID, ip.To4(), v6)
	}
	base := *req.SessionReportRequest
	header := *base.Header
	header.SEID = 0
	header.Payload = nil
	base.Header = &header
	base.OldCPFSEID = old
	base.SetLength()
	next := *req
	next.SessionReportRequest = &base
	req.visited[peer.IP.String()] = true
	if err := d.transport.sendReqTo(&next, peer); err != nil {
		sess.log.Warnf("send PFCP Report to alternate SMF %s: %v", peer, err)
	}
}

func (d *Dispatcher) selectReportPeer(set string, visited map[string]bool, preferred []net.IP) *net.UDPAddr {
	var ids []string
	for id, assoc := range d.node.associations {
		if assoc.smfSet == set {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	var fallback *net.UDPAddr
	for _, id := range ids {
		peer, ok := d.node.associations[id].peerAddr.(*net.UDPAddr)
		if !ok || visited[peer.IP.String()] {
			continue
		}
		target := &net.UDPAddr{IP: peer.IP, Port: factory.UpfPfcpDefaultPort, Zone: peer.Zone}
		for _, ip := range preferred {
			if ip.Equal(peer.IP) {
				return target
			}
		}
		if fallback == nil {
			fallback = target
		}
	}
	return fallback
}

func (d *Dispatcher) handleFailoverReportResponse(
	req *sessionReportRequest, rsp *message.SessionReportResponse, addr net.Addr,
) {
	sess := d.reportSession(req)
	if sess == nil || rsp.Cause == nil {
		return
	}
	cause, err := rsp.Cause.Cause()
	if err != nil {
		return
	}
	unknown := cause == ie.CauseSessionContextNotFound || cause == ie.CauseNoEstablishedPFCPAssociation ||
		cause == ie.CauseSystemFailure
	if rsp.SEID() != sess.LocalID && (rsp.SEID() != 0 || !unknown) {
		return
	}
	if cause != ie.CauseRequestAccepted {
		var preferred []net.IP
		switch cause {
		case ie.CauseRedirectionRequested:
			if rsp.AlternativeSMFIPAddress != nil {
				if target, err := rsp.AlternativeSMFIPAddress.AlternativeSMFIPAddress(); err == nil {
					preferred = []net.IP{target.IPv4Address, target.IPv6Address}
				}
			}
		case ie.CauseSessionContextNotFound, ie.CauseNoEstablishedPFCPAssociation, ie.CauseSystemFailure:
		default:
			return
		}
		// One SMF lacking a context does not establish that the SMF Set has
		// lost the session. Keep it while looking for an eligible alternate.
		d.retrySessionReportAtAlternate(req, preferred)
		return
	}
	if rsp.CPFSEID == nil {
		return
	}
	// A peer may move control in its accepted Report Response. A paired
	// SMF can also move it via Modification first, in which case this
	// transaction's older controlVersion makes its response a no-op.
	for _, assoc := range d.node.associations {
		if assoc.smfSet != sess.association.smfSet || !assoc.matchesPeer(addr) {
			continue
		}
		peer := addr.(*net.UDPAddr)
		address, seid, valid := parseControlFSEID(rsp.CPFSEID, peer)
		if !valid || controlFSEIDInUse(d.node, sess, assoc, address, seid) {
			return
		}
		sess.applySessionControl(sessionControl{association: assoc, address: address, seid: seid, fseid: rsp.CPFSEID})
		d.node.publishEESIdentity(sess)
		return
	}
}

func controlFSEIDInUse(node *LocalNode, sess *Session, assoc *PFCPAssociation, address *net.UDPAddr, seid uint64) bool {
	for localSEID := range assoc.sessionIDs {
		current, err := node.Session(localSEID)
		if err == nil && current != sess && current.RemoteID == seid && current.matchesControlAddress(address) {
			return true
		}
	}
	return false
}
