package pfcp

import (
	"net"
	"net/netip"
	"slices"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/pkg/factory"
)

type reportAttempt uint8

const (
	reportSent reportAttempt = 1 << iota
	reportRedirectHop
)

func (d *Dispatcher) sendSessionReport(req *message.SessionReportRequest, sess *Session, addr net.Addr) error {
	bound := &sessionReportRequest{SessionReportRequest: req, session: sess, controlVersion: sess.controlVersion}
	if peer, ok := addr.(*net.UDPAddr); ok && d.node.smfSetReportFailover && sess.association.smfSet != "" && !sess.closing {
		bound.attempts = map[netip.Addr]reportAttempt{peer.AddrPort().Addr().Unmap(): reportSent}
		if current, _ := d.node.Association(sess.association.PeerNodeID); current != sess.association && d.node.monitorsSMF(sess.association) {
			d.retrySessionReportAtAlternate(bound)
			return nil
		}
	}
	return d.transport.sendReqTo(bound, addr)
}

func (d *Dispatcher) reportSession(req *sessionReportRequest) *Session {
	if req.attempts == nil {
		return nil
	}
	current, err := d.node.Session(req.session.LocalID)
	if err != nil || current != req.session || current.closing {
		return nil
	}
	return current
}

// A Usage Report can outlive the PFCP transaction it was sent in. Once another
// request has moved control, send the outstanding usage directly to the current
// controller using its CP SEID and the original Usage Report IEs.
func (d *Dispatcher) retryUsageReportAtCurrentController(req *sessionReportRequest) bool {
	sess := d.reportSession(req)
	if sess == nil || sess.controlVersion == req.controlVersion || len(req.UsageReport) == 0 {
		return false
	}
	peer := sess.controlAddress
	if peer == nil || req.attempts[peer.AddrPort().Addr().Unmap()]&reportSent != 0 {
		return false
	}
	// TS 29.244 R17 §7.2.2.4.1: Address the new request to the current controller's SEID.
	d.sendSessionReportRetry(req, sess, peer, sess.RemoteID, nil)
	return true
}

func (d *Dispatcher) retrySessionReportAtAlternate(req *sessionReportRequest) {
	sess := d.reportSession(req)
	if sess == nil || sess.controlVersion != req.controlVersion || sess.controlAddress == nil {
		return
	}
	if peer := d.selectReportPeer(sess.association, req.attempts); peer != nil {
		d.sendReroutedSessionReport(req, sess, peer)
	}
}

func (d *Dispatcher) redirectSessionReport(req *sessionReportRequest, sess *Session, addr net.Addr, field *ie.IE) {
	if field == nil || sess.controlAddress == nil {
		return
	}
	source, ok := addr.(*net.UDPAddr)
	if !ok || source == nil {
		return
	}
	// TS 29.244 R17 §5.22.3 item 5 and Table 7.5.9.1-1: Follow the endpoint indicated in the redirect response.
	redirect, err := field.AlternativeSMFIPAddress()
	if err != nil {
		return
	}
	addresses := [2]net.IP{redirect.IPv4Address, redirect.IPv6Address}
	if source.IP.To4() == nil {
		addresses[0], addresses[1] = addresses[1], addresses[0]
	}
	// An explicit redirect can retry a destination that previously timed out.
	// Tracking the redirect chain separately prevents A -> B -> A loops.
	req.attempts[source.AddrPort().Addr().Unmap()] |= reportRedirectHop
	for _, ip := range addresses {
		target, ok := netip.AddrFromSlice(ip)
		target = target.Unmap()
		if !ok || target.IsUnspecified() || target.IsMulticast() || ip.Equal(net.IPv4bcast) ||
			(target.Is6() && d.node.pfcpIPv4Only) {
			continue
		}
		if target.Is6() && target.IsLinkLocalUnicast() {
			if source.Zone == "" {
				continue
			}
			target = target.WithZone(source.Zone)
		}
		if req.attempts[target]&reportRedirectHop != 0 {
			continue
		}
		peer := net.UDPAddrFromAddrPort(netip.AddrPortFrom(target, factory.UpfPfcpDefaultPort))
		if assoc := d.node.sessionAssociationAt(peer); assoc == nil || assoc.smfSet != sess.association.smfSet {
			continue
		}
		req.attempts[target] |= reportRedirectHop
		d.sendReroutedSessionReport(req, sess, peer)
		return
	}
}

func (d *Dispatcher) sendReroutedSessionReport(req *sessionReportRequest, sess *Session, peer *net.UDPAddr) {
	// TS 29.244 R17 §5.22.3 items 5–6 and Table 7.5.8.1-1: Use header SEID zero with the previous controller's F-SEID.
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
	d.sendSessionReportRetry(req, sess, peer, 0, old)
}

// Keep the original report payload and UR-SEQN while giving the new
// destination its own PFCP transaction and header.
func (d *Dispatcher) sendSessionReportRetry(
	req *sessionReportRequest, sess *Session, peer *net.UDPAddr, seid uint64, oldCPFSEID *ie.IE,
) {
	// TS 29.244 R17 §6.4: A new endpoint requires a new transaction because a retransmission keeps the original endpoint.
	// TS 29.244 R17 §5.2.2.3.1: Keep the UR-SEQN assigned to each Usage Report when it was generated.
	base := *req.SessionReportRequest
	header := *base.Header
	header.SEID = seid
	header.Payload = nil
	base.Header = &header
	base.OldCPFSEID = oldCPFSEID
	base.SetLength()
	next := *req
	next.SessionReportRequest = &base
	next.controlVersion = sess.controlVersion
	req.attempts[peer.AddrPort().Addr().Unmap()] |= reportSent
	if err := d.transport.sendReqTo(&next, peer); err != nil {
		sess.log.Warnf("retry PFCP Report at SMF %s: %v", peer, err)
	}
}

func (d *Dispatcher) selectReportPeer(owner *PFCPAssociation, attempts map[netip.Addr]reportAttempt) *net.UDPAddr {
	// TS 29.244 R17 §5.22.3 item 6: Try eligible advertised PPE=1 endpoints before PPE=0 endpoints.
	var preferred, advertised *net.UDPAddr
	for _, alternative := range owner.reportAlternatives {
		ip := alternative.address
		if d.node.pfcpIPv4Only && ip.Is6() {
			continue
		}
		target := &net.UDPAddr{IP: ip.AsSlice(), Port: factory.UpfPfcpDefaultPort}
		if ip.Is6() && ip.IsLinkLocalUnicast() {
			peer, ok := owner.peerAddr.(*net.UDPAddr)
			if !ok || peer.Zone == "" {
				continue
			}
			target.Zone = peer.Zone
		}
		if attempts[target.AddrPort().Addr().Unmap()]&reportSent != 0 {
			continue
		}
		if assoc := d.node.sessionAssociationAt(target); assoc == nil || assoc.smfSet != owner.smfSet {
			continue
		}
		if alternative.preferred && preferred == nil {
			preferred = target
		}
		if !alternative.preferred && advertised == nil {
			advertised = target
		}
	}
	if preferred != nil {
		return preferred
	}
	if advertised != nil {
		return advertised
	}

	var ids []string
	for id, assoc := range d.node.associations {
		if assoc != owner && assoc.smfSet == owner.smfSet {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		peer, ok := d.node.associations[id].peerAddr.(*net.UDPAddr)
		if !ok || attempts[peer.AddrPort().Addr().Unmap()]&reportSent != 0 || (d.node.pfcpIPv4Only && peer.IP.To4() == nil) {
			continue
		}
		return &net.UDPAddr{IP: peer.IP, Port: factory.UpfPfcpDefaultPort, Zone: peer.Zone}
	}
	return nil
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
	if sess.controlVersion != req.controlVersion {
		// TS 29.244 R17 §6.3.5.2: A successful response confirms delivery of the report.
		// Retry undelivered usage on a transient reply without applying the old controller's redirect.
		if unknown || cause == ie.CauseRedirectionRequested {
			d.retryUsageReportAtCurrentController(req)
		}
		return
	}
	if cause == ie.CauseRedirectionRequested {
		d.redirectSessionReport(req, sess, addr, rsp.AlternativeSMFIPAddress)
		return
	}
	if unknown {
		// One SMF lacking a context does not establish that the SMF Set has
		// lost the session. Keep it while looking for an eligible alternate.
		d.retrySessionReportAtAlternate(req)
		return
	}
	if cause != ie.CauseRequestAccepted || rsp.CPFSEID == nil {
		return
	}
	// TS 29.244 R17 Table 7.5.9.1-1: Use the new CP F-SEID from an accepted Report Response for subsequent session messages.
	assoc := d.node.sessionAssociationAt(addr)
	if assoc == nil || assoc.smfSet != sess.association.smfSet {
		return
	}
	peer := addr.(*net.UDPAddr)
	address, seid, valid := parseControlFSEID(rsp.CPFSEID, peer)
	if !valid || controlFSEIDInUse(d.node, sess, assoc, address, seid) {
		return
	}
	sess.applySessionControl(sessionControl{association: assoc, address: address, seid: seid, fseid: rsp.CPFSEID})
	d.node.publishEESIdentity(sess)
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
