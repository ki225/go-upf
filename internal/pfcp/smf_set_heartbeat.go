package pfcp

import (
	"net"
	"net/netip"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/pkg/factory"
)

type associationHeartbeat struct {
	*message.HeartbeatRequest
	association *PFCPAssociation
	remaining   []*net.UDPAddr
}

func (n *LocalNode) monitorsSMF(association *PFCPAssociation) bool {
	return n.smfSetHeartbeatInterval > 0 && association != nil && association.smfSet != ""
}

func (d *Dispatcher) probeSMFSets(now time.Time) {
	if d.node.smfSetHeartbeatInterval <= 0 {
		return
	}
	for association := range d.node.detachedAssociations {
		if len(association.sessionIDs) == 0 {
			delete(d.node.detachedAssociations, association)
		}
	}
	for _, association := range d.node.associations {
		if !d.node.monitorsSMF(association) || association.heartbeat != nil || now.Before(association.heartbeatDue) {
			continue
		}
		peer, ok := association.peerAddr.(*net.UDPAddr)
		if !ok {
			continue
		}
		association.heartbeatDue = now.Add(d.node.smfSetHeartbeatInterval)
		targets := []*net.UDPAddr{{IP: peer.IP, Port: factory.UpfPfcpDefaultPort, Zone: peer.Zone}}
		seen := map[netip.Addr]bool{peer.AddrPort().Addr().Unmap().WithZone(""): true}
		for _, alternative := range association.reportAlternatives {
			ip := alternative.address
			if seen[ip] || (d.node.pfcpIPv4Only && ip.Is6()) {
				continue
			}
			target := &net.UDPAddr{IP: ip.AsSlice(), Port: factory.UpfPfcpDefaultPort}
			if ip.Is6() && ip.IsLinkLocalUnicast() {
				target.Zone = peer.Zone
			}
			if d.node.sessionAssociationAt(target) == association {
				seen[ip] = true
				targets = append(targets, target)
			}
		}
		d.sendSMFSetHeartbeat(association, targets)
	}
}

func (d *Dispatcher) sendSMFSetHeartbeat(association *PFCPAssociation, targets []*net.UDPAddr) {
	request := &associationHeartbeat{
		HeartbeatRequest: message.NewHeartbeatRequest(0, ie.NewRecoveryTimeStamp(d.node.RecoveryTime), nil),
		association:      association,
		remaining:        targets[1:],
	}
	association.heartbeat = request
	if err := d.transport.sendReqTo(request, targets[0]); err != nil {
		association.log.Warnf("Heartbeat to %s: %v", targets[0], err)
	}
}

func (d *Dispatcher) isCurrentHeartbeat(probe *associationHeartbeat) bool {
	association := probe.association
	return d.node.associations[association.PeerNodeID] == association && association.heartbeat == probe
}

func (d *Dispatcher) handleSMFSetHeartbeatResponse(probe *associationHeartbeat, response *message.HeartbeatResponse) {
	if !d.isCurrentHeartbeat(probe) {
		return
	}
	if response.RecoveryTimeStamp == nil {
		d.handleSMFSetHeartbeatTimeout(probe)
		return
	}
	d.observeSMFRecoveryTime(probe.association, response.RecoveryTimeStamp)
	probe.association.heartbeat = nil
}

func (d *Dispatcher) handleSMFSetHeartbeatTimeout(probe *associationHeartbeat) {
	if !d.isCurrentHeartbeat(probe) {
		return
	}
	if len(probe.remaining) != 0 {
		d.sendSMFSetHeartbeat(probe.association, probe.remaining)
		return
	}
	d.failSMFSetAssociation(probe.association)
}

func (d *Dispatcher) observeSMFRecoveryTime(association *PFCPAssociation, timestamp *ie.IE) {
	if timestamp == nil {
		return
	}
	recovery, err := timestamp.RecoveryTimeStamp()
	if err != nil || !recovery.After(association.peerRecoveryTime) {
		return
	}
	// TS 23.527 4.2: learn the peer recovery timestamp from Heartbeat.
	if !association.peerRecoveryTime.IsZero() {
		// TS 23.527 4.4.2: a confirmed restart invalidates the sessions
		// of that peer. The SMF Set timeout gate covers lost Heartbeats.
		association.log.Warn("SMF has restarted; removing affected PFCP sessions")
		d.node.DeleteAssociation(association.PeerNodeID)
		for detached := range d.node.detachedAssociations {
			if detached.PeerNodeID == association.PeerNodeID {
				d.node.deleteAssociationSessions(detached)
				delete(d.node.detachedAssociations, detached)
			}
		}
		return
	}
	association.peerRecoveryTime = recovery
}

func (n *LocalNode) detachFailedAssociation(association *PFCPAssociation) {
	delete(n.associations, association.PeerNodeID)
	association.heartbeat = nil
	if len(association.sessionIDs) != 0 {
		if n.detachedAssociations == nil {
			n.detachedAssociations = make(map[*PFCPAssociation]struct{})
		}
		n.detachedAssociations[association] = struct{}{}
	}
}

func (d *Dispatcher) failSMFSetAssociation(association *PFCPAssociation) {
	// TS 29.244 5.22.3 (7)-(8): remove the failed association immediately.
	// Defer session restoration while another established member remains.
	node := d.node
	node.detachFailedAssociation(association)
	set := association.smfSet
	for _, active := range node.associations {
		if active.smfSet == set {
			association.log.Warn("SMF association failed; retaining sessions for the SMF Set")
			return
		}
	}
	// TS 23.527 4.4: clean up the sessions affected by the unavailable SMFs.
	association.log.Warn("No established SMF in the set remains; restoring affected sessions")
	for detached := range node.detachedAssociations {
		if detached.smfSet == set {
			node.deleteAssociationSessions(detached)
			delete(node.detachedAssociations, detached)
		}
	}
}
