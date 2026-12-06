package pfcp

import (
	"net"
	"net/netip"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/wmnsk/go-pfcp/ie"
)

// PFCPAssociation stores remote PFCP peer state and the Local SEIDs
// established through that association. Kernel-applied rule state remains owned by Session.
type PFCPAssociation struct {
	PeerNodeID         string
	smfSet             string
	peerAddr           net.Addr
	reportAlternatives []reportAlternative
	sessionIDs         map[uint64]struct{} // key: Local SEID
	log                *logrus.Entry
	heartbeat          *associationHeartbeat
	heartbeatDue       time.Time
	peerRecoveryTime   time.Time
}

type reportAlternative struct {
	address   netip.Addr
	preferred bool
}

func (n *PFCPAssociation) updateReportAlternatives(fields []*ie.IE) {
	if n.smfSet == "" || len(fields) == 0 {
		return
	}
	// TS 29.244 R17 §8.2.129: PPE is bit 3 of the Alternative SMF IP Address IE's first payload octet.
	const preferredPFCPFlag = 1 << 2
	var alternatives []reportAlternative
	for _, field := range fields {
		if field == nil {
			continue
		}
		address, err := field.AlternativeSMFIPAddress()
		if err != nil {
			continue
		}
		for _, ip := range []net.IP{address.IPv4Address, address.IPv6Address} {
			parsed, _ := netip.AddrFromSlice(ip)
			parsed = parsed.Unmap()
			if parsed.IsValid() && !parsed.IsUnspecified() &&
				!parsed.IsMulticast() && !ip.Equal(net.IPv4bcast) {
				alternatives = append(alternatives, reportAlternative{parsed, address.Flags&preferredPFCPFlag != 0})
			}
		}
	}
	if len(alternatives) != 0 {
		n.reportAlternatives = alternatives
	}
}

// MPAS retains one association per SMF Node ID. An advertised PFCP entity
// can share that association, but it cannot override another peer's identity.
func (n *LocalNode) sessionAssociationAt(addr net.Addr) *PFCPAssociation {
	for _, association := range n.associations {
		if association.matchesPeer(addr) {
			return association
		}
	}
	peer, ok := addr.(*net.UDPAddr)
	if !ok || peer == nil || !n.smfSetReportFailover {
		return nil
	}
	ip := peer.AddrPort().Addr().Unmap().WithZone("")
	for _, members := range n.smfSets {
		for _, configured := range members {
			if configured == ip.String() {
				return nil // a configured SMF must establish its own association
			}
		}
	}
	var match *PFCPAssociation
	for _, association := range n.associations {
		for _, alternative := range association.reportAlternatives {
			if alternative.address != ip {
				continue
			}
			if ip.Is6() && ip.IsLinkLocalUnicast() {
				bound, ok := association.peerAddr.(*net.UDPAddr)
				if !ok || peer.Zone == "" || bound.Zone != peer.Zone {
					continue
				}
			}
			if match != nil && match != association {
				return nil // ambiguous advertisements cannot identify a peer
			}
			match = association
			break
		}
	}
	return match
}

func newPFCPAssociation(
	peerNodeID string,
	peerAddr net.Addr,
	log *logrus.Entry,
) *PFCPAssociation {
	return &PFCPAssociation{
		PeerNodeID: peerNodeID,
		peerAddr:   peerAddr,
		sessionIDs: make(map[uint64]struct{}),
		log:        log,
	}
}

func (n *PFCPAssociation) matchesPeer(addr net.Addr) bool {
	if n == nil {
		return false
	}
	peer, ok := addr.(*net.UDPAddr)
	if !ok || peer == nil || len(peer.IP) == 0 {
		return false
	}
	bound, ok := n.peerAddr.(*net.UDPAddr)
	return ok && bound != nil && len(bound.IP) != 0 && bound.IP.Equal(peer.IP) && bound.Zone == peer.Zone
}
