package pfcp

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"

	"github.com/free5gc/go-upf/internal/ees"
	"github.com/free5gc/go-upf/internal/forwarder"
	"github.com/free5gc/go-upf/internal/report"
	logger_util "github.com/free5gc/util/logger"
)

// LocalNode owns state and local dependencies that belong to this UP function,
// rather than to the PFCP transport or a single remote association.
type LocalNode struct {
	NodeID       string
	RecoveryTime time.Time

	associations            map[string]*PFCPAssociation  // key: peer Node ID
	smfSets                 map[string]map[string]string // trusted Node ID to IPv4 address per Set
	takeoverEnterpriseID    uint16
	smfSetReportFailover    bool
	smfSetHeartbeatInterval time.Duration
	detachedAssociations    map[*PFCPAssociation]struct{}
	smfRecoveryTimes        map[netip.Addr]time.Time
	pfcpIPv4Only            bool
	sessions                *SessionStore
	eesIdentities           sync.Map // Local SEID to immutable ees.SessionContext

	fteids      fteidAllocator
	newDatapath func(uint64) forwarder.SessionDatapath
	log         *logrus.Entry
}

func NewLocalNode(
	nodeID string,
	recoveryTime time.Time,
	datapath forwarder.Driver,
	log *logrus.Entry,
) *LocalNode {
	return &LocalNode{
		NodeID:       nodeID,
		RecoveryTime: recoveryTime,
		associations: make(map[string]*PFCPAssociation),
		sessions:     &SessionStore{},
		newDatapath: func(seid uint64) forwarder.SessionDatapath {
			return forwarder.NewSessionDatapath(datapath, seid)
		},
		log: log,
	}
}

// Association returns the established association for a peer Node ID.
func (n *LocalNode) Association(peerNodeID string) (*PFCPAssociation, bool) {
	association, ok := n.associations[peerNodeID]
	return association, ok
}

// EstablishAssociation replaces any existing association for the peer.
// Replacing an association also removes every PFCP session owned by the old one.
func (n *LocalNode) EstablishAssociation(
	peerNodeID string,
	peerAddr net.Addr,
) *PFCPAssociation {
	n.DeleteAssociation(peerNodeID)

	association := newPFCPAssociation(
		peerNodeID,
		peerAddr,
		n.log.WithField(logger_util.FieldControlPlaneNodeID, peerNodeID),
	)
	n.associations[peerNodeID] = association
	association.log.Infoln("New PFCP association")
	return association
}

// TS 29.244 6.2.6.2.2: a new Setup replaces the existing association.
// Preserve only the explicitly requested sessions and keep their CP F-SEIDs.
func (n *LocalNode) acceptAssociationSetup(
	peerNodeID string, addr net.Addr, retention map[netip.Addr]struct{},
) (*PFCPAssociation, bool) {
	var previous []*PFCPAssociation
	if active, exists := n.Association(peerNodeID); exists {
		previous = append(previous, active)
		delete(n.associations, peerNodeID)
	}
	for detached := range n.detachedAssociations {
		if detached.PeerNodeID == peerNodeID {
			previous = append(previous, detached)
			delete(n.detachedAssociations, detached)
		}
	}
	current := n.EstablishAssociation(peerNodeID, addr)
	for _, old := range previous {
		if retention != nil {
			for seid := range old.sessionIDs {
				session, err := n.Session(seid)
				if err != nil || session.closing || !session.requestedForRetention(retention) {
					continue
				}
				session.applySessionControl(sessionControl{
					association: current, address: session.controlAddress, seid: session.RemoteID, fseid: session.controlFSEID,
				})
			}
		}
		n.deleteAssociationSessions(old)
	}
	return current, len(current.sessionIDs) != 0
}

func (s *Session) requestedForRetention(addresses map[netip.Addr]struct{}) bool {
	if len(addresses) == 0 {
		return true
	}
	if s.controlFSEID != nil {
		if fseid, err := s.controlFSEID.FSEID(); err == nil {
			v4, _ := netip.AddrFromSlice(fseid.IPv4Address)
			v6, _ := netip.AddrFromSlice(fseid.IPv6Address)
			_, matchesIPv4 := addresses[v4.Unmap()]
			_, matchesIPv6 := addresses[v6.Unmap()]
			return matchesIPv4 || matchesIPv6
		}
	}
	if s.controlAddress == nil {
		return false
	}
	_, matches := addresses[s.controlAddress.AddrPort().Addr().Unmap().WithZone("")]
	return matches
}

// DeleteAssociation removes an association and all sessions established through it.
func (n *LocalNode) DeleteAssociation(peerNodeID string) {
	association, ok := n.associations[peerNodeID]
	if !ok {
		return
	}

	n.log.Infof("delete association: %#+v\n", association)
	n.deleteAssociationSessions(association)
	delete(n.associations, peerNodeID)
}

// UpdateAssociationPeerNodeID rekeys an association after an SMF takeover.
func (n *LocalNode) UpdateAssociationPeerNodeID(
	association *PFCPAssociation,
	newPeerNodeID string,
) {
	n.log.Infof(
		"Update peer Node ID %q to %q",
		association.PeerNodeID,
		newPeerNodeID,
	)
	delete(n.associations, association.PeerNodeID)
	association.PeerNodeID = newPeerNodeID
	association.log = n.log.WithField(
		logger_util.FieldControlPlaneNodeID,
		newPeerNodeID,
	)
	n.associations[newPeerNodeID] = association
}

// Session returns a session from the UPF-wide Local SEID namespace.
func (n *LocalNode) Session(localSEID uint64) (*Session, error) {
	return n.sessions.Get(localSEID)
}

// SessionForAssociation returns a session only when it belongs to the association.
func (n *LocalNode) SessionForAssociation(
	association *PFCPAssociation,
	localSEID uint64,
) (*Session, error) {
	if association == nil {
		return nil, errors.New("LocalNode.SessionForAssociation: nil association")
	}
	if _, ok := association.sessionIDs[localSEID]; !ok {
		return nil, errors.Errorf(
			"LocalNode.SessionForAssociation: session not found (localSEID:%#x)",
			localSEID,
		)
	}
	return n.Session(localSEID)
}

// FindSessionByRemoteSEID finds a session using the peer address and CP-side SEID.
func (n *LocalNode) FindSessionByRemoteSEID(
	remoteSEID uint64,
	peerAddr net.Addr,
) (*Session, error) {
	return n.sessions.FindByRemoteSEID(remoteSEID, peerAddr)
}

// CreateSession allocates a Local SEID and associates the session with its PFCP peer.
func (n *LocalNode) CreateSession(
	association *PFCPAssociation,
	remoteSEID uint64,
) *Session {
	sess := n.sessions.Create(remoteSEID, BUFFQ_LEN, n.newDatapath)
	association.sessionIDs[sess.LocalID] = struct{}{}
	sess.association = association
	sess.fteids = &n.fteids
	sess.trafficEndpoints = make(map[uint8]*trafficEndpoint)
	sess.endpointRefs = make(map[uint16]*endpointRef)
	sess.log = association.log.WithFields(
		logrus.Fields{
			logger_util.FieldUserPlaneSEID:    fmt.Sprintf("%#x", sess.LocalID),
			logger_util.FieldControlPlaneSEID: fmt.Sprintf("%#x", remoteSEID),
		})
	sess.log.Infoln("New session")
	return sess
}

// DeleteSession attempts cleanup; failure retains the session for event-loop retries.
// Deleting an unknown Local SEID is an idempotent no-op.
func (n *LocalNode) DeleteSession(localSEID uint64) []report.USAReport {
	reports, err := n.deleteSession(localSEID)
	if err != nil {
		n.log.Warnf("Session %#x cleanup pending: %v", localSEID, err)
	}
	return reports
}

// deleteSession releases membership and SEID only after confirmed cleanup.
func (n *LocalNode) deleteSession(localSEID uint64) ([]report.USAReport, error) {
	sess, err := n.sessions.Get(localSEID)
	if err != nil {
		return nil, nil
	}

	reports, err := n.sessions.Delete(localSEID)
	if err != nil {
		return nil, err
	}
	n.detachSessionMembership(sess)
	return reports, nil
}

// deleteSessionByRequest leaves the Local SEID reserved while the dispatcher
// can replay the completed deletion response.
func (n *LocalNode) deleteSessionByRequest(sess *Session) ([]report.USAReport, error) {
	reports, err := sess.closeByRequest()
	if err != nil {
		return nil, err
	}
	n.sessions.detach(sess)
	n.detachSessionMembership(sess)
	return reports, nil
}

func (n *LocalNode) detachSessionMembership(sess *Session) {
	n.eesIdentities.Delete(sess.LocalID)
	if sess.association != nil {
		delete(sess.association.sessionIDs, sess.LocalID)
	}
}

func (n *LocalNode) deleteAssociationSessions(association *PFCPAssociation) {
	for localSEID := range association.sessionIDs {
		if sess, err := n.sessions.Get(localSEID); err == nil {
			// The peer can no longer drive cleanup. Use any remaining attempts.
			sess.deletionRequested = false
		}
		n.DeleteSession(localSEID)
	}
}

// publishEESIdentity runs on the PFCP loop. Forwarder report producers read
// the published value without accessing mutable session rules.
func (n *LocalNode) publishEESIdentity(sess *Session) {
	n.eesIdentities.Store(sess.LocalID, sess.identitySnapshot())
}

func (n *LocalNode) eesIdentity(seid uint64) (ees.SessionContext, bool) {
	value, ok := n.eesIdentities.Load(seid)
	if !ok {
		return ees.SessionContext{}, false
	}
	return value.(ees.SessionContext), true
}
