package pfcp

import (
	"bytes"
	"fmt"
	"net"
	"strings"

	"github.com/sirupsen/logrus"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/pkg/factory"
	logger_util "github.com/free5gc/util/logger"
)

// TS 29.244 Table 8.2.58-1 puts MPAS in bit 6 of the first CP feature octet.
const cpFeatureMPAS uint8 = 1 << 5

// TS 29.244 5.22.3 (1): peers establish separate associations by Node ID
// and identify membership through the common SMF Set ID.
func (n *LocalNode) smfSetMembership(req *message.AssociationSetupRequest, nodeID string, addr net.Addr) (string, uint8, uint16) {
	if len(n.smfSets) == 0 {
		return "", ie.CauseRequestAccepted, 0
	}
	peer, ok := addr.(*net.UDPAddr)
	for _, members := range n.smfSets {
		if ip, exists := members[nodeID]; exists && (!ok || peer == nil || !net.ParseIP(ip).Equal(peer.IP)) {
			return "", ie.CauseRequestRejected, 0
		}
	}

	if req.CPFunctionFeatures == nil {
		return "", ie.CauseRequestAccepted, 0
	}
	features, err := req.CPFunctionFeatures.CPFunctionFeatures()
	if err != nil {
		return "", ie.CauseMandatoryIEIncorrect, ie.CPFunctionFeatures
	}
	if features[0]&cpFeatureMPAS == 0 {
		return "", ie.CauseRequestAccepted, 0
	}
	if req.SMFSetID == nil {
		return "", ie.CauseConditionalIEMissing, ie.SMFSetID
	}
	set, ok := decodeSMFSetID(req.SMFSetID.Payload)
	if !ok {
		return "", ie.CauseMandatoryIEIncorrect, ie.SMFSetID
	}
	if _, allowed := n.smfSets[set][nodeID]; !allowed {
		return "", ie.CauseRequestRejected, 0
	}
	return set, ie.CauseRequestAccepted, 0
}

// TS 29.244 8.2.131 encodes DNS labels after a spare octet, without a root label.
func decodeSMFSetID(payload []byte) (string, bool) {
	if len(payload) < 3 || len(payload) > 255 {
		return "", false
	}
	var labels []string
	for wire := payload[1:]; len(wire) != 0; {
		length := int(wire[0])
		if length == 0 || length > 63 || length >= len(wire) {
			return "", false
		}
		label := wire[1 : length+1]
		for _, char := range label {
			if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' ||
				char >= '0' && char <= '9' || char == '-') {
				return "", false
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		labels = append(labels, string(label))
		wire = wire[length+1:]
	}
	return strings.ToLower(strings.Join(labels, ".")), len(labels) > 1
}

type sessionControl struct {
	association *PFCPAssociation
	address     *net.UDPAddr
	seid        uint64
	fseid       *ie.IE
}

func (d *Dispatcher) takeoverAssociation(
	sess *Session, nodeIDIE *ie.IE, addr net.Addr,
) (*PFCPAssociation, uint8, uint16) {
	if sess.association.smfSet == "" || nodeIDIE == nil {
		return nil, ie.CauseRequestRejected, 0
	}
	nodeID, err := nodeIDIE.NodeID()
	if err != nil || nodeID == "" {
		return nil, ie.CauseMandatoryIEIncorrect, ie.NodeID
	}
	association, ok := d.node.Association(nodeID)
	// TS 29.244 R17 §5.22.3 item 3: Accept a takeover Modification from an established association in the same SMF Set.
	if !ok || association.smfSet != sess.association.smfSet || !d.ownsAssociation(association, addr) {
		return nil, ie.CauseRequestRejected, 0
	}
	return association, ie.CauseRequestAccepted, 0
}

// Resolve the proposed controller without changing the session or datapath.
func (d *Dispatcher) sessionRequestControl(
	sess *Session, nodeID, cpFSEID *ie.IE, addr net.Addr,
) (sessionControl, uint8, uint16) {
	control := sessionControl{
		association: sess.association, address: sess.controlAddress, seid: sess.RemoteID, fseid: sess.controlFSEID,
	}
	if !d.ownsSession(sess, addr) {
		var cause uint8
		var offending uint16
		control.association, cause, offending = d.takeoverAssociation(sess, nodeID, addr)
		if cause != ie.CauseRequestAccepted {
			return control, cause, offending
		}
	} else if nodeID != nil {
		id, err := nodeID.NodeID()
		if err != nil || id == "" {
			return control, ie.CauseMandatoryIEIncorrect, ie.NodeID
		}
		if id != sess.association.PeerNodeID {
			return control, ie.CauseRequestRejected, 0
		}
	}
	if control.association != sess.association || cpFSEID != nil {
		peer := addr.(*net.UDPAddr) // verified by the association ownership check
		control.address = &net.UDPAddr{IP: peer.IP, Port: factory.UpfPfcpDefaultPort, Zone: peer.Zone}
		control.fseid = nil
		if cpFSEID != nil {
			var valid bool
			control.address, control.seid, valid = parseControlFSEID(cpFSEID, peer)
			if !valid {
				return control, ie.CauseMandatoryIEIncorrect, ie.FSEID
			}
			control.fseid = cpFSEID
		}
		if controlFSEIDInUse(d.node, sess, control.association, control.address, control.seid) {
			return control, ie.CauseRequestRejected, 0
		}
	}
	return control, ie.CauseRequestAccepted, 0
}

// TS 29.244 5.8.1 and 5.22.3 (4): the CP F-SEID can advertise a different IP.
// Use it as the destination for subsequent session requests, including reports.
func parseControlFSEID(field *ie.IE, peer *net.UDPAddr) (*net.UDPAddr, uint64, bool) {
	fseid, err := field.FSEID()
	if err != nil || fseid.SEID == 0 {
		return nil, 0, false
	}
	v4 := fseid.IPv4Address.To4()
	v6 := fseid.IPv6Address.To16()
	if v6.To4() != nil || v6.IsUnspecified() || v6.IsMulticast() {
		v6 = nil
	}
	if v4.IsUnspecified() || v4.IsMulticast() || v4.Equal(net.IPv4bcast) {
		v4 = nil
	}
	// When both are present, prefer the family that carried the request.
	ip := v4
	if ip == nil || (v6 != nil && peer.IP.To4() == nil) {
		ip = v6
	}
	if ip == nil {
		return nil, 0, false
	}
	zone := ""
	if ip.To4() == nil && ip.IsLinkLocalUnicast() {
		zone = peer.Zone
	}
	return &net.UDPAddr{IP: ip, Port: factory.UpfPfcpDefaultPort, Zone: zone}, fseid.SEID, true
}

func (s *Session) applySessionControl(control sessionControl) {
	transferred := s.association != control.association
	if !transferred && s.RemoteID == control.seid && s.controlAddress != nil &&
		s.matchesControlAddress(control.address) {
		// A change to the non-selected address in a dual-stack F-SEID
		// also invalidates reports identifying the previous F-SEID.
		if control.fseid != nil && (s.controlFSEID == nil || !bytes.Equal(s.controlFSEID.Payload, control.fseid.Payload)) {
			s.controlFSEID = control.fseid
			s.controlVersion++
		}
		return
	}
	if transferred {
		delete(s.association.sessionIDs, s.LocalID)
		control.association.sessionIDs[s.LocalID] = struct{}{}
		s.association = control.association
	}
	s.RemoteID = control.seid
	s.controlAddress = control.address
	s.controlFSEID = control.fseid
	s.controlVersion++
	s.log = control.association.log.WithFields(logrus.Fields{
		logger_util.FieldUserPlaneSEID:    fmt.Sprintf("%#x", s.LocalID),
		logger_util.FieldControlPlaneSEID: fmt.Sprintf("%#x", control.seid),
	})
	if transferred {
		s.log.Info("PFCP session control transferred")
	} else {
		s.log.Debug("PFCP session CP F-SEID updated")
	}
}
