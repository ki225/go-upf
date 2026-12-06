package pfcp

import (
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
}

// The caller applies the rule change before committing any change of controller.
func (d *Dispatcher) takeoverControl(
	sess *Session, req *message.SessionModificationRequest, addr net.Addr,
) (*sessionControl, uint8, uint16) {
	if sess.association.smfSet == "" || req.NodeID == nil {
		return nil, ie.CauseRequestRejected, 0
	}
	nodeID, err := req.NodeID.NodeID()
	if err != nil || nodeID == "" {
		return nil, ie.CauseMandatoryIEIncorrect, ie.NodeID
	}
	association, ok := d.node.Association(nodeID)
	if !ok || association.smfSet != sess.association.smfSet || !association.matchesPeer(addr) {
		return nil, ie.CauseRequestRejected, 0
	}
	peer := addr.(*net.UDPAddr) // verified by matchesPeer
	control := &sessionControl{
		association: association,
		address:     &net.UDPAddr{IP: peer.IP, Port: factory.UpfPfcpDefaultPort, Zone: peer.Zone},
		seid:        sess.RemoteID,
	}
	if req.CPFSEID != nil {
		fseid, err := req.CPFSEID.FSEID()
		if err != nil || fseid.SEID == 0 || !peer.IP.Equal(fseid.IPv4Address) {
			return nil, ie.CauseMandatoryIEIncorrect, ie.FSEID
		}
		control.seid = fseid.SEID
	}
	for localSEID := range association.sessionIDs {
		current, err := d.node.Session(localSEID)
		if err == nil && current.RemoteID == control.seid {
			return nil, ie.CauseRequestRejected, 0
		}
	}
	return control, ie.CauseRequestAccepted, 0
}

func (s *Session) changeController(control *sessionControl) {
	delete(s.association.sessionIDs, s.LocalID)
	control.association.sessionIDs[s.LocalID] = struct{}{}
	s.association = control.association
	s.RemoteID = control.seid
	s.controlAddress = control.address
	s.controlVersion++
	s.log = control.association.log.WithFields(logrus.Fields{
		logger_util.FieldUserPlaneSEID:    fmt.Sprintf("%#x", s.LocalID),
		logger_util.FieldControlPlaneSEID: fmt.Sprintf("%#x", control.seid),
	})
	s.log.Info("PFCP session control transferred")
}
