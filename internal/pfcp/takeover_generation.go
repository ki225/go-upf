package pfcp

import (
	"encoding/binary"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// Private PFCP IE shared with the paired SMF. Generation zero in an
// Association Setup Response advertises version 1 of the extension.
const takeoverGenerationIE = 0x8001

func newTakeoverGenerationIE(enterprise uint16, generation uint64) *ie.IE {
	payload := make([]byte, 9)
	payload[0] = 1
	binary.BigEndian.PutUint64(payload[1:], generation)
	return ie.NewVendorSpecificIE(takeoverGenerationIE, enterprise, payload)
}

func takeoverGeneration(fields []*ie.IE, enterprise uint16) (uint64, bool) {
	var generation uint64
	for _, field := range fields {
		if field.Type != takeoverGenerationIE || field.EnterpriseID != enterprise {
			continue
		}
		if generation != 0 || len(field.Payload) != 9 || field.Payload[0] != 1 {
			return 0, false
		}
		generation = binary.BigEndian.Uint64(field.Payload[1:])
		if generation == 0 || generation > uint64(1<<63-1) {
			return 0, false
		}
	}
	return generation, generation != 0
}

// authorizeTakeoverGeneration runs before any datapath change. Once a
// generation is accepted, a retry at that generation can only keep the
// same controller and CP F-SEID.
func (d *Dispatcher) authorizeTakeoverGeneration(
	sess *Session, req *message.SessionModificationRequest, control sessionControl,
) (uint64, bool) {
	enterprise := d.node.takeoverEnterpriseID
	if enterprise == 0 || sess.association.smfSet == "" {
		return 0, true
	}
	sameControl := control.association == sess.association && control.seid == sess.RemoteID &&
		sess.controlAddress != nil && sess.matchesControlAddress(control.address)
	if req.NodeID == nil {
		return 0, control.association == nil || sameControl
	}
	generation, valid := takeoverGeneration(req.IEs, enterprise)
	if !valid || req.CPFSEID == nil || generation < sess.ownershipGeneration ||
		(generation == sess.ownershipGeneration && !sameControl) {
		return 0, false
	}
	return generation, true
}
