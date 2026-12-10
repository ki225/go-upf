package pfcp

import (
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/internal/forwarder"
	"github.com/free5gc/go-upf/internal/rules"
)

const fencingEnterprise = 32473

type fencingDatapath struct {
	forwarder.SessionDatapath
	establishments int
	modifications  int
	deletions      int
	failModify     bool
	failCleanup    bool
}

func (d *fencingDatapath) Establish(*rules.RuleChangeSet) (*forwarder.ApplyResult, error) {
	d.establishments++
	return &forwarder.ApplyResult{}, nil
}

func (d *fencingDatapath) Modify(*rules.RuleChangeSet) (*forwarder.ApplyResult, error) {
	d.modifications++
	if d.failModify {
		return nil, errors.New("modification failed")
	}
	return &forwarder.ApplyResult{}, nil
}

func (d *fencingDatapath) Cleanup(changes *rules.RuleChangeSet) (*forwarder.ApplyResult, error) {
	d.deletions++
	if d.failCleanup {
		return nil, errors.New("cleanup failed")
	}
	return removedRules(changes), nil
}

func TestGenerationFencesEverySessionWrite(t *testing.T) {
	ownerAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 45780}
	backupAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 3), Port: 45781}
	ownerID, backupID := "smf-a.example.org", "smf-b.example.org"
	generation := func(g uint64) *ie.IE { return newTakeoverGenerationIE(fencingEnterprise, g) }
	for _, operation := range []string{"modification", "deletion"} {
		for _, tc := range []struct {
			name           string
			current        uint64
			fields         []*ie.IE
			backup         bool
			disabled       bool
			nonSet         bool
			changedControl bool
			closing        bool
			wantGeneration uint64
			accept         bool
		}{
			{name: "unfenced missing IE", accept: true},
			{name: "unfenced unknown enterprise", fields: []*ie.IE{newTakeoverGenerationIE(fencingEnterprise+1, 1)}, accept: true},
			{name: "fenced missing IE", current: 5},
			{name: "fenced missing IE while closing", current: 5, closing: true},
			{name: "fenced unknown enterprise", current: 5, fields: []*ie.IE{newTakeoverGenerationIE(fencingEnterprise+1, 5)}},
			{name: "lower generation", current: 5, fields: []*ie.IE{generation(4)}},
			{name: "lower generation with control", current: 5, fields: []*ie.IE{
				generation(4), newIeNodeID(ownerID), ie.NewFSEID(100, ownerAddr.IP, nil),
			}},
			{name: "equal generation ordinary write", current: 5, fields: []*ie.IE{generation(5)}, accept: true, wantGeneration: 5},
			{name: "equal generation takeover retry", current: 5, fields: []*ie.IE{
				generation(5), newIeNodeID(ownerID), ie.NewFSEID(100, ownerAddr.IP, nil),
			}, accept: true, wantGeneration: 5},
			{name: "equal generation other association", current: 5, backup: true, fields: []*ie.IE{
				generation(5), newIeNodeID(backupID), ie.NewFSEID(200, backupAddr.IP, nil),
			}},
			{name: "equal generation changed SEID", current: 5, fields: []*ie.IE{generation(5), ie.NewFSEID(101, ownerAddr.IP, nil)}},
			{name: "equal generation changed address", current: 5, fields: []*ie.IE{generation(5), ie.NewFSEID(100, backupAddr.IP, nil)}},
			{name: "equal generation unconfirmed control", current: 5, changedControl: true, fields: []*ie.IE{generation(5)}},
			{name: "higher generation missing control", current: 5, fields: []*ie.IE{generation(6)}},
			{name: "higher generation missing Node ID", current: 5, fields: []*ie.IE{generation(6), ie.NewFSEID(100, ownerAddr.IP, nil)}},
			{name: "higher generation missing CP F-SEID", current: 5, fields: []*ie.IE{generation(6), newIeNodeID(ownerID)}},
			{name: "higher generation same association", current: 5, fields: []*ie.IE{
				generation(6), newIeNodeID(ownerID), ie.NewFSEID(101, ownerAddr.IP, nil),
			}, accept: true, wantGeneration: 6},
			{name: "higher generation takeover", current: 5, backup: true, fields: []*ie.IE{
				generation(6), newIeNodeID(backupID), ie.NewFSEID(200, backupAddr.IP, nil),
			}, accept: true, wantGeneration: 6},
			{name: "first generation", fields: []*ie.IE{
				generation(1), newIeNodeID(ownerID), ie.NewFSEID(100, ownerAddr.IP, nil),
			}, accept: true, wantGeneration: 1},
			{name: "zero generation", current: 5, fields: []*ie.IE{generation(0)}},
			{name: "generation overflow", current: 5, fields: []*ie.IE{generation(1 << 63)}},
			{name: "duplicate generation", current: 5, fields: []*ie.IE{generation(5), generation(5)}},
			{name: "invalid payload", current: 5, fields: []*ie.IE{ie.NewVendorSpecificIE(takeoverGenerationIE, fencingEnterprise, []byte{1})}},
			{name: "invalid version", current: 5, fields: []*ie.IE{
				ie.NewVendorSpecificIE(takeoverGenerationIE, fencingEnterprise, []byte{2, 0, 0, 0, 0, 0, 0, 0, 5}),
			}},
			{name: "disabled missing IE", current: 5, disabled: true, accept: true, wantGeneration: 5},
			{name: "disabled ignores invalid IE", disabled: true, fields: []*ie.IE{generation(0)}, accept: true},
			{name: "non Set missing IE", current: 5, nonSet: true, accept: true, wantGeneration: 5},
			{name: "non Set ignores invalid IE", nonSet: true, fields: []*ie.IE{generation(0)}, accept: true},
		} {
			t.Run(operation+"/"+tc.name, func(t *testing.T) {
				node := newTestPfcpServer().dispatcher.node
				node.takeoverEnterpriseID = fencingEnterprise
				if tc.disabled {
					node.takeoverEnterpriseID = 0
				}
				owner := node.EstablishAssociation(ownerID, ownerAddr)
				backup := node.EstablishAssociation(backupID, backupAddr)
				owner.smfSet, backup.smfSet = takeoverSetID, takeoverSetID
				if tc.nonSet {
					owner.smfSet = ""
				}
				backend := &fencingDatapath{}
				sess := node.CreateSession(owner, 100)
				sess.datapath = backend
				sess.controlAddress = ownerAddr
				sess.controlFSEID = ie.NewFSEID(100, ownerAddr.IP, nil)
				sess.ownershipGeneration = tc.current
				sess.closing = tc.closing
				if tc.changedControl {
					sess.controlVersion++
				}
				sess.FARIDs[7] = &rules.FARConfig{FARID: 7}
				transport := &messageTransportMock{}
				dispatch := newDispatcher(node, transport, node.log)
				addr := ownerAddr
				if tc.backup {
					addr = backupAddr
				}
				var request message.Message
				if operation == "modification" {
					fields := append([]*ie.IE{ie.NewUpdateFAR(ie.NewFARID(7), ie.NewApplyAction(2))}, tc.fields...)
					request = message.NewSessionModificationRequest(0, 0, sess.LocalID, 1, 0, fields...)
				} else {
					request = message.NewSessionDeletionRequest(0, 0, sess.LocalID, 1, 0, tc.fields...)
				}
				wire := make([]byte, request.MarshalLen())
				require.NoError(t, request.MarshalTo(wire))
				parsed, err := message.Parse(wire)
				require.NoError(t, err)
				require.NoError(t, dispatch.HandleRequest(parsed, addr))
				var cause uint8
				if operation == "modification" {
					cause, err = transport.rsp.(*message.SessionModificationResponse).Cause.Cause()
				} else {
					cause, err = transport.rsp.(*message.SessionDeletionResponse).Cause.Cause()
				}
				require.NoError(t, err)
				if !tc.accept {
					require.Equal(t, ie.CauseRequestRejected, cause)
					require.Zero(t, backend.modifications+backend.deletions)
					require.Equal(t, tc.current, sess.ownershipGeneration)
					require.Same(t, owner, sess.association)
					require.Equal(t, uint64(100), sess.RemoteID)
					require.Contains(t, sess.FARIDs, uint32(7))
					got, err := node.Session(sess.LocalID)
					require.NoError(t, err)
					require.Same(t, sess, got)
					return
				}
				require.Equal(t, ie.CauseRequestAccepted, cause)
				require.Equal(t, tc.wantGeneration, sess.ownershipGeneration)
				if tc.wantGeneration != 0 && !tc.disabled && !tc.nonSet {
					require.Equal(t, sess.controlVersion, sess.ownershipGenerationControlVersion)
				}
				if tc.backup {
					require.Same(t, backup, sess.association)
					require.Equal(t, uint64(200), sess.RemoteID)
					require.True(t, sess.matchesControlAddress(backupAddr))
				}
				if operation == "modification" {
					require.Equal(t, 1, backend.modifications)
					require.Zero(t, backend.deletions)
				} else {
					require.Equal(t, 1, backend.deletions)
					require.Zero(t, backend.modifications)
					_, err := node.Session(sess.LocalID)
					require.Error(t, err)
				}
			})
		}
	}
}

func TestEstablishmentRecordsGeneration(t *testing.T) {
	for _, tc := range []struct {
		name       string
		fields     []*ie.IE
		disabled   bool
		nonSet     bool
		generation uint64
		reject     bool
	}{
		{name: "initial generation", fields: []*ie.IE{newTakeoverGenerationIE(fencingEnterprise, 9)}, generation: 9},
		{name: "legacy without generation"},
		{name: "other enterprise", fields: []*ie.IE{newTakeoverGenerationIE(fencingEnterprise+1, 9)}},
		{name: "zero generation rejected", fields: []*ie.IE{newTakeoverGenerationIE(fencingEnterprise, 0)}, reject: true},
		{name: "duplicates rejected", fields: []*ie.IE{
			newTakeoverGenerationIE(fencingEnterprise, 9), newTakeoverGenerationIE(fencingEnterprise, 9),
		}, reject: true},
		{name: "disabled", fields: []*ie.IE{newTakeoverGenerationIE(fencingEnterprise, 9)}, disabled: true},
		{name: "non Set", fields: []*ie.IE{newTakeoverGenerationIE(fencingEnterprise, 9)}, nonSet: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := newTestPfcpServer().dispatcher.node
			node.takeoverEnterpriseID = fencingEnterprise
			if tc.disabled {
				node.takeoverEnterpriseID = 0
			}
			addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 8805}
			owner := node.EstablishAssociation("smf.example.org", addr)
			if !tc.nonSet {
				owner.smfSet = takeoverSetID
			}
			backend := &fencingDatapath{}
			node.newDatapath = func(uint64) forwarder.SessionDatapath { return backend }
			transport := &messageTransportMock{}
			dispatch := newDispatcher(node, transport, node.log)
			fields := append([]*ie.IE{newIeNodeID(owner.PeerNodeID), ie.NewFSEID(100, addr.IP, nil)}, tc.fields...)
			req := message.NewSessionEstablishmentRequest(0, 0, 0, 1, 0, fields...)
			wire := make([]byte, req.MarshalLen())
			require.NoError(t, req.MarshalTo(wire))
			parsed, err := message.Parse(wire)
			require.NoError(t, err)
			require.NoError(t, dispatch.HandleRequest(parsed, addr))
			rsp := transport.rsp.(*message.SessionEstablishmentResponse)
			cause, err := rsp.Cause.Cause()
			require.NoError(t, err)
			if tc.reject {
				require.Equal(t, ie.CauseRequestRejected, cause)
				require.Zero(t, backend.establishments)
				require.Empty(t, node.sessions.sessions)
				return
			}
			require.Equal(t, ie.CauseRequestAccepted, cause)
			require.Equal(t, 1, backend.establishments)
			fseid, err := rsp.UPFSEID.FSEID()
			require.NoError(t, err)
			sess, err := node.Session(fseid.SEID)
			require.NoError(t, err)
			require.Equal(t, tc.generation, sess.ownershipGeneration)
			require.Equal(t, sess.controlVersion, sess.ownershipGenerationControlVersion)
			require.Same(t, owner, sess.association)
			require.Equal(t, uint64(100), sess.RemoteID)
			require.True(t, sess.matchesControlAddress(addr))
			if tc.generation != 0 {
				missing := message.NewSessionModificationRequest(0, 0, sess.LocalID, 2, 0)
				require.NoError(t, dispatch.HandleRequest(missing, addr))
				cause, err = transport.rsp.(*message.SessionModificationResponse).Cause.Cause()
				require.NoError(t, err)
				require.Equal(t, ie.CauseRequestRejected, cause)
				require.Zero(t, backend.modifications)
			}
			// The recorded generation must immediately authorize an ordinary write.
			modification := message.NewSessionModificationRequest(0, 0, sess.LocalID, 3, 0, tc.fields...)
			require.NoError(t, dispatch.HandleRequest(modification, addr))
			cause, err = transport.rsp.(*message.SessionModificationResponse).Cause.Cause()
			require.NoError(t, err)
			require.Equal(t, ie.CauseRequestAccepted, cause)
			deletion := message.NewSessionDeletionRequest(0, 0, sess.LocalID, 4, 0, tc.fields...)
			require.NoError(t, dispatch.HandleRequest(deletion, addr))
			cause, err = transport.rsp.(*message.SessionDeletionResponse).Cause.Cause()
			require.NoError(t, err)
			require.Equal(t, ie.CauseRequestAccepted, cause)
		})
	}
}

func TestGenerationFencingSurvivesFailuresAndDeletionReplay(t *testing.T) {
	ownerAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 8805}
	backupAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 3), Port: 8805}
	node := newTestPfcpServer().dispatcher.node
	node.takeoverEnterpriseID = fencingEnterprise
	owner := node.EstablishAssociation("smf-a.example.org", ownerAddr)
	backup := node.EstablishAssociation("smf-b.example.org", backupAddr)
	owner.smfSet, backup.smfSet = takeoverSetID, takeoverSetID
	backend := &fencingDatapath{failModify: true}
	sess := node.CreateSession(owner, 100)
	sess.datapath = backend
	sess.controlAddress = ownerAddr
	sess.ownershipGeneration = 5
	sess.FARIDs[7] = &rules.FARConfig{FARID: 7}
	transport := &messageTransportMock{}
	dispatch := newDispatcher(node, transport, node.log)
	modification := message.NewSessionModificationRequest(0, 0, sess.LocalID, 1, 0,
		newIeNodeID(backup.PeerNodeID), ie.NewFSEID(200, backupAddr.IP, nil),
		newTakeoverGenerationIE(fencingEnterprise, 6))
	require.NoError(t, dispatch.HandleRequest(modification, backupAddr))
	cause, err := transport.rsp.(*message.SessionModificationResponse).Cause.Cause()
	require.NoError(t, err)
	require.Equal(t, ie.CauseRuleCreationModificationFailure, cause)
	require.Equal(t, uint64(5), sess.ownershipGeneration)
	require.Same(t, owner, sess.association)
	require.Equal(t, uint64(100), sess.RemoteID)
	backend.failModify = false
	require.NoError(t, dispatch.HandleRequest(modification, backupAddr))
	cause, err = transport.rsp.(*message.SessionModificationResponse).Cause.Cause()
	require.NoError(t, err)
	require.Equal(t, ie.CauseRequestAccepted, cause)
	require.Equal(t, uint64(6), sess.ownershipGeneration)
	require.Same(t, backup, sess.association)

	deleteRequest := func(addr net.Addr, want uint8, fields ...*ie.IE) {
		t.Helper()
		req := message.NewSessionDeletionRequest(0, 0, sess.LocalID, 2, 0, fields...)
		require.NoError(t, dispatch.HandleRequest(req, addr))
		cause, err := transport.rsp.(*message.SessionDeletionResponse).Cause.Cause()
		require.NoError(t, err)
		require.Equal(t, want, cause)
	}
	backend.failCleanup = true
	deleteRequest(ownerAddr, ie.CauseSystemFailure, newIeNodeID(owner.PeerNodeID),
		ie.NewFSEID(300, ownerAddr.IP, nil), newTakeoverGenerationIE(fencingEnterprise, 7))
	require.Equal(t, uint64(7), sess.ownershipGeneration)
	require.Equal(t, uint64(300), sess.RemoteID)
	require.Same(t, owner, sess.association)
	require.True(t, sess.closing)
	require.Equal(t, 1, backend.deletions)
	deleteRequest(ownerAddr, ie.CauseRequestRejected)
	deleteRequest(ownerAddr, ie.CauseRequestRejected, newTakeoverGenerationIE(fencingEnterprise, 6))
	deleteRequest(backupAddr, ie.CauseRequestRejected, newTakeoverGenerationIE(fencingEnterprise, 7))
	require.Equal(t, 1, backend.deletions, "rejected retries cannot run cleanup")
	backend.failCleanup = false
	deleteRequest(ownerAddr, ie.CauseRequestAccepted, newTakeoverGenerationIE(fencingEnterprise, 7))
	require.Equal(t, 2, backend.deletions)
	_, err = node.Session(sess.LocalID)
	require.Error(t, err)
	deleteRequest(ownerAddr, ie.CauseRequestAccepted, newTakeoverGenerationIE(fencingEnterprise, 7))
	deleteRequest(ownerAddr, ie.CauseRequestRejected)
	deleteRequest(ownerAddr, ie.CauseRequestRejected, newTakeoverGenerationIE(fencingEnterprise, 6))
	deleteRequest(ownerAddr, ie.CauseRequestRejected, newTakeoverGenerationIE(fencingEnterprise, 8))
	deleteRequest(ownerAddr, ie.CauseRequestRejected, newTakeoverGenerationIE(fencingEnterprise, 7),
		newTakeoverGenerationIE(fencingEnterprise, 7))
	deleteRequest(backupAddr, ie.CauseRequestRejected, newTakeoverGenerationIE(fencingEnterprise, 7))
	require.Equal(t, 2, backend.deletions, "completed deletion replies cannot rerun cleanup")
}
