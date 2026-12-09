package pfcp

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/internal/forwarder"
	"github.com/free5gc/go-upf/internal/report"
	"github.com/free5gc/go-upf/internal/rules"
	"github.com/free5gc/go-upf/pkg/factory"
)

const takeoverSetID = "setha.smfset.5gc.mnc093.mcc208.3gppnetwork.org"

func takeoverSetIE(id string) *ie.IE {
	wire := []byte{0}
	for _, label := range strings.Split(id, ".") {
		wire = append(wire, byte(len(label)))
		wire = append(wire, label...)
	}
	return ie.New(ie.SMFSetID, wire)
}

func TestSharedSMFEndpointRetainsSessionsOnAssociationUpdate(t *testing.T) {
	vip := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 8805}
	other := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 3), Port: 8805}
	node := newTestPfcpServer().dispatcher.node
	node.smfSets = map[string]map[string]string{takeoverSetID: {takeoverSetID: vip.IP.String()}}
	transport := &messageTransportMock{}
	dispatcher := newDispatcher(node, transport, node.log)
	const ssetFeature = 1 << 3
	setup := message.NewAssociationSetupRequest(1, newIeNodeID(takeoverSetID),
		ie.NewRecoveryTimeStamp(time.Now()), ie.NewCPFunctionFeatures(ssetFeature))

	require.NoError(t, dispatcher.HandleRequest(setup, other))
	cause, err := transport.rsp.(*message.AssociationSetupResponse).Cause.Cause()
	require.NoError(t, err)
	require.Equal(t, uint8(ie.CauseRequestRejected), cause)

	require.NoError(t, dispatcher.HandleRequest(setup, vip))
	cause, err = transport.rsp.(*message.AssociationSetupResponse).Cause.Cause()
	require.NoError(t, err)
	require.Equal(t, uint8(ie.CauseServiceNotSupported), cause)
	_, found := node.Association(takeoverSetID)
	require.False(t, found)

	node.ueIPv4Pools = map[string]*ueIPv4Pool{"internet": {}}
	require.NoError(t, dispatcher.HandleRequest(setup, vip))
	require.True(t, transport.rsp.(*message.AssociationSetupResponse).UPFunctionFeatures.HasSSET())
	association, found := node.Association(takeoverSetID)
	require.True(t, found)
	require.Equal(t, takeoverSetID, association.smfSet)
	session := node.CreateSession(association, 123)

	update := message.NewAssociationUpdateRequest(2, newIeNodeID(takeoverSetID))
	require.NoError(t, dispatcher.HandleRequest(update, vip))
	cause, err = transport.rsp.(*message.AssociationUpdateResponse).Cause.Cause()
	require.NoError(t, err)
	require.Equal(t, uint8(ie.CauseRequestAccepted), cause)
	require.True(t, transport.rsp.(*message.AssociationUpdateResponse).UPFunctionFeatures.HasSSET())
	current, found := node.Association(takeoverSetID)
	require.True(t, found)
	require.Same(t, association, current)
	require.Contains(t, current.sessionIDs, session.LocalID)
}

func TestIPv6ControlReportTransport(t *testing.T) {
	peer, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer peer.Close()

	cfg := &factory.Config{Pfcp: &factory.Pfcp{Addr: "::", NodeID: "127.0.0.1", RetransTimeout: time.Minute}}
	server := NewPfcpServer(cfg, forwarder.Empty{})
	server.listen = "[::]:0"
	server.conn, err = server.listenUDP()
	require.NoError(t, err)
	defer server.conn.Close()
	defer server.stopTrTimers()

	associationAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 8805}
	node := server.dispatcher.node
	association := node.EstablishAssociation("127.0.0.2", associationAddr)
	sess := node.CreateSession(association, 0x1234)
	controlAddr, controlSEID, valid := parseControlFSEID(ie.NewFSEID(0x5678, nil, net.IPv6loopback), associationAddr)
	require.True(t, valid)
	require.Equal(t, 8805, controlAddr.Port)
	controlAddr.Port = peer.LocalAddr().(*net.UDPAddr).Port // avoid competing for the fixed port in tests
	sess.applySessionControl(sessionControl{association: association, address: controlAddr, seid: controlSEID})
	server.dispatcher.ServeReport(&report.SessReport{SEID: sess.LocalID, Reports: []report.Report{
		report.DLDReport{PDRID: 1, Action: report.APPLY_ACT_NOCP},
	}})

	require.NoError(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
	packet := make([]byte, 4096)
	n, source, err := peer.ReadFromUDP(packet)
	require.NoError(t, err)
	require.Equal(t, "::1", source.IP.String())
	received, err := message.Parse(packet[:n])
	require.NoError(t, err)
	req, ok := received.(*message.SessionReportRequest)
	require.True(t, ok)
	require.Equal(t, uint64(0x5678), req.SEID())
}

type takeoverTestDatapath struct {
	forwarder.SessionDatapath
	refuseModification bool
}

func (d *takeoverTestDatapath) Modify(*rules.RuleChangeSet) (*forwarder.ApplyResult, error) {
	if d.refuseModification {
		return nil, errors.New("datapath refused modification")
	}
	return &forwarder.ApplyResult{}, nil
}

func (d *takeoverTestDatapath) Cleanup(rules *rules.RuleChangeSet) (*forwarder.ApplyResult, error) {
	return &forwarder.ApplyResult{Removed: forwarder.RemovedRules{FARs: rules.RemoveFARs}}, nil
}

func TestSMFSetTakeover(t *testing.T) {
	const ownerID, backupID, otherID = "smf-a.example.org", "smf-b.example.org", "smf-c.example.org"
	const otherSet = "setother.smfset.5gc.mnc093.mcc208.3gppnetwork.org"
	ownerAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 45780}
	backupAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 3), Port: 45781}
	outsider := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 4), Port: 45782}
	node := newTestPfcpServer().dispatcher.node
	node.smfSets = map[string]map[string]string{
		takeoverSetID: {ownerID: ownerAddr.IP.String(), backupID: backupAddr.IP.String()},
		otherSet:      {otherID: outsider.IP.String()},
	}
	transport := &messageTransportMock{}
	d := newDispatcher(node, transport, node.log)
	associate := func(id string, addr net.Addr, set *ie.IE, want uint8) {
		t.Helper()
		req := message.NewAssociationSetupRequest(1, newIeNodeID(id),
			ie.NewRecoveryTimeStamp(time.Now()), ie.NewCPFunctionFeatures(cpFeatureMPAS), set)
		require.NoError(t, d.HandleRequest(req, addr))
		rsp, ok := transport.rsp.(*message.AssociationSetupResponse)
		require.True(t, ok)
		cause, err := rsp.Cause.Cause()
		require.NoError(t, err)
		require.Equal(t, want, cause)
		if want == ie.CauseRequestAccepted {
			require.False(t, rsp.UPFunctionFeatures.HasMPAS(), "full MPAS is not yet advertised")
		}
	}
	associate(ownerID, ownerAddr, takeoverSetIE(takeoverSetID), ie.CauseRequestAccepted)
	associate(backupID, outsider, takeoverSetIE(takeoverSetID), ie.CauseRequestRejected)
	associate(backupID, backupAddr, ie.NewSMFSetID(takeoverSetID), ie.CauseMandatoryIEIncorrect)
	associate(backupID, backupAddr, takeoverSetIE(takeoverSetID), ie.CauseRequestAccepted)
	associate(otherID, outsider, takeoverSetIE(otherSet), ie.CauseRequestAccepted)
	owner, _ := node.Association(ownerID)
	backup, _ := node.Association(backupID)
	sess := node.CreateSession(owner, 0x1234)
	sibling := node.CreateSession(owner, 0x2000)
	node.CreateSession(backup, 0x8888)
	sess.FARIDs[7] = &rules.FARConfig{FARID: 7}
	backend := &takeoverTestDatapath{refuseModification: true}
	sess.datapath = backend
	// Bind an outstanding report to the old controller before requesting takeover.
	require.NoError(t, d.serveDLDReport(ownerAddr, sess.LocalID, 1))
	oldReport := transport.req
	modify := func(addr net.Addr, want uint8, extras ...*ie.IE) *message.SessionModificationResponse {
		t.Helper()
		ies := append([]*ie.IE{ie.NewUpdateFAR(ie.NewFARID(7), ie.NewApplyAction(2))}, extras...)
		req := message.NewSessionModificationRequest(0, 0, sess.LocalID, 2, 0, ies...)
		require.NoError(t, d.HandleRequest(req, addr))
		rsp, ok := transport.rsp.(*message.SessionModificationResponse)
		require.True(t, ok)
		cause, err := rsp.Cause.Cause()
		require.NoError(t, err)
		require.Equal(t, want, cause)
		return rsp
	}
	modify(backupAddr, ie.CauseRequestRejected)
	modify(backupAddr, ie.CauseRequestRejected, newIeNodeID(ownerID))
	modify(outsider, ie.CauseRequestRejected, newIeNodeID(otherID))
	modify(backupAddr, ie.CauseRequestRejected, newIeNodeID(backupID),
		ie.NewFSEID(0x8888, backupAddr.IP, nil))
	modify(backupAddr, ie.CauseMandatoryIEIncorrect, newIeNodeID(backupID),
		ie.NewFSEID(0x5678, nil, nil))
	// A rejected datapath operation must leave A's membership and report route intact.
	backupReportIP := net.ParseIP("127.0.0.5")
	modify(backupAddr, ie.CauseRuleCreationModificationFailure, newIeNodeID(backupID),
		ie.NewFSEID(0x5678, backupReportIP, nil))
	require.Same(t, owner, sess.association)
	require.Contains(t, owner.sessionIDs, sess.LocalID)
	require.NotContains(t, backup.sessionIDs, sess.LocalID)
	require.Equal(t, uint64(0x1234), sess.RemoteID)
	backend.refuseModification = false
	rsp := modify(backupAddr, ie.CauseRequestAccepted, newIeNodeID(backupID),
		ie.NewFSEID(0x5678, backupReportIP, nil))
	require.Equal(t, uint64(0x5678), rsp.SEID())
	require.Same(t, backup, sess.association)
	require.Same(t, owner, sibling.association)
	require.Same(t, backend, sess.datapath)
	require.NotContains(t, owner.sessionIDs, sess.LocalID)
	require.Contains(t, backup.sessionIDs, sess.LocalID)
	modify(ownerAddr, ie.CauseRequestRejected)

	reportEvent := &report.SessReport{SEID: sess.LocalID, Reports: []report.Report{
		report.DLDReport{PDRID: 1, Action: report.APPLY_ACT_NOCP},
	}}
	d.ServeReport(reportEvent)
	require.Equal(t, uint64(0x5678), transport.req.SEID())
	require.Equal(t, "127.0.0.5:8805", transport.reqAddr.String())
	backupOldReport, backupOldAddress := transport.req, transport.reqAddr
	modify(backupOldAddress, ie.CauseNoEstablishedPFCPAssociation, newIeNodeID(backupID))
	stale := message.NewSessionReportResponse(0, 0, 0, 3, 0, ie.NewCause(ie.CauseSessionContextNotFound))
	require.NoError(t, d.HandleResponse(stale, ownerAddr, oldReport))
	_, err := node.Session(sess.LocalID)
	require.NoError(t, err)

	// The current controller can update its CP F-SEID without changing association.
	backupIPv6 := net.ParseIP("2001:db8::2")
	backend.refuseModification = true
	modify(backupAddr, ie.CauseRuleCreationModificationFailure, ie.NewFSEID(0x6790, nil, backupIPv6))
	d.ServeReport(reportEvent)
	require.Equal(t, uint64(0x5678), transport.req.SEID())
	require.Equal(t, "127.0.0.5:8805", transport.reqAddr.String())
	backend.refuseModification = false
	rsp = modify(backupAddr, ie.CauseRequestAccepted, ie.NewFSEID(0x6790, nil, backupIPv6))
	require.Equal(t, uint64(0x6790), rsp.SEID())
	require.Same(t, backup, sess.association)
	d.ServeReport(reportEvent)
	require.Equal(t, uint64(0x6790), transport.req.SEID())
	require.Equal(t, "[2001:db8::2]:8805", transport.reqAddr.String())
	resolved, err := node.FindSessionByRemoteSEID(0x6790, transport.reqAddr)
	require.NoError(t, err)
	require.Same(t, sess, resolved)
	require.NoError(t, d.HandleResponse(stale, backupOldAddress, backupOldReport))
	_, err = node.Session(sess.LocalID)
	require.NoError(t, err)

	deleteReq := message.NewSessionDeletionRequest(0, 0, sess.LocalID, 4, 0)
	require.NoError(t, d.HandleRequest(deleteReq, ownerAddr))
	del := transport.rsp.(*message.SessionDeletionResponse)
	cause, err := del.Cause.Cause()
	require.NoError(t, err)
	require.Equal(t, ie.CauseRequestRejected, cause)
	require.NoError(t, d.HandleRequest(deleteReq, backupAddr))
	del = transport.rsp.(*message.SessionDeletionResponse)
	cause, err = del.Cause.Cause()
	require.NoError(t, err)
	require.Equal(t, ie.CauseRequestAccepted, cause)
	require.Equal(t, uint64(0x6790), del.SEID())
	_, err = node.Session(sess.LocalID)
	require.Error(t, err)
	_, err = node.Session(sibling.LocalID)
	require.NoError(t, err)
}

func TestFencedTakeoverRejectsDelayedTransfers(t *testing.T) {
	const enterprise = 32473 // documentation enterprise number for the fixture
	nodes := []string{"smf-a.example.org", "smf-b.example.org", "smf-c.example.org"}
	addrs := []*net.UDPAddr{
		{IP: net.IPv4(127, 0, 0, 2), Port: 8805},
		{IP: net.IPv4(127, 0, 0, 3), Port: 8805},
		{IP: net.IPv4(127, 0, 0, 4), Port: 8805},
	}
	node := newTestPfcpServer().dispatcher.node
	node.smfSets = map[string]map[string]string{takeoverSetID: {}}
	node.takeoverEnterpriseID = enterprise
	transport := &messageTransportMock{}
	dispatch := newDispatcher(node, transport, node.log)
	for i, id := range nodes {
		node.smfSets[takeoverSetID][id] = addrs[i].IP.String()
		req := message.NewAssociationSetupRequest(1, newIeNodeID(id),
			ie.NewRecoveryTimeStamp(time.Now()), ie.NewCPFunctionFeatures(cpFeatureMPAS), takeoverSetIE(takeoverSetID))
		require.NoError(t, dispatch.HandleRequest(req, addrs[i]))
		rsp := transport.rsp.(*message.AssociationSetupResponse)
		require.Equal(t, []*ie.IE{newTakeoverGenerationIE(enterprise, 0)}, rsp.IEs)
	}
	owner, _ := node.Association(nodes[0])
	sess := node.CreateSession(owner, 100)
	sess.datapath = &takeoverTestDatapath{}

	modify := func(peer int, want uint8, ies ...*ie.IE) *message.SessionModificationResponse {
		t.Helper()
		req := message.NewSessionModificationRequest(0, 0, sess.LocalID, 2, 0, ies...)
		wire := make([]byte, req.MarshalLen())
		require.NoError(t, req.MarshalTo(wire))
		parsed, err := message.Parse(wire)
		require.NoError(t, err)
		require.NoError(t, dispatch.HandleRequest(parsed, addrs[peer]))
		rsp := transport.rsp.(*message.SessionModificationResponse)
		cause, err := rsp.Cause.Cause()
		require.NoError(t, err)
		require.Equal(t, want, cause)
		return rsp
	}
	fenced := func(peer int, generation, cpSEID uint64, want uint8) {
		t.Helper()
		rsp := modify(peer, want, newIeNodeID(nodes[peer]), ie.NewFSEID(cpSEID, addrs[peer].IP, nil),
			newTakeoverGenerationIE(enterprise, generation))
		if want == ie.CauseRequestAccepted {
			require.Equal(t, []*ie.IE{newTakeoverGenerationIE(enterprise, generation)}, rsp.IEs)
		}
	}
	fenced(1, 2, 200, ie.CauseRequestAccepted)
	fenced(1, 2, 200, ie.CauseRequestAccepted)
	fenced(2, 3, 300, ie.CauseRequestAccepted)
	fenced(1, 2, 200, ie.CauseRequestRejected)
	fenced(1, 3, 200, ie.CauseRequestRejected)
	fenced(2, 3, 301, ie.CauseRequestRejected)
	require.Equal(t, uint64(3), sess.ownershipGeneration)
	require.Equal(t, nodes[2], sess.association.PeerNodeID)
	require.Equal(t, uint64(300), sess.RemoteID)

	require.NoError(t, dispatch.HandleRequest(message.NewSessionDeletionRequest(0, 0, sess.LocalID, 3, 0), addrs[1]))
	cause, err := transport.rsp.(*message.SessionDeletionResponse).Cause.Cause()
	require.NoError(t, err)
	require.Equal(t, ie.CauseRequestRejected, cause)

	// A same-set SMF can take over with only its Node ID after a fenced transfer.
	rsp := modify(0, ie.CauseRequestAccepted, newIeNodeID(nodes[0]))
	require.Empty(t, rsp.IEs)
	require.Equal(t, nodes[0], sess.association.PeerNodeID)
	require.Equal(t, uint64(300), sess.RemoteID)

	// A different PEN is an unknown optional IE. A standard takeover may also
	// supply a new CP F-SEID without requesting the generation extension.
	rsp = modify(1, ie.CauseRequestAccepted, newIeNodeID(nodes[1]), ie.NewFSEID(201, addrs[1].IP, nil),
		newTakeoverGenerationIE(enterprise+1, 1))
	require.Empty(t, rsp.IEs)
	require.Equal(t, nodes[1], sess.association.PeerNodeID)
	require.Equal(t, uint64(201), sess.RemoteID)

	// The current SMF may update the CP F-SEID directly under §5.22.3 item 4.
	modify(1, ie.CauseRequestAccepted, ie.NewFSEID(202, addrs[1].IP, nil))
	require.Equal(t, uint64(202), sess.RemoteID)
	fenced(1, 0, 202, ie.CauseRequestRejected)
	fenced(1, 2, 200, ie.CauseRequestRejected)
	fenced(1, 3, 202, ie.CauseRequestRejected)
	fenced(2, 3, 300, ie.CauseRequestRejected)
	require.Equal(t, uint64(3), sess.ownershipGeneration)
	require.Equal(t, nodes[1], sess.association.PeerNodeID)
}
