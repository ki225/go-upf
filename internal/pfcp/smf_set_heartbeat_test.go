package pfcp

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/internal/forwarder"
	"github.com/free5gc/go-upf/internal/rules"
	"github.com/free5gc/go-upf/pkg/factory"
)

func TestSMFSetAssociationSetupRespectsSessionRetention(t *testing.T) {
	group := func(fields ...*ie.IE) *ie.IE {
		return ie.NewGroupedIE(ie.PFCPSessionRetentionInformation, fields...)
	}
	for _, tc := range []struct {
		name      string
		retention *ie.IE
		keep      [2]bool
	}{
		{name: "without retention IE"},
		{name: "retain all", retention: group(), keep: [2]bool{true, true}},
		{name: "retain listed CP entity", retention: group(ie.NewCPPFCPEntityIPAddress(nil, net.ParseIP("2001:db8::1"))),
			keep: [2]bool{true, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, datapath, old, peer := newPeerGuardFixture(t, "127.0.0.2")
			node := server.dispatcher.node
			node.smfSetHeartbeatInterval = time.Second
			node.smfSetReportFailover = true
			node.smfSets = map[string]map[string]string{takeoverSetID: {old.PeerNodeID: "127.0.0.2"}}
			old.smfSet = takeoverSetID
			sessions := []*Session{node.CreateSession(old, 100), node.CreateSession(old, 200)}
			for _, session := range sessions {
				session.FARIDs[7] = &rules.FARConfig{FARID: 7}
			}
			sessions[0].controlAddress = &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 8805}
			sessions[0].controlFSEID = ie.NewFSEID(100, net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1"))
			fields := []*ie.IE{ie.NewNodeIDHeuristic(old.PeerNodeID), ie.NewRecoveryTimeStamp(time.Now()),
				ie.NewCPFunctionFeatures(cpFeatureMPAS), takeoverSetIE(takeoverSetID)}
			if tc.retention != nil {
				fields = append(fields, tc.retention)
			}
			request := message.NewAssociationSetupRequest(99, fields...)
			reply := exchangePeerGuardRequest(t, server, peer, request).(*message.AssociationSetupResponse)
			cause, err := reply.Cause.Cause()
			require.NoError(t, err)
			require.Equal(t, ie.CauseRequestAccepted, cause)
			current, ok := node.Association(old.PeerNodeID)
			require.True(t, ok)
			require.NotSame(t, old, current)
			require.Equal(t, takeoverSetID, current.smfSet)
			kept := 0
			for i, session := range sessions {
				got, err := node.Session(session.LocalID)
				if tc.keep[i] {
					kept++
					require.NoError(t, err)
					require.Same(t, session, got)
					require.Same(t, current, got.association)
				} else {
					require.Error(t, err)
				}
			}
			require.Equal(t, len(sessions)-kept, datapath.deletions)
			if kept == 0 {
				require.Nil(t, reply.PFCPASRspFlags)
			} else {
				require.True(t, reply.PFCPASRspFlags.HasPSREI())
				require.Equal(t, "192.0.2.1", sessions[0].controlAddress.IP.String())
			}
		})
	}
}

func TestSMFSetRestartCleansOnlyRestartedPeer(t *testing.T) {
	server, datapath, a, peer := newPeerGuardFixture(t, "127.0.0.2")
	node := server.dispatcher.node
	node.smfSetHeartbeatInterval = time.Second
	b, ok := node.Association("127.0.0.3")
	require.True(t, ok)
	a.smfSet, b.smfSet = takeoverSetID, takeoverSetID
	old := node.CreateSession(a, 100)
	old.FARIDs[1] = &rules.FARConfig{FARID: 1}
	survivor := node.CreateSession(b, 200)
	survivor.FARIDs[2] = &rules.FARConfig{FARID: 2}
	now := time.Now()
	for i, timestamp := range []time.Time{now, now.Add(time.Second)} {
		request := message.NewHeartbeatRequest(uint32(i+1), ie.NewRecoveryTimeStamp(timestamp), nil)
		require.IsType(t, &message.HeartbeatResponse{}, exchangePeerGuardRequest(t, server, peer, request))
	}
	_, ok = node.Association(a.PeerNodeID)
	require.False(t, ok)
	_, err := node.Session(old.LocalID)
	require.Error(t, err)
	_, err = node.Session(survivor.LocalID)
	require.NoError(t, err)
	require.Equal(t, 1, datapath.deletions)
}

func TestSMFSetRestorationWaitsForAllAssociations(t *testing.T) {
	server, datapath, a, peer := newPeerGuardFixture(t, "127.0.0.3")
	node := server.dispatcher.node
	node.smfSetReportFailover = true
	node.smfSetHeartbeatInterval = time.Second
	b, found := node.Association("127.0.0.3")
	require.True(t, found)
	a.smfSet, b.smfSet = takeoverSetID, takeoverSetID
	unrelated := node.EstablishAssociation("other", &net.UDPAddr{IP: net.ParseIP("127.0.0.4")})
	unrelated.smfSet = "other.example.org"
	aSession := node.CreateSession(a, 100)
	aSession.FARIDs[7] = &rules.FARConfig{FARID: 7}
	bSession := node.CreateSession(b, 200)
	bSession.FARIDs[8] = &rules.FARConfig{FARID: 8}
	otherSession := node.CreateSession(unrelated, 300)
	otherSession.FARIDs[9] = &rules.FARConfig{FARID: 9}

	d := newDispatcher(node, &messageTransportMock{}, node.log)
	now := time.Now()
	d.probeSMFSets(now)
	aProbe, bProbe := a.heartbeat, b.heartbeat
	require.NotNil(t, aProbe)
	require.NotNil(t, bProbe)
	response := message.NewHeartbeatResponse(0, ie.NewRecoveryTimeStamp(now))
	require.NoError(t, d.HandleResponse(response, peer.LocalAddr(), bProbe))
	require.NoError(t, d.HandleRequestTimeout(aProbe, a.peerAddr))
	_, found = node.Association(a.PeerNodeID)
	require.False(t, found)
	_, found = node.Association(b.PeerNodeID)
	require.True(t, found)
	_, err := node.Session(aSession.LocalID)
	require.NoError(t, err)
	require.Zero(t, datapath.deletions)

	d.probeSMFSets(now.Add(2 * time.Second))
	require.NotNil(t, b.heartbeat)
	bProbe = b.heartbeat
	require.NoError(t, d.HandleRequestTimeout(bProbe, b.peerAddr))
	_, found = node.Association(b.PeerNodeID)
	require.False(t, found)
	_, err = node.Session(aSession.LocalID)
	require.Error(t, err)
	_, err = node.Session(bSession.LocalID)
	require.Error(t, err)
	_, err = node.Session(otherSession.LocalID)
	require.NoError(t, err)
	require.Equal(t, 2, datapath.deletions)
	require.NoError(t, d.HandleRequestTimeout(bProbe, b.peerAddr))
	require.Equal(t, 2, datapath.deletions)
}

func TestSMFSetHeartbeatOverUDP(t *testing.T) {
	server := NewPfcpServer(&factory.Config{Pfcp: &factory.Pfcp{
		Addr: "127.0.0.1", NodeID: "127.0.0.1", RetransTimeout: 150 * time.Millisecond,
		SMFSetReportFailover: true, SMFSetHeartbeatInterval: time.Second,
	}}, forwarder.Empty{})
	node := server.dispatcher.node
	node.newDatapath = func(uint64) forwarder.SessionDatapath { return &peerGuardDriver{} }
	a := node.EstablishAssociation("a", &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 8805})
	b := node.EstablishAssociation("b", &net.UDPAddr{IP: net.ParseIP("127.0.0.3"), Port: 8805})
	a.smfSet, b.smfSet = takeoverSetID, takeoverSetID
	session := node.CreateSession(a, 100)
	session.controlAddress = a.peerAddr.(*net.UDPAddr)
	session.FARIDs[7] = &rules.FARConfig{FARID: 7}
	bSocket, err := net.ListenUDP("udp4", b.peerAddr.(*net.UDPAddr))
	require.NoError(t, err)
	t.Cleanup(func() { _ = bSocket.Close() })
	server.conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	require.NoError(t, err)
	var workers sync.WaitGroup
	workers.Go(func() { server.serve(&workers) })
	stop := sync.OnceFunc(func() {
		server.Stop()
		workers.Wait()
		server.stopTrTimers()
	})
	t.Cleanup(stop)

	readHeartbeat := func() *message.HeartbeatRequest {
		require.NoError(t, bSocket.SetReadDeadline(time.Now().Add(5*time.Second)))
		buffer := make([]byte, 2048)
		length, _, readErr := bSocket.ReadFromUDP(buffer)
		require.NoError(t, readErr)
		packet, parseErr := message.Parse(buffer[:length])
		require.NoError(t, parseErr)
		probe, ok := packet.(*message.HeartbeatRequest)
		require.True(t, ok)
		require.NotNil(t, probe.RecoveryTimeStamp)
		return probe
	}
	first := readHeartbeat()
	reply := message.NewHeartbeatResponse(first.Sequence(), ie.NewRecoveryTimeStamp(time.Now()))
	wire := make([]byte, reply.MarshalLen())
	require.NoError(t, reply.MarshalTo(wire))
	_, err = bSocket.WriteToUDP(wire, server.conn.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	second := readHeartbeat()
	require.NotEqual(t, first.Sequence(), second.Sequence())
	// B stops replying. The two consecutive probes have different transaction
	// IDs, proving the first response completed its transaction.
	time.Sleep(350 * time.Millisecond)
	stop()
	_, ok := node.Association(a.PeerNodeID)
	require.False(t, ok)
	_, ok = node.Association(b.PeerNodeID)
	require.False(t, ok)
	_, err = node.Session(session.LocalID)
	require.Error(t, err)
}

func TestSMFRecoveryTimestampIsPerEntity(t *testing.T) {
	server, datapath, association, primary := newPeerGuardFixture(t, "127.0.0.2")
	node := server.dispatcher.node
	node.smfSetReportFailover = true
	node.smfSetHeartbeatInterval = time.Second
	association.smfSet = takeoverSetID
	differentEntity := netip.MustParseAddr("127.0.0.4")
	association.reportAlternatives = []reportAlternative{{address: differentEntity}}
	alternate, err := net.ListenUDP("udp4", &net.UDPAddr{IP: differentEntity.AsSlice()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, alternate.Close()) })

	primarySession := node.CreateSession(association, 100)
	primarySession.controlFSEID = ie.NewFSEID(100, net.ParseIP("127.0.0.2"), nil)
	alternateSession := node.CreateSession(association, 200)
	alternateSession.controlFSEID = ie.NewFSEID(200, differentEntity.AsSlice(), nil)

	now := time.Now()
	heartbeat := func(peer *net.UDPConn, sequence uint32, recovery time.Time) {
		request := message.NewHeartbeatRequest(sequence, ie.NewRecoveryTimeStamp(recovery), nil)
		require.IsType(t, &message.HeartbeatResponse{}, exchangePeerGuardRequest(t, server, peer, request))
	}
	heartbeat(primary, 1, now)
	heartbeat(alternate, 2, now.Add(time.Second))
	require.Zero(t, datapath.deletions)
	heartbeat(alternate, 3, now.Add(2*time.Second))
	_, err = node.Session(alternateSession.LocalID)
	require.Error(t, err)
	_, err = node.Session(primarySession.LocalID)
	require.NoError(t, err)
	require.Equal(t, 1, datapath.deletions)
}

func TestSMFSetupAfterHeartbeatFailureRestoresRetainedMembership(t *testing.T) {
	for _, retain := range []bool{false, true} {
		t.Run(fmt.Sprintf("retain=%t", retain), func(t *testing.T) {
			server, datapath, a, peer := newPeerGuardFixture(t, "127.0.0.2")
			d := server.dispatcher
			node := d.node
			b, _ := node.Association("127.0.0.3")
			a.smfSet, b.smfSet = takeoverSetID, takeoverSetID
			node.smfSetHeartbeatInterval = time.Second
			node.smfSets = map[string]map[string]string{takeoverSetID: {a.PeerNodeID: "127.0.0.2"}}
			session := node.CreateSession(a, 100)
			session.controlFSEID = ie.NewFSEID(100, net.ParseIP("127.0.0.2"), nil)
			now := time.Now()
			heartbeat := func(seq uint32, stamp time.Time) {
				req := message.NewHeartbeatRequest(seq, ie.NewRecoveryTimeStamp(stamp), nil)
				require.IsType(t, &message.HeartbeatResponse{}, exchangePeerGuardRequest(t, server, peer, req))
			}

			heartbeat(1, now)
			d.failSMFSetAssociation(a)
			require.Contains(t, node.detachedAssociations, a)
			ies := []*ie.IE{ie.NewNodeIDHeuristic(a.PeerNodeID), ie.NewRecoveryTimeStamp(now.Add(time.Hour)),
				ie.NewCPFunctionFeatures(cpFeatureMPAS), takeoverSetIE(takeoverSetID)}
			if retain {
				ies = append(ies, ie.NewGroupedIE(ie.PFCPSessionRetentionInformation))
			}
			req := message.NewAssociationSetupRequest(2, ies...)
			reply := exchangePeerGuardRequest(t, server, peer, req).(*message.AssociationSetupResponse)
			require.NotContains(t, node.detachedAssociations, a)
			if retain {
				require.NotNil(t, reply.PFCPASRspFlags)
				require.True(t, reply.PFCPASRspFlags.HasPSREI())
				current, _ := node.Association(a.PeerNodeID)
				require.Same(t, current, session.association)
				require.Zero(t, datapath.deletions)
				heartbeat(3, now.Add(time.Second))
			} else {
				require.Nil(t, reply.PFCPASRspFlags)
			}
			_, err := node.Session(session.LocalID)
			require.Error(t, err)
			require.Equal(t, 1, datapath.deletions)
			require.Same(t, b, node.associations[b.PeerNodeID])
		})
	}
}
