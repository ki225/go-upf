package pfcp

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

func TestSessionReportPrefersAdvertisedPFCPAddresses(t *testing.T) {
	const ownerID = "smf-a.example.org"
	a := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 8805}
	b := &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 8805}
	ordinary := net.ParseIP("192.0.2.3")
	preferred1 := net.ParseIP("192.0.2.4")
	preferred2 := net.ParseIP("192.0.2.5")
	foreign := net.ParseIP("192.0.2.6")
	ipv6 := net.ParseIP("2001:db8::1")
	preferred := func(ip net.IP) *ie.IE {
		field := ie.NewAlternativeSMFIPAddress(ip.To4(), nil)
		if ip.To4() == nil {
			field = ie.NewAlternativeSMFIPAddress(nil, ip)
		}
		field.Payload[0] |= 1 << 2 // PPE, TS 29.244 §8.2.129
		return field
	}
	node := newTestPfcpServer().dispatcher.node
	node.smfSetReportFailover = true
	node.pfcpIPv4Only = true
	node.smfSets = map[string]map[string]string{
		takeoverSetID:       {ownerID: a.IP.String(), "smf-b.example.org": b.IP.String()},
		"other.example.org": {"smf-c.example.org": foreign.String()},
	}
	transport := &messageTransportMock{}
	d := newDispatcher(node, transport, node.log)
	dispatch := func(req message.Message, peer *net.UDPAddr) {
		t.Helper()
		wire := make([]byte, req.MarshalLen())
		require.NoError(t, req.MarshalTo(wire))
		parsed, err := message.Parse(wire)
		require.NoError(t, err)
		require.NoError(t, d.HandleRequest(parsed, peer))
	}
	setup := func(id string, peer *net.UDPAddr, alternatives ...*ie.IE) {
		t.Helper()
		ies := []*ie.IE{newIeNodeID(id), ie.NewRecoveryTimeStamp(time.Now()),
			ie.NewCPFunctionFeatures(cpFeatureMPAS), takeoverSetIE(takeoverSetID)}
		dispatch(message.NewAssociationSetupRequest(1, append(ies, alternatives...)...), peer)
		cause, err := transport.rsp.(*message.AssociationSetupResponse).Cause.Cause()
		require.NoError(t, err)
		require.Equal(t, ie.CauseRequestAccepted, cause)
	}
	setup(ownerID, a, ie.NewAlternativeSMFIPAddress(ordinary.To4(), nil),
		preferred(ipv6), preferred(foreign), preferred(preferred1), preferred(preferred2))
	setup("smf-b.example.org", b)
	owner, ok := node.Association(ownerID)
	require.True(t, ok)
	sess := node.CreateSession(owner, 100)
	sess.datapath = &takeoverTestDatapath{}
	sess.controlAddress = a
	sess.controlFSEID = ie.NewFSEID(100, a.IP, nil)

	next := func(want net.IP) *net.UDPAddr {
		t.Helper()
		require.NoError(t, d.HandleRequestTimeout(transport.req, transport.reqAddr))
		peer := transport.reqAddr.(*net.UDPAddr)
		require.True(t, want.Equal(peer.IP), "got %s, want %s", peer.IP, want)
		req := transport.req.(*sessionReportRequest)
		require.Zero(t, req.SEID())
		require.Equal(t, sess.controlFSEID, req.OldCPFSEID)
		return peer
	}
	require.NoError(t, d.serveDLDReport(a, sess.LocalID, 7))
	next(preferred1)
	next(preferred2)
	next(ordinary)
	next(b.IP)

	update := func(peer *net.UDPAddr, want uint8, alternatives ...*ie.IE) {
		t.Helper()
		ies := append([]*ie.IE{newIeNodeID(ownerID)}, alternatives...)
		dispatch(message.NewAssociationUpdateRequest(2, ies...), peer)
		cause, err := transport.rsp.(*message.AssociationUpdateResponse).Cause.Cause()
		require.NoError(t, err)
		require.Equal(t, want, cause)
	}
	update(b, ie.CauseRequestRejected, preferred(b.IP))
	update(a, ie.CauseRequestAccepted, preferred(ordinary))
	update(a, ie.CauseRequestAccepted) // An update without the IE keeps the list.
	require.NoError(t, d.serveDLDReport(a, sess.LocalID, 7))
	alternate := next(ordinary)
	// The preferred endpoint is part of A's association. Its explicit N4
	// Modification can update the existing PFCP session without a new Setup.
	modify := message.NewSessionModificationRequest(0, 0, sess.LocalID, 3, 0,
		newIeNodeID(ownerID), ie.NewFSEID(101, ordinary.To4(), nil))
	dispatch(modify, alternate)
	cause, err := transport.rsp.(*message.SessionModificationResponse).Cause.Cause()
	require.NoError(t, err)
	require.Equal(t, ie.CauseRequestAccepted, cause)
	require.Same(t, owner, sess.association)
	require.Equal(t, uint64(101), sess.RemoteID)
	require.True(t, ordinary.Equal(sess.controlAddress.IP))

	// A different current CP F-SEID endpoint does not mark the associated
	// endpoint as tried before a Report is actually sent there.
	update(a, ie.CauseRequestAccepted, preferred(a.IP))
	require.NoError(t, d.serveDLDReport(alternate, sess.LocalID, 7))
	next(a.IP)
}

func TestSessionReportReselectsAssociatedSMFs(t *testing.T) {
	node := newTestPfcpServer().dispatcher.node
	node.smfSetReportFailover = true
	transport := &messageTransportMock{}
	d := newDispatcher(node, transport, node.log)
	a := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 8805}
	b := &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 8805}
	c := &net.UDPAddr{IP: net.ParseIP("192.0.2.3"), Port: 8805}
	other := &net.UDPAddr{IP: net.ParseIP("192.0.2.4"), Port: 8805}
	association := node.EstablishAssociation("a.example.org", a)
	association.smfSet = takeoverSetID
	backup := node.EstablishAssociation("b.example.org", b)
	backup.smfSet = takeoverSetID
	third := node.EstablishAssociation("c.example.org", c)
	third.smfSet = takeoverSetID
	node.EstablishAssociation("aa-other.example.org", other).smfSet = "different.example.org"

	sess := node.CreateSession(association, 100)
	oldIPv6 := net.ParseIP("2001:db8::1")
	sess.controlAddress = a
	sess.controlFSEID = ie.NewFSEID(100, a.IP, oldIPv6)
	require.NoError(t, d.serveDLDReport(a, sess.LocalID, 7))
	first := transport.req.(*sessionReportRequest)
	require.Equal(t, uint64(100), first.SEID())
	require.Nil(t, first.OldCPFSEID)

	require.NoError(t, d.HandleRequestTimeout(first, a))
	next := transport.req.(*sessionReportRequest)
	require.Equal(t, b, transport.reqAddr)
	require.Zero(t, next.SEID())
	require.Equal(t, uint64(100), first.SEID(), "do not mutate the original transaction")
	require.Equal(t, first.DownlinkDataReport, next.DownlinkDataReport)
	old, err := next.OldCPFSEID.FSEID()
	require.NoError(t, err)
	require.True(t, old.IPv4Address.Equal(a.IP))
	require.True(t, old.IPv6Address.Equal(oldIPv6))
	require.Equal(t, uint64(100), old.SEID)

	redirect := message.NewSessionReportResponse(0, 0, sess.LocalID, 0, 0,
		ie.NewCause(ie.CauseRedirectionRequested), ie.NewAlternativeSMFIPAddress(c.IP, nil))
	require.NoError(t, d.HandleResponse(redirect, b, next))
	forwarded := transport.req.(*sessionReportRequest)
	require.Equal(t, c.String(), transport.reqAddr.String())
	require.Equal(t, next.OldCPFSEID, forwarded.OldCPFSEID)
	accepted := message.NewSessionReportResponse(0, 0, sess.LocalID, 0, 0,
		ie.NewCause(ie.CauseRequestAccepted), ie.NewFSEID(300, c.IP, nil))
	require.NoError(t, d.HandleResponse(accepted, c, forwarded))
	require.Same(t, third, sess.association)
	require.Equal(t, uint64(300), sess.RemoteID)

	require.NoError(t, d.HandleRequestTimeout(next, b))
	require.Same(t, forwarded, transport.req, "the old timeout cannot redirect the report again")
	stale := message.NewSessionReportResponse(0, 0, 0, 0, 0, ie.NewCause(ie.CauseSessionContextNotFound))
	require.NoError(t, d.HandleResponse(stale, a, first))
	_, err = node.Session(sess.LocalID)
	require.NoError(t, err, "the old controller cannot remove the transferred session")
}

func TestSessionReportRedirectUsesOnlyIndicatedSameSetEndpoint(t *testing.T) {
	a := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 8805}
	aAlt := &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 8805}
	b := &net.UDPAddr{IP: net.ParseIP("192.0.2.3"), Port: 8805}
	other := &net.UDPAddr{IP: net.ParseIP("192.0.2.4"), Port: 8805}
	node := newTestPfcpServer().dispatcher.node
	node.smfSetReportFailover = true
	owner := node.EstablishAssociation("smf-a.example.org", a)
	owner.smfSet = takeoverSetID
	owner.updateReportAlternatives([]*ie.IE{ie.NewAlternativeSMFIPAddress(aAlt.IP, nil)})
	node.EstablishAssociation("smf-b.example.org", b).smfSet = takeoverSetID
	node.EstablishAssociation("smf-c.example.org", other).smfSet = "foreign.example.org"
	transport := &messageTransportMock{}
	d := newDispatcher(node, transport, node.log)
	sess := node.CreateSession(owner, 100)
	sess.controlAddress = aAlt
	sess.controlFSEID = ie.NewFSEID(100, aAlt.IP, net.ParseIP("2001:db8::10"))
	for _, tc := range []struct {
		name string
		ie   *ie.IE
		want *net.UDPAddr
	}{
		{name: "same SMF association endpoint", ie: ie.NewAlternativeSMFIPAddress(a.IP, nil), want: a},
		{name: "different SMF in the same set", ie: ie.NewAlternativeSMFIPAddress(b.IP, nil), want: b},
		{name: "missing target"},
		{name: "malformed target", ie: ie.New(ie.AlternativeSMFIPAddress, []byte{2, 192})},
		{name: "unassociated target", ie: ie.NewAlternativeSMFIPAddress(net.ParseIP("192.0.2.99"), nil)},
		{name: "different SMF set", ie: ie.NewAlternativeSMFIPAddress(other.IP, nil)},
		{name: "source redirects to itself", ie: ie.NewAlternativeSMFIPAddress(aAlt.IP, nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, d.serveDLDReport(aAlt, sess.LocalID, 7))
			initial := transport.req.(*sessionReportRequest)
			transport.req = nil
			redirect := message.NewSessionReportResponse(0, 0, sess.LocalID, 1, 0,
				ie.NewCause(ie.CauseRedirectionRequested))
			redirect.AlternativeSMFIPAddress = tc.ie
			require.NoError(t, d.HandleResponse(redirect, aAlt, initial))
			if tc.want == nil {
				require.Nil(t, transport.req, "do not substitute another same-set SMF for the redirect target")
				return
			}
			require.Equal(t, tc.want.String(), transport.reqAddr.String())
			request := transport.req.(*sessionReportRequest)
			require.Zero(t, request.SEID())
			require.Equal(t, sess.controlFSEID, request.OldCPFSEID)
			require.Equal(t, initial.DownlinkDataReport, request.DownlinkDataReport)
		})
	}
}

func TestSessionReportRedirectCanRetryTimedOutPeerWithoutLooping(t *testing.T) {
	a := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 8805}
	b := &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 8805}
	c := &net.UDPAddr{IP: net.ParseIP("192.0.2.3"), Port: 8805}
	dPeer := &net.UDPAddr{IP: net.ParseIP("192.0.2.4"), Port: 8805}
	node := newTestPfcpServer().dispatcher.node
	node.smfSetReportFailover = true
	owner := node.EstablishAssociation("a.example.org", a)
	owner.smfSet = takeoverSetID
	node.EstablishAssociation("b.example.org", b).smfSet = takeoverSetID
	node.EstablishAssociation("c.example.org", c).smfSet = takeoverSetID
	node.EstablishAssociation("d.example.org", dPeer).smfSet = takeoverSetID
	transport := &messageTransportMock{}
	d := newDispatcher(node, transport, node.log)
	sess := node.CreateSession(owner, 100)
	sess.controlAddress = a
	sess.controlFSEID = ie.NewFSEID(100, a.IP, nil)

	require.NoError(t, d.serveDLDReport(a, sess.LocalID, 7))
	require.NoError(t, d.HandleRequestTimeout(transport.req, a))
	require.Equal(t, b.String(), transport.reqAddr.String())
	require.NoError(t, d.HandleRequestTimeout(transport.req, b))
	require.Equal(t, c.String(), transport.reqAddr.String())
	redirect := message.NewSessionReportResponse(0, 0, sess.LocalID, 1, 0,
		ie.NewCause(ie.CauseRedirectionRequested), ie.NewAlternativeSMFIPAddress(b.IP, nil))
	require.NoError(t, d.HandleResponse(redirect, c, transport.req))
	require.Equal(t, b.String(), transport.reqAddr.String(), "follow the redirect even though B timed out earlier")
	redirected := transport.req.(*sessionReportRequest)
	require.Zero(t, redirected.SEID())
	require.Equal(t, sess.controlFSEID, redirected.OldCPFSEID)
	transport.req = nil
	redirect.AlternativeSMFIPAddress = ie.NewAlternativeSMFIPAddress(c.IP, nil)
	require.NoError(t, d.HandleResponse(redirect, b, redirected))
	require.Nil(t, transport.req, "stop the redirect loop even with another same-set SMF available")
}

func TestSessionReportFailoverKeepsSessionWhenAlternatesAreExhausted(t *testing.T) {
	node := newTestPfcpServer().dispatcher.node
	node.smfSetReportFailover = true
	transport := &messageTransportMock{}
	d := newDispatcher(node, transport, node.log)
	a := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 8805}
	b := &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 8805}
	owner := node.EstablishAssociation("a.example.org", a)
	owner.smfSet = takeoverSetID
	node.EstablishAssociation("b.example.org", b).smfSet = takeoverSetID
	sess := node.CreateSession(owner, 100)
	sess.controlAddress = a
	require.NoError(t, d.serveDLDReport(a, sess.LocalID, 7))
	require.NoError(t, d.HandleRequestTimeout(transport.req, a))
	last := transport.req
	unknown := message.NewSessionReportResponse(0, 0, 0, 0, 0, ie.NewCause(ie.CauseSessionContextNotFound))
	require.NoError(t, d.HandleResponse(unknown, b, last))
	require.Same(t, last, transport.req)
	_, err := node.Session(sess.LocalID)
	require.NoError(t, err)
}

func TestOutstandingUsageReportFollowsTransferredController(t *testing.T) {
	for _, tc := range []struct {
		name          string
		maxRetrans    uint8
		responseCause uint8
		alreadyAtB    bool
		wantRetry     bool
	}{
		{name: "next retry timer", maxRetrans: 3, wantRetry: true},
		{name: "final timeout", wantRetry: true},
		{name: "old controller has no context", responseCause: ie.CauseSessionContextNotFound, wantRetry: true},
		{name: "old controller acknowledged usage", responseCause: ie.CauseRequestAccepted},
		{name: "report already sent to the new controller", alreadyAtB: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := newTestPfcpServer()
			node := server.dispatcher.node
			node.smfSetReportFailover = true
			transport := &messageTransportMock{}
			d := newDispatcher(node, transport, node.log)
			server.dispatcher = d
			a := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 8805}
			b := &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 8805}
			owner := node.EstablishAssociation("a.example.org", a)
			owner.smfSet = takeoverSetID
			backup := node.EstablishAssociation("b.example.org", b)
			backup.smfSet = takeoverSetID

			sess := node.CreateSession(owner, 100)
			sess.controlAddress = a
			sess.controlFSEID = ie.NewFSEID(100, a.IP, nil)
			sess.datapath = &takeoverTestDatapath{}
			usage := ie.NewUsageReportWithinSessionReportRequest(
				ie.NewURRID(1), ie.NewURSEQN(4), ie.NewVolumeMeasurement(1, 1024, 0, 0, 0, 0, 0),
			)
			req := message.NewSessionReportRequest(0, 0, sess.RemoteID, 42, 0, ie.NewReportType(0, 0, 1, 0), usage)
			require.NoError(t, d.sendSessionReport(req, sess, a))
			if tc.alreadyAtB {
				require.NoError(t, d.HandleRequestTimeout(transport.req, a))
				require.Equal(t, b, transport.reqAddr)
			}
			pending := transport.req.(*sessionReportRequest)
			peer := transport.reqAddr
			transport.req = nil

			modify := message.NewSessionModificationRequest(0, 0, sess.LocalID, 23, 0,
				newIeNodeID(backup.PeerNodeID), ie.NewFSEID(200, b.IP, nil))
			require.NoError(t, d.HandleRequest(modify, b))
			require.Same(t, backup, sess.association)

			if tc.responseCause != 0 {
				seid := sess.LocalID
				ies := []*ie.IE{ie.NewCause(tc.responseCause)}
				if tc.responseCause == ie.CauseSessionContextNotFound {
					seid = 0
				} else {
					ies = append(ies, ie.NewFSEID(100, a.IP, nil))
				}
				response := message.NewSessionReportResponse(0, 0, seid, 42, 0, ies...)
				require.NoError(t, d.HandleResponse(response, a, pending))
			} else {
				tx := NewTxTransaction(server, peer, 42)
				tx.req = pending
				tx.maxRetrans = tc.maxRetrans
				server.txTrans[tx.id] = tx
				tx.handleTimeout()
				require.NotContains(t, server.txTrans, tx.id)
				require.Zero(t, tx.retransCount, "do not retransmit to the former controller")
			}

			require.Same(t, backup, sess.association)
			require.Equal(t, uint64(200), sess.RemoteID)
			if !tc.wantRetry {
				require.Nil(t, transport.req)
				return
			}
			require.Equal(t, b.String(), transport.reqAddr.String())
			retry := transport.req.(*sessionReportRequest)
			require.Equal(t, sess.controlVersion, retry.controlVersion)
			require.NotSame(t, pending.Header, retry.Header)
			require.Equal(t, uint64(100), pending.SEID())
			wire := make([]byte, retry.MarshalLen())
			require.NoError(t, retry.MarshalTo(wire))
			parsed, err := message.Parse(wire)
			require.NoError(t, err)
			report := parsed.(*message.SessionReportRequest)
			require.Equal(t, uint64(200), report.SEID())
			require.Nil(t, report.OldCPFSEID)
			require.Equal(t, []*ie.IE{usage}, report.UsageReport)
		})
	}
}
