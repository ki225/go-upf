package pfcp

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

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
	require.Equal(t, c, transport.reqAddr)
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
