package pfcp

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

func TestPFCPAllocatesAndReleasesUEIPv4(t *testing.T) {
	server, driver, _, peer := newPeerGuardFixture(t, "127.0.0.2")
	node := server.dispatcher.node
	node.ueIPv4Pools = map[string]*ueIPv4Pool{
		"internet": {prefix: netip.MustParsePrefix("10.61.0.0/30"), used: make(map[netip.Addr]bool)},
	}

	newPDI := func(flags uint8) *ie.IE {
		return ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceCore),
			ie.NewNetworkInstance("internet"), ie.NewUEIPAddress(flags, "", "", 0, 0))
	}
	establish := func(seq uint32, flags uint8) *message.SessionEstablishmentResponse {
		req := message.NewSessionEstablishmentRequest(0, 0, 0, seq, 0,
			ie.NewNodeIDHeuristic("127.0.0.2"), ie.NewFSEID(uint64(seq), net.IPv4(127, 0, 0, 2), nil),
			ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100), newPDI(flags)),
			ie.NewCreatePDR(ie.NewPDRID(2), ie.NewPrecedence(101), newPDI(flags)))
		return exchangePeerGuardRequest(t, server, peer, req).(*message.SessionEstablishmentResponse)
	}
	address := func(rsp *message.SessionEstablishmentResponse) string {
		cause, err := rsp.Cause.Cause()
		require.NoError(t, err)
		require.Equal(t, ie.CauseRequestAccepted, cause)
		require.Len(t, rsp.CreatedPDR, 2)
		first, err := rsp.CreatedPDR[0].UEIPAddress()
		require.NoError(t, err)
		second, err := rsp.CreatedPDR[1].UEIPAddress()
		require.NoError(t, err)
		require.True(t, first.IPv4Address.Equal(second.IPv4Address))
		return first.IPv4Address.String()
	}
	first := establish(1, ueIPChooseV4)
	require.Equal(t, "10.61.0.1", address(first))
	require.Equal(t, "10.61.0.2", address(establish(2, ueIPChooseV4)))
	seid, err := first.UPFSEID.FSEID()
	require.NoError(t, err)

	update := message.NewSessionModificationRequest(0, 0, seid.SEID, 3, 0,
		ie.NewUpdatePDR(ie.NewPDRID(1), newPDI(ueIPChooseV4)),
		ie.NewRemovePDR(ie.NewPDRID(2)))
	response := exchangePeerGuardRequest(t, server, peer, update).(*message.SessionModificationResponse)
	cause, err := response.Cause.Cause()
	require.NoError(t, err)
	require.Equal(t, ie.CauseRequestAccepted, cause)
	require.Len(t, response.CreatedPDR, 1)
	assigned, err := response.CreatedPDR[0].UEIPAddress()
	require.NoError(t, err)
	require.Equal(t, "10.61.0.1", assigned.IPv4Address.String())

	cause, err = establish(4, ueIPChooseV4).Cause.Cause()
	require.NoError(t, err)
	require.Equal(t, causeUEIPPoolExhausted, cause)
	cause, err = establish(5, ueIPChooseV6).Cause.Cause()
	require.NoError(t, err)
	require.Equal(t, ie.CauseServiceNotSupported, cause)
	require.Equal(t, 2, driver.establishments)

	deleteRequest := message.NewSessionDeletionRequest(0, 0, seid.SEID, 6, 0)
	deletion := exchangePeerGuardRequest(t, server, peer, deleteRequest).(*message.SessionDeletionResponse)
	cause, err = deletion.Cause.Cause()
	require.NoError(t, err)
	require.Equal(t, ie.CauseRequestAccepted, cause)
	require.Equal(t, "10.61.0.1", address(establish(7, ueIPChooseV4)))
}
