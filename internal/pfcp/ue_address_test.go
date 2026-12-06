package pfcp

import (
	"net"
	"net/netip"
	"testing"
	"time"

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
	require.Empty(t, response.CreatedPDR)
	require.Len(t, response.UpdatedPDR, 1)
	fields, err := response.UpdatedPDR[0].UpdatedPDR()
	require.NoError(t, err)
	require.Len(t, fields, 2)
	id, err := fields[0].PDRID()
	require.NoError(t, err)
	require.Equal(t, uint16(1), id)
	assigned, err := fields[1].UEIPAddress()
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

func TestPFCPAdvertisesUEIPOnlyWithIPv4Pools(t *testing.T) {
	server, _, _, peer := newPeerGuardFixture(t, "127.0.0.2")
	var firstOctet byte
	for _, enabled := range []bool{false, true} {
		if enabled {
			server.dispatcher.node.ueIPv4Pools = map[string]*ueIPv4Pool{
				"internet": {prefix: netip.MustParsePrefix("10.61.0.0/30"), used: make(map[netip.Addr]bool)},
			}
		}
		seq := uint32(1)
		if enabled {
			seq = 2
		}
		request := message.NewAssociationSetupRequest(seq, ie.NewNodeIDHeuristic("127.0.0.2"),
			ie.NewRecoveryTimeStamp(time.Now()))
		response := exchangePeerGuardRequest(t, server, peer, request).(*message.AssociationSetupResponse)
		flags, err := response.UPFunctionFeatures.UPFunctionFeatures()
		require.NoError(t, err)
		if enabled {
			require.GreaterOrEqual(t, len(flags), 3)
			require.Equal(t, []byte{firstOctet, 0, 0x04}, flags[:3])
			for _, spare := range flags[3:] {
				require.Zero(t, spare)
			}
		} else {
			require.Len(t, flags, 2)
			firstOctet = flags[0]
			require.Equal(t, byte(2), flags[1])
		}
	}
}

func TestPFCPUpdatePDRAllocatesNewUEIPv4(t *testing.T) {
	server, _, _, peer := newPeerGuardFixture(t, "127.0.0.2")
	server.dispatcher.node.ueIPv4Pools = map[string]*ueIPv4Pool{
		"internet": {prefix: netip.MustParsePrefix("10.61.0.0/30"), used: make(map[netip.Addr]bool)},
	}
	source := ie.NewSourceInterface(ie.SrcInterfaceCore)
	network := ie.NewNetworkInstance("internet")
	create := message.NewSessionEstablishmentRequest(0, 0, 0, 1, 0,
		ie.NewNodeIDHeuristic("127.0.0.2"), ie.NewFSEID(100, net.IPv4(127, 0, 0, 2), nil),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100), ie.NewPDI(source, network)))
	established := exchangePeerGuardRequest(t, server, peer, create).(*message.SessionEstablishmentResponse)
	cause, err := established.Cause.Cause()
	require.NoError(t, err)
	require.Equal(t, ie.CauseRequestAccepted, cause)
	require.Empty(t, established.CreatedPDR)
	upf, err := established.UPFSEID.FSEID()
	require.NoError(t, err)

	update := message.NewSessionModificationRequest(0, 0, upf.SEID, 2, 0,
		ie.NewUpdatePDR(ie.NewPDRID(1), ie.NewPDI(source, network, ie.NewUEIPAddress(ueIPChooseV4, "", "", 0, 0))))
	modified := exchangePeerGuardRequest(t, server, peer, update).(*message.SessionModificationResponse)
	cause, err = modified.Cause.Cause()
	require.NoError(t, err)
	require.Equal(t, ie.CauseRequestAccepted, cause)
	require.Empty(t, modified.CreatedPDR)
	require.Len(t, modified.UpdatedPDR, 1)
	require.Equal(t, uint16(256), modified.UpdatedPDR[0].Type)
	fields, err := modified.UpdatedPDR[0].UpdatedPDR()
	require.NoError(t, err)
	require.Len(t, fields, 2)
	addr, err := fields[1].UEIPAddress()
	require.NoError(t, err)
	require.Equal(t, "10.61.0.1", addr.IPv4Address.String())
}
