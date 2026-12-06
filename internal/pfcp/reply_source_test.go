package pfcp

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/internal/forwarder"
	"github.com/free5gc/go-upf/pkg/factory"
)

func TestWildcardPFCPReplySource(t *testing.T) {
	for _, listenIP := range []string{"0.0.0.0", "::"} {
		t.Run(listenIP, func(t *testing.T) {
			cfg := &factory.Config{Pfcp: &factory.Pfcp{Addr: listenIP, NodeID: "127.0.0.1", RetransTimeout: time.Minute}}
			server := NewPfcpServer(cfg, forwarder.Empty{})
			server.listen = net.JoinHostPort(listenIP, "0")
			var err error
			server.conn, err = server.listenUDP()
			require.NoError(t, err)
			port := server.conn.LocalAddr().(*net.UDPAddr).Port

			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				server.serve(&wg)
			}()
			t.Cleanup(func() {
				require.NoError(t, server.conn.Close())
				wg.Wait()
				server.stopTrTimers()
			})

			req := message.NewHeartbeatRequest(7, ie.NewRecoveryTimeStamp(time.Now()), nil)
			packet := make([]byte, req.MarshalLen())
			require.NoError(t, req.MarshalTo(packet))

			exchange := func(peer *net.UDPConn, dest string) {
				t.Helper()
				target := &net.UDPAddr{IP: net.ParseIP(dest), Port: port}
				_, err := peer.WriteToUDP(packet, target)
				require.NoError(t, err)
				require.NoError(t, peer.SetReadDeadline(time.Now().Add(2*time.Second)))
				buf := make([]byte, 512)
				n, source, err := peer.ReadFromUDP(buf)
				require.NoError(t, err)
				require.Equal(t, target.String(), source.String())
				rsp, err := message.Parse(buf[:n])
				require.NoError(t, err)
				require.IsType(t, &message.HeartbeatResponse{}, rsp)
				require.Equal(t, req.Sequence(), rsp.Sequence())
			}

			peer4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
			require.NoError(t, err)
			defer peer4.Close()
			// The peer uses one socket and one sequence number for two distinct
			// UPF destinations, then retransmits both requests.
			for _, dest := range []string{"127.0.0.2", "127.0.0.1", "127.0.0.2", "127.0.0.1"} {
				exchange(peer4, dest)
			}
			if listenIP == "::" {
				peer6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
				require.NoError(t, err)
				defer peer6.Close()
				exchange(peer6, "::1")
				exchange(peer6, "::1")
			}
		})
	}
}
