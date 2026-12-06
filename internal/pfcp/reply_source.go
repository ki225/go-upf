package pfcp

import (
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type replySource struct {
	ip      netip.Addr
	ifIndex int
}

func enableReplySource(conn *net.UDPConn) error {
	localIP := conn.LocalAddr().(*net.UDPAddr).IP
	if !localIP.IsUnspecified() {
		return nil
	}
	if err := ipv4.NewPacketConn(conn).SetControlMessage(ipv4.FlagDst, true); err != nil {
		return fmt.Errorf("enable IPv4 PFCP packet info: %w", err)
	}
	if localIP.To4() == nil {
		if err := ipv6.NewPacketConn(conn).SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true); err != nil {
			return fmt.Errorf("enable IPv6 PFCP packet info: %w", err)
		}
	}
	return nil
}

func newPacketInfoBuffer() []byte {
	return make([]byte, len(ipv4.NewControlMessage(ipv4.FlagDst))+
		len(ipv6.NewControlMessage(ipv6.FlagDst|ipv6.FlagInterface)))
}

func parseReplySource(control []byte, peer *net.UDPAddr) (replySource, error) {
	var source replySource
	if peer.IP.To4() != nil {
		var info ipv4.ControlMessage
		if err := info.Parse(control); err != nil {
			return source, err
		}
		source.ip, _ = netip.AddrFromSlice(info.Dst)
		source.ip = source.ip.Unmap()
	} else {
		var info ipv6.ControlMessage
		if err := info.Parse(control); err != nil {
			return source, err
		}
		source.ip, _ = netip.AddrFromSlice(info.Dst)
		if source.ip.IsLinkLocalUnicast() {
			source.ifIndex = info.IfIndex
		}
	}
	if !source.ip.IsValid() || source.ip.IsUnspecified() {
		return replySource{}, fmt.Errorf("missing local destination IP")
	}
	return source, nil
}

// TS 29.244 4.3.3: use the request's destination IP as the response source IP.
func (source replySource) writeResponse(conn *net.UDPConn, packet []byte, peer net.Addr) error {
	if !source.ip.IsValid() {
		// A socket bound to one IP already uses that source address.
		_, err := conn.WriteTo(packet, peer)
		return err
	}
	var control []byte
	if source.ip.Is4() {
		control = (&ipv4.ControlMessage{Src: source.ip.AsSlice()}).Marshal()
	} else {
		control = (&ipv6.ControlMessage{Src: source.ip.AsSlice(), IfIndex: source.ifIndex}).Marshal()
	}
	_, _, err := conn.WriteMsgUDP(packet, control, peer.(*net.UDPAddr))
	return err
}
