package pfcp

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/wmnsk/go-pfcp/ie"

	"github.com/free5gc/go-upf/internal/rules"
)

const (
	ueIPChooseV4 = 1 << 4
	ueIPChooseV6 = 1 << 5
	ueIPHasV4    = 1 << 1
	ueIPHasV6    = 1 << 0
	// TS 29.244 Table 8.2.1-1: all dynamic addresses are occupied.
	causeUEIPPoolExhausted uint8 = 79
)

var (
	errUEIPPoolExhausted = errors.New("UE IPv4 pool exhausted")
	errUEIPUnsupported   = errors.New("UE IP allocation is unavailable for the requested address family or network instance")
)

// The PFCP event loop owns these pools, including reservations made while applying rules.
type ueIPv4Pool struct {
	prefix netip.Prefix
	next   netip.Addr
	used   map[netip.Addr]bool
}

func (p *ueIPv4Pool) reserve() (netip.Addr, error) {
	first := p.prefix.Addr().Next()
	if !p.next.IsValid() {
		p.next = first
	}
	start := p.next
	for {
		addr := p.next
		p.next = addr.Next()
		if !p.prefix.Contains(p.next.Next()) {
			p.next = first // leave the final address for broadcast
		}
		if !p.used[addr] {
			p.used[addr] = true
			return addr, nil
		}
		if p.next == start {
			return netip.Addr{}, errUEIPPoolExhausted
		}
	}
}

// TS 29.244 5.21.3.1: resolve CHOOSE IPv4 in Create/Update PDR before
// programming the datapath. PDRs for the same session and Network Instance
// share the allocation.
func (s *Session) resolveUEIPv4(pdi *rules.PDI) error {
	if pdi == nil || pdi.UEIPAddress == nil {
		return nil
	}
	request := pdi.UEIPAddress
	if request.Flags&ueIPChooseV6 != 0 {
		return errUEIPUnsupported
	}
	if request.Flags&ueIPChooseV4 == 0 {
		return nil
	}
	if request.Flags&(ueIPHasV4|ueIPHasV6) != 0 {
		return &ruleIEError{cause: ie.CauseMandatoryIEIncorrect, ieType: ie.UEIPAddress,
			err: fmt.Errorf("invalid address flags for CHOOSE IPv4: %#x", request.Flags)}
	}
	if pdi.NetworkInstance == "" {
		return &ruleIEError{cause: ie.CauseConditionalIEMissing, ieType: ie.NetworkInstance,
			err: fmt.Errorf("%w: Network Instance for CHOOSE IPv4", ErrMissingConditionalIE)}
	}
	pool := s.ueIPv4Pools[pdi.NetworkInstance]
	if pool == nil {
		return errUEIPUnsupported
	}
	addr, leased := s.ueIPv4Leases[pool]
	if !leased {
		var err error
		addr, err = pool.reserve()
		if err != nil {
			return err
		}
		if s.ueIPv4Leases == nil {
			s.ueIPv4Leases = make(map[*ueIPv4Pool]netip.Addr)
		}
		s.ueIPv4Leases[pool] = addr
	}
	value := *request
	value.Flags = (request.Flags &^ ueIPChooseV4) | ueIPHasV4
	value.IPv4Address = addr.AsSlice()
	pdi.UEIPAddress = &value
	return nil
}

func (s *Session) resolveUEIPv4Changes(changes *rules.RuleChangeSet) error {
	for i := range changes.CreatePDRs {
		if err := s.resolveUEIPv4(changes.CreatePDRs[i].PDI); err != nil {
			return err
		}
	}
	for i := range changes.UpdatePDRs {
		if err := s.resolveUEIPv4(changes.UpdatePDRs[i].PDI); err != nil {
			return err
		}
	}
	return nil
}

func (s *Session) allocatedIPv4IE(pdi *rules.PDI) *ie.IE {
	if pdi == nil || pdi.UEIPAddress == nil {
		return nil
	}
	addr, ok := s.ueIPv4Leases[s.ueIPv4Pools[pdi.NetworkInstance]]
	if !ok || !pdi.UEIPAddress.IPv4Address.Equal(addr.AsSlice()) {
		return nil
	}
	// TS 29.244 8.2.62: the source/destination bit only applies to rule match IEs.
	return ie.NewUEIPAddress(ueIPHasV4, addr.String(), "", 0, 0)
}

// Release unreferenced reservations after rule commit or rollback, and after
// the datapath confirms removal of the last PDR during Session Deletion.
func (s *Session) releaseUnusedUEIPv4() {
	for pool, addr := range s.ueIPv4Leases {
		inUse := false
		for _, pdr := range s.PDRIDs {
			if pdr.PDI != nil && pdr.PDI.UEIPAddress != nil && pdr.PDI.UEIPAddress.IPv4Address.Equal(addr.AsSlice()) {
				inUse = true
				break
			}
		}
		if !inUse {
			delete(pool.used, addr)
			delete(s.ueIPv4Leases, pool)
		}
	}
}
