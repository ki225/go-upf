package pfcp

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/wmnsk/go-pfcp/ie"

	"github.com/free5gc/go-upf/internal/rules"
)

const (
	ueIPChooseV4 = 1 << 4
	ueIPChooseV6 = 1 << 5
	ueIPHasV4    = 1 << 1
	ueIPHasV6    = 1 << 0
	// TS 23.527 R17 4.3.2: give the SMF time to restore existing addresses before reuse.
	ueIPv4RecoveryWindow = time.Minute
	// TS 29.244 Table 8.2.1-1: all dynamic addresses are occupied.
	causeUEIPPoolExhausted uint8 = 79
)

var (
	errUEIPPoolExhausted      = errors.New("UE IPv4 pool exhausted")
	errUEIPRecoveryInProgress = errors.New("UE IPv4 allocation is waiting for session restoration")
	errUEIPRestoreUnavailable = errors.New("UE IPv4 address requested for restoration is in use or unavailable")
	errUEIPAddressInUse       = errors.New("UE IPv4 address is already in use")
	errUEIPUnsupported        = errors.New("UE IP allocation is unavailable for the requested address family or network instance")
)

// The PFCP event loop owns these pools, including reservations made while applying rules.
type ueIPv4Pool struct {
	prefix        netip.Prefix
	identity      string
	next          netip.Addr
	used          map[netip.Addr]*Session
	allocateAfter time.Time
}

func (p *ueIPv4Pool) reserve(session *Session) (netip.Addr, error) {
	if time.Now().Before(p.allocateAfter) {
		return netip.Addr{}, errUEIPRecoveryInProgress
	}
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
		if p.used[addr] == nil {
			p.used[addr] = session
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
func (s *Session) resolveUEIPv4(pdi *rules.PDI, identity string, restoring bool) (netip.Addr, error) {
	if pdi == nil || pdi.UEIPAddress == nil {
		return netip.Addr{}, nil
	}
	request := pdi.UEIPAddress
	if request.Flags&ueIPChooseV6 != 0 {
		return netip.Addr{}, errUEIPUnsupported
	}
	if request.Flags&ueIPChooseV4 == 0 {
		return netip.Addr{}, s.reserveExplicitIPv4(request, restoring)
	}
	if request.Flags&(ueIPHasV4|ueIPHasV6) != 0 {
		return netip.Addr{}, &ruleIEError{cause: ie.CauseMandatoryIEIncorrect, ieType: ie.UEIPAddress,
			err: fmt.Errorf("invalid address flags for CHOOSE IPv4: %#x", request.Flags)}
	}
	if pdi.NetworkInstance == "" {
		return netip.Addr{}, &ruleIEError{cause: ie.CauseConditionalIEMissing, ieType: ie.NetworkInstance,
			err: fmt.Errorf("%w: Network Instance for CHOOSE IPv4", ErrMissingConditionalIE)}
	}
	pool := s.ueIPv4Pools[pdi.NetworkInstance]
	if identity != "" && (pool == nil || pool.identity != identity) {
		return netip.Addr{}, &ruleIEError{cause: ie.CauseMandatoryIEIncorrect, ieType: ie.UEIPAddressPoolIdentity,
			err: fmt.Errorf("unknown UE IPv4 pool %q for Network Instance %q", identity, pdi.NetworkInstance)}
	}
	if pool == nil {
		return netip.Addr{}, errUEIPUnsupported
	}
	addr, leased := s.ueIPv4Leases[pool]
	if !leased {
		var err error
		addr, err = pool.reserve(s)
		if err != nil {
			return netip.Addr{}, err
		}
		s.recordIPv4Reservation(pool, addr, true)
	}
	value := *request
	value.Flags = (request.Flags &^ ueIPChooseV4) | ueIPHasV4
	value.IPv4Address = addr.AsSlice()
	pdi.UEIPAddress = &value
	return addr, nil
}

// TS 23.527 R17 4.3.2: a restoration can reclaim its previous IPv4
// during the recovery window. Reserve it before programming the datapath.
func (s *Session) reserveExplicitIPv4(request *rules.UEIPAddress, restoring bool) error {
	addr, ok := netip.AddrFromSlice(request.IPv4Address)
	if !ok {
		return nil
	}
	addr = addr.Unmap()
	for _, pool := range s.ueIPv4Pools {
		if !pool.prefix.Contains(addr) {
			continue
		}
		owner := pool.used[addr]
		if addr == pool.prefix.Addr() || !pool.prefix.Contains(addr.Next()) {
			if restoring {
				return errUEIPRestoreUnavailable
			}
			return errUEIPUnsupported
		}
		// TS 23.527 R17 4.3.2: a collision with another session is
		// distinct from an address that can no longer be assigned.
		if owner != nil && owner != s {
			return errUEIPAddressInUse
		}
		pool.used[addr] = s
		s.recordIPv4Reservation(pool, addr, restoring)
		break
	}
	return nil
}

func (s *Session) recordIPv4Reservation(pool *ueIPv4Pool, addr netip.Addr, reusable bool) {
	if s.ueIPv4Reservations == nil {
		s.ueIPv4Reservations = make(map[netip.Addr]*ueIPv4Pool)
	}
	s.ueIPv4Reservations[addr] = pool
	if reusable {
		if s.ueIPv4Leases == nil {
			s.ueIPv4Leases = make(map[*ueIPv4Pool]netip.Addr)
		}
		if !s.ueIPv4Leases[pool].IsValid() {
			s.ueIPv4Leases[pool] = addr
		}
	}
}

func (s *Session) resolveUEIPv4Changes(changes *rules.RuleChangeSet, request *fteidRequest) error {
	resolve := func(id uint16, pdi *rules.PDI, identity string) error {
		addr, err := s.resolveUEIPv4(pdi, identity, request != nil && request.restoring)
		if addr.IsValid() && request != nil {
			if request.allocatedUEIPv4 == nil {
				request.allocatedUEIPv4 = make(map[uint16]netip.Addr)
			}
			request.allocatedUEIPv4[id] = addr
		}
		return err
	}
	for _, pdr := range changes.CreatePDRs {
		if err := resolve(pdr.PDRID, pdr.PDI, pdr.UEIPv4PoolIdentity); err != nil {
			return err
		}
	}
	for _, pdr := range changes.UpdatePDRs {
		if err := resolve(pdr.PDRID, pdr.PDI, pdr.UEIPv4PoolIdentity); err != nil {
			return err
		}
	}
	return nil
}

func (r *fteidRequest) allocatedIPv4IE(id uint16) *ie.IE {
	if r == nil {
		return nil
	}
	if addr := r.allocatedUEIPv4[id]; addr.IsValid() {
		// TS 29.244 R17 8.2.62: S/D applies to rule match IEs.
		return ie.NewUEIPAddress(ueIPHasV4, addr.String(), "", 0, 0)
	}
	return nil
}

// Release unreferenced reservations after rule commit or rollback, and after
// the datapath confirms removal of the last PDR during Session Deletion.
func (s *Session) releaseUnusedUEIPv4() {
	for addr, pool := range s.ueIPv4Reservations {
		inUse := false
		for _, pdr := range s.PDRIDs {
			if pdr.PDI != nil && pdr.PDI.UEIPAddress != nil && pdr.PDI.UEIPAddress.IPv4Address.Equal(addr.AsSlice()) {
				inUse = true
				break
			}
		}
		if !inUse {
			delete(pool.used, addr)
			delete(s.ueIPv4Reservations, addr)
			if s.ueIPv4Leases[pool] == addr {
				delete(s.ueIPv4Leases, pool)
			}
		}
	}
}
