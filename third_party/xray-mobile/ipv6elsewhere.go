package XRay

import (
	"fmt"
	"net/netip"
)

// Whether a Windows tunnel adapter that gets no IPv6 interface can do without
// one. Plain Go so it is tested everywhere; see [TunNetConfig.Address6].

// Interface types, from the top 16 bits of a LUID (NET_LUID_LH).
const (
	ifTypeSoftwareLoopback = 24
	// Teredo, 6to4, ISATAP and IP-HTTPS: IPv6 carried inside IPv4.
	ifTypeTunnel = 131
)

// ipv6State is the machine's IPv6, by interface LUID.
type ipv6State struct {
	// Interfaces IPv6 is enabled on.
	interfaces []uint64
	addresses  []ipv6Address
	// Interfaces with a ::/0 route.
	defaultRoutes []uint64
}

type ipv6Address struct {
	luid uint64
	addr netip.Addr
}

// ipv6Elsewhere reports IPv6 that could leave the machine other than through
// the adapter [tun], or nil when there is none. [name] names an interface.
//
// A default route or a global address is IPv6 in use. IPv6 enabled on an
// interface is IPv6 a network change can bring, except on transition tunnels:
// they carry nothing without an address, and DisabledComponents 0x10 leaves
// them enabled.
func ipv6Elsewhere(tun uint64, state ipv6State, name func(uint64) string) error {
	for _, luid := range state.defaultRoutes {
		if luid != tun {
			return fmt.Errorf("%s has an IPv6 default route", name(luid))
		}
	}
	for _, a := range state.addresses {
		if a.luid != tun && a.addr.IsGlobalUnicast() {
			return fmt.Errorf("%s has IPv6 address %s", name(a.luid), a.addr)
		}
	}
	for _, luid := range state.interfaces {
		if kind := ifType(luid); luid != tun && kind != ifTypeSoftwareLoopback && kind != ifTypeTunnel {
			return fmt.Errorf("IPv6 is enabled on %s", name(luid))
		}
	}
	return nil
}

func ifType(luid uint64) uint16 { return uint16(luid >> 48) }
