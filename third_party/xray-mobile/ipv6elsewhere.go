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

// The DisabledComponents bit that takes IPv6 off every interface but loopback
// and the transition tunnels, wintun's adapters included. 0xff and 0xffffffff
// have it.
const disabledComponentsNonTunnel = 0x10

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
// the adapter [tun], or nil when there is none. [name] names an interface, and
// comes last because some names are long; see [noIPv6Error].
//
// A default route or a routable address is IPv6 in use. IPv6 enabled on an
// interface is IPv6 a network change can bring, except on transition tunnels:
// they carry nothing without an address, and DisabledComponents 0x10 leaves
// them enabled.
func ipv6Elsewhere(tun uint64, state ipv6State, name func(uint64) string) error {
	for _, luid := range state.defaultRoutes {
		if luid != tun {
			return fmt.Errorf("::/0 route on %s", name(luid))
		}
	}
	for _, a := range state.addresses {
		// Not which address: it is the user's own, and a 6to4 or Teredo one
		// carries their IPv4 as well.
		if a.luid != tun && a.addr.IsGlobalUnicast() {
			return fmt.Errorf("address on %s", name(a.luid))
		}
	}
	for _, luid := range state.interfaces {
		if luid != tun && ifTakesDisabledComponents(luid) {
			return fmt.Errorf("enabled on %s", name(luid))
		}
	}
	return nil
}

// noIPv6Error is why a tunnel cannot go without IPv6: what [ipv6Elsewhere]
// found, or that it cannot be ruled out or watched for. Short, as the app's
// analytics keep 100 characters, 51 of which are what the app and the core put
// in front.
func noIPv6Error(reason error) error {
	return fmt.Errorf("no tunnel IPv6; %w", reason)
}

// ipv6SwitchedOff reports whether a DisabledComponents value keeps IPv6 off
// the tunnel adapter for good. Changing it takes a restart; see
// [ipv6OffTookEffect].
func ipv6SwitchedOff(disabledComponents uint32) bool {
	return disabledComponents&disabledComponentsNonTunnel != 0
}

// ipv6OffTookEffect reports whether [interfaces], the ones IPv6 is enabled on,
// are what a DisabledComponents with IPv6 off leaves. IPv6 on any other means
// the value still waits for a restart, so the adapter [tun] can get its own.
func ipv6OffTookEffect(tun uint64, interfaces []uint64) bool {
	for _, luid := range interfaces {
		if luid != tun && ifTakesDisabledComponents(luid) {
			return false
		}
	}
	return true
}

// ifTakesDisabledComponents reports whether bit 0x10 takes IPv6 off the
// interface: it does off all but loopback and the transition tunnels.
func ifTakesDisabledComponents(luid uint64) bool {
	kind := ifType(luid)
	return kind != ifTypeSoftwareLoopback && kind != ifTypeTunnel
}

func ifType(luid uint64) uint16 { return uint16(luid >> 48) }
