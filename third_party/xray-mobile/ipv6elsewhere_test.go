package XRay

import (
	"net/netip"
	"testing"
)

// LUIDs laid out the way Windows does: the interface type in the top 16 bits
// and the interface's index among that type below it.
func testLUID(kind uint16, index uint64) uint64 { return uint64(kind)<<48 | index<<24 }

var (
	// wintun's adapters are IF_TYPE_PROP_VIRTUAL.
	testTunLUID      = testLUID(53, 1)
	testEthernetLUID = testLUID(6, 1)
	testLoopbackLUID = testLUID(ifTypeSoftwareLoopback, 1)
	testTeredoLUID   = testLUID(ifTypeTunnel, 1)

	testInterfaceNames = map[uint64]string{
		testTunLUID:      "Mysterium VPN",
		testEthernetLUID: "Ethernet",
		testLoopbackLUID: "Loopback Pseudo-Interface 1",
		testTeredoLUID:   "Teredo Tunneling Pseudo-Interface",
	}
)

func testInterfaceName(luid uint64) string { return testInterfaceNames[luid] }

func addressOn(luid uint64, addr string) ipv6Address {
	return ipv6Address{luid: luid, addr: netip.MustParseAddr(addr)}
}

// The value Windows reports for the loopback interface's NetLuid, so the type
// is read from where Windows puts it rather than from where testLUID does.
func TestTheInterfaceTypeIsTheLUIDsTopBits(t *testing.T) {
	const loopback = 6755399441055744
	if got := ifType(loopback); got != ifTypeSoftwareLoopback {
		t.Fatalf("ifType(%#x) = %d, want %d", uint64(loopback), got, ifTypeSoftwareLoopback)
	}
	if got := ifType(testTeredoLUID); got != ifTypeTunnel {
		t.Fatalf("ifType(%#x) = %d, want %d", testTeredoLUID, got, ifTypeTunnel)
	}
}

func TestIPv6CanBeLeftOutOnlyWhenNothingElseHasIt(t *testing.T) {
	tests := []struct {
		name  string
		state ipv6State
		// Empty when the adapter can be configured without IPv6.
		want string
	}{
		{
			name: "IPv6 disabled through DisabledComponents",
			state: ipv6State{
				interfaces: []uint64{testLoopbackLUID},
				addresses:  []ipv6Address{addressOn(testLoopbackLUID, "::1")},
			},
		},
		{
			name: "no IPv6 stack at all",
		},
		{
			name: "a transition tunnel with nothing on it",
			state: ipv6State{
				interfaces: []uint64{testLoopbackLUID, testTeredoLUID},
				addresses:  []ipv6Address{addressOn(testTeredoLUID, "fe80::ffff:ffff:fffe")},
			},
		},
		{
			name: "the tunnel adapter's own IPv6",
			state: ipv6State{
				interfaces:    []uint64{testTunLUID},
				addresses:     []ipv6Address{addressOn(testTunLUID, "fd00:2::1")},
				defaultRoutes: []uint64{testTunLUID},
			},
		},
		{
			name: "IPv6 on an interface with no IPv6 network yet",
			state: ipv6State{
				interfaces: []uint64{testLoopbackLUID, testEthernetLUID},
				addresses:  []ipv6Address{addressOn(testEthernetLUID, "fe80::1%6")},
			},
			want: "Ethernet has IPv6 enabled",
		},
		{
			name: "a dual-stack network",
			state: ipv6State{
				interfaces:    []uint64{testEthernetLUID},
				addresses:     []ipv6Address{addressOn(testEthernetLUID, "2001:db8::5")},
				defaultRoutes: []uint64{testEthernetLUID},
			},
			want: "Ethernet has an IPv6 default route",
		},
		{
			name: "a transition tunnel with an address",
			state: ipv6State{
				interfaces: []uint64{testTeredoLUID},
				addresses:  []ipv6Address{addressOn(testTeredoLUID, "2001:0:4136:e378::1")},
			},
			want: "Teredo Tunneling Pseudo-Interface has a routable IPv6 address",
		},
		{
			name: "a transition tunnel with a default route",
			state: ipv6State{
				interfaces:    []uint64{testTeredoLUID},
				defaultRoutes: []uint64{testTeredoLUID},
			},
			want: "Teredo Tunneling Pseudo-Interface has an IPv6 default route",
		},
		{
			name: "a unique local address",
			state: ipv6State{
				addresses: []ipv6Address{addressOn(testTeredoLUID, "fd12:3456::1")},
			},
			want: "Teredo Tunneling Pseudo-Interface has a routable IPv6 address",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ipv6Elsewhere(testTunLUID, tt.state, testInterfaceName)
			switch {
			case tt.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tt.want != "" && err == nil:
				t.Fatalf("allowed, want %q", tt.want)
			case tt.want != "" && err.Error() != tt.want:
				t.Fatalf("error = %q, want %q", err, tt.want)
			}
		})
	}
}

// DisabledComponents as Microsoft documents it, and as users set it.
func TestDisabledComponentsSaysWhetherTheAdapterCanHaveIPv6(t *testing.T) {
	tests := []struct {
		value uint32
		off   bool
	}{
		// Not set: IPv6 everywhere.
		{0, false},
		// The transition tunnels only.
		{0x01, false},
		// IPv4 preferred, IPv6 still on.
		{0x20, false},
		// 0x10, alone or with other bits.
		{0x10, true},
		{0x11, true},
		{0x30, true},
		// Everything but loopback, and the same as it is often typed.
		{0xff, true},
		{0xffffffff, true},
	}
	for _, tt := range tests {
		if got := ipv6SwitchedOff(tt.value); got != tt.off {
			t.Errorf("ipv6SwitchedOff(%#x) = %v, want %v", tt.value, got, tt.off)
		}
	}
}
