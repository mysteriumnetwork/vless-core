package XRay

import (
	"net/netip"
	"strings"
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
			want: "enabled on Ethernet",
		},
		{
			name: "a dual-stack network",
			state: ipv6State{
				interfaces:    []uint64{testEthernetLUID},
				addresses:     []ipv6Address{addressOn(testEthernetLUID, "2001:db8::5")},
				defaultRoutes: []uint64{testEthernetLUID},
			},
			want: "::/0 route on Ethernet",
		},
		{
			name: "a transition tunnel with an address",
			state: ipv6State{
				interfaces: []uint64{testTeredoLUID},
				addresses:  []ipv6Address{addressOn(testTeredoLUID, "2001:0:4136:e378::1")},
			},
			want: "address on Teredo Tunneling Pseudo-Interface",
		},
		{
			name: "a transition tunnel with a default route",
			state: ipv6State{
				interfaces:    []uint64{testTeredoLUID},
				defaultRoutes: []uint64{testTeredoLUID},
			},
			want: "::/0 route on Teredo Tunneling Pseudo-Interface",
		},
		{
			name: "a unique local address",
			state: ipv6State{
				addresses: []ipv6Address{addressOn(testTeredoLUID, "fd12:3456::1")},
			},
			want: "address on Teredo Tunneling Pseudo-Interface",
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

// The app's analytics keep 100 characters of the error as the app words it,
// and that is all support has to go on. Whatever the interface is called, they
// have to say that the tunnel has no IPv6, what kind of IPv6 is elsewhere, and
// enough of the name to find it by.
func TestARefusalFitsWhatTheAnalyticsKeep(t *testing.T) {
	const (
		kept = 100
		// The app's, then cmd/vless_core's.
		prefix = "PlatformException(core_error, configure interface: "
		alias  = "vEthernet (WSL (Hyper-V firewall))"
	)
	tests := []struct {
		reason string
		state  ipv6State
	}{
		{"::/0 route on ", ipv6State{defaultRoutes: []uint64{testEthernetLUID}}},
		{"address on ", ipv6State{addresses: []ipv6Address{addressOn(testEthernetLUID, "2001:db8::5")}}},
		{"enabled on ", ipv6State{interfaces: []uint64{testEthernetLUID}}},
	}
	for _, tt := range tests {
		err := noIPv6Error(ipv6Elsewhere(testTunLUID, tt.state, func(uint64) string { return alias }))
		message := prefix + err.Error()
		message = message[:min(kept, len(message))]
		if want := prefix + "no tunnel IPv6; " + tt.reason + "vEthernet (WSL"; !strings.HasPrefix(message, want) {
			t.Errorf("cut to %q, want at least %q", message, want)
		}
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

// The registry says IPv6 is off as soon as it is set, and Windows only after a
// restart. Until then the machine's interfaces keep their IPv6, and a new
// adapter gets its own.
func TestDisabledComponentsTookEffectOnlyWhereNoInterfaceKeepsIPv6(t *testing.T) {
	tests := []struct {
		name       string
		interfaces []uint64
		took       bool
	}{
		{"loopback alone", []uint64{testLoopbackLUID}, true},
		{"no IPv6 stack at all", nil, true},
		// Whatever is on it: the connect can be refused for that, but not
		// because the adapter's IPv6 is late.
		{"a transition tunnel", []uint64{testLoopbackLUID, testTeredoLUID}, true},
		{"set, and not restarted since", []uint64{testLoopbackLUID, testTeredoLUID, testEthernetLUID}, false},
		{"the tunnel adapter's own", []uint64{testLoopbackLUID, testTunLUID}, true},
	}
	for _, tt := range tests {
		if got := ipv6OffTookEffect(testTunLUID, tt.interfaces); got != tt.took {
			t.Errorf("%s: ipv6OffTookEffect = %v, want %v", tt.name, got, tt.took)
		}
	}
}
