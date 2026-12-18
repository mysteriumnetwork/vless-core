package XRay

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// An adapter without IPv6, made by unbinding IPv6 from the test adapter: it
// then has no IPv6 interface, as under DisabledComponents. The machine's own
// IPv6 cannot be switched off under a CI job, so the decision to configure
// without IPv6 is tested in ipv6elsewhere_test.go instead.

// Reads the real tables, and checks the loopback interface's type is found
// where ifType looks for it.
func TestTheMachinesIPv6IsRead(t *testing.T) {
	state, err := readIPv6State()
	if err != nil {
		t.Fatalf("read the IPv6 tables: %v", err)
	}
	loopback := false
	for _, luid := range state.interfaces {
		loopback = loopback || ifType(luid) == ifTypeSoftwareLoopback
	}
	if !loopback {
		t.Errorf("none of the %d IPv6 interfaces is of the loopback type", len(state.interfaces))
	}
	own := false
	for _, a := range state.addresses {
		own = own || a.addr.WithZone("") == netip.IPv6Loopback()
	}
	if !own {
		t.Errorf("::1 is not among the %d IPv6 addresses", len(state.addresses))
	}
	t.Logf("windows %s: IPv6 outside a tunnel: %v", windowsBuild(), ipv6Elsewhere(0, state, interfaceName))
}

// unbindIPv6 takes IPv6 off the adapter, as unticking it in the adapter's
// properties does, and puts it back before the adapter is closed.
func unbindIPv6(t *testing.T, luid winipcfg.LUID) {
	t.Helper()
	row, err := luid.Interface()
	if err != nil {
		t.Fatalf("read the adapter: %v", err)
	}
	name := strings.ReplaceAll(row.Alias(), "'", "''")
	binding := func(verb string) error {
		script := fmt.Sprintf("%s-NetAdapterBinding -Name '%s' -ComponentID ms_tcpip6 -IncludeHidden -Confirm:$false -ErrorAction Stop", verb, name)
		out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %w: %s", script, err, out)
		}
		return nil
	}

	// The test adapter has the real adapter's GUID, so the binding must not
	// stay off, even after a disable that failed halfway.
	t.Cleanup(func() {
		if err := binding("Enable"); err != nil {
			t.Errorf("put IPv6 back on the adapter: %v", err)
		}
	})
	if err := binding("Disable"); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := luid.IPInterface(windows.AF_INET6); err != nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the adapter still has an IPv6 interface with IPv6 unbound")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// The usual case: a new adapter gets its IPv6 interface, so IPv6 is
// configured as before.
func TestANewAdapterGetsIPv6(t *testing.T) {
	_, luid := openAdapter(t)

	started := time.Now()
	has6, elsewhere := awaitIPInterfaces(luid, true)
	if !has6 && elsewhere == nil {
		t.Skip("IPv6 is off on this machine")
	}
	if !has6 {
		t.Fatalf("no IPv6 interface on a new adapter after %s, while %v", ipInterfaceWait, elsewhere)
	}
	t.Logf("windows %s: both IP interfaces there after %s",
		windowsBuild(), time.Since(started).Round(time.Millisecond))
}

// Left out, IPv6 would leave through whatever else has it, so the adapter is
// refused before anything is configured on it.
func TestAnAdapterWithoutIPv6IsRefusedWhileTheMachineHasIPv6(t *testing.T) {
	_, luid := openAdapter(t)
	unbindIPv6(t, luid)
	if err := machineIPv6Elsewhere(luid); err == nil {
		t.Skip("nothing else on this machine has IPv6, so the adapter would be configured without it")
	}

	err := ConfigureTun(TunNetConfig{
		Address4: testTunAddress4,
		Address6: testTunAddress6,
		DNS:      []netip.Addr{testTunResolver},
		MTU:      1500,
		Routes:   testRoutes,
	})
	if err == nil {
		t.Fatalf("an adapter without IPv6 was configured\n%s", describeRoutes(luid))
	}
	if !strings.HasPrefix(err.Error(), "the tunnel adapter has no IPv6, but ") {
		t.Fatalf("refused, but not for its IPv6: %v", err)
	}
	t.Logf("refused: %v", err)

	if _, err := luid.IPAddress(testTunAddress4.Addr()); err == nil {
		t.Error("the refused adapter was given its address")
	}
	for _, route := range testRoutes {
		if hasRoute(luid, route) {
			t.Errorf("the refused adapter has a %s route\n%s", route, describeRoutes(luid))
		}
	}
}

// What a machine with IPv6 disabled is left with once IPv6 is left out: the
// adapter configured for IPv4 alone, and carrying it.
func TestAnAdapterWithoutIPv6CarriesIPv4(t *testing.T) {
	dev, luid := openAdapter(t)
	unbindIPv6(t, luid)
	far := startFarSide(dev)

	if err := ConfigureTun(TunNetConfig{
		Address4: testTunAddress4,
		DNS:      []netip.Addr{testTunResolver},
		MTU:      1500,
		Routes:   testRoutes,
	}); err != nil {
		t.Fatalf("ConfigureTun: %v", err)
	}
	if !hasRoute(luid, testRoutes[0]) {
		t.Errorf("the adapter has no %s route\n%s", testRoutes[0], describeRoutes(luid))
	}
	if err := roundTrip(5 * time.Second); err != nil {
		t.Fatalf("%v; the far side saw %d datagram(s) and answered %d\n%s",
			err, far.seen.Load(), far.answered.Load(), describeRoutes(luid))
	}
}
