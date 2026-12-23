package XRay

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	wgtun "golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// An adapter without IPv6, made by unbinding IPv6 from the test adapter: it
// then has no IPv6 interface, as under DisabledComponents. The machine's own
// IPv6 cannot be switched off under a CI job, so the tests that need a
// machine without it stand in for what the machine says, and the decision
// itself is tested in ipv6elsewhere_test.go.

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
	t.Logf("windows %s: DisabledComponents %#x; IPv6 outside a tunnel: %v",
		windowsBuild(), readDisabledComponents(), ipv6Elsewhere(0, state, interfaceName))
}

// fakeMachineIPv6 has the machine say, until the test ends, that
// DisabledComponents is [disabledComponents], that [elsewhere] is the IPv6 it
// has outside the tunnel, and that IPv6 is enabled on [interfaces].
func fakeMachineIPv6(t *testing.T, disabledComponents uint32, elsewhere func() error, interfaces ...uint64) {
	t.Helper()
	netMu.Lock()
	realElsewhere, realInterfaces, realDisabled := ipv6ElsewhereOnMachine, ipv6InterfacesOnMachine, ipv6DisabledComponents
	ipv6ElsewhereOnMachine = func(winipcfg.LUID) error { return elsewhere() }
	ipv6InterfacesOnMachine = func() ([]uint64, error) { return interfaces, nil }
	ipv6DisabledComponents = func() uint32 { return disabledComponents }
	netMu.Unlock()
	t.Cleanup(func() {
		netMu.Lock()
		ipv6ElsewhereOnMachine, ipv6InterfacesOnMachine, ipv6DisabledComponents = realElsewhere, realInterfaces, realDisabled
		netMu.Unlock()
	})
}

func noIPv6Elsewhere() error { return nil }

// openAdapterWithoutIPv6 is [openAdapter] with IPv6 unbound, on the GUID kept
// for that: a run killed before its cleanup leaves it unbound there.
func openAdapterWithoutIPv6(t *testing.T) (wgtun.Device, winipcfg.LUID) {
	t.Helper()
	useAdapter := func(guid windows.GUID) {
		netMu.Lock()
		adapterGUID = guid
		netMu.Unlock()
	}
	// Registered before the adapter's own cleanup, so it runs after it.
	t.Cleanup(func() { useAdapter(testAdapterGUID) })
	useAdapter(testNoIPv6AdapterGUID)

	dev, luid := openAdapterNamed(t, "Mysterium VPN Test without IPv6")
	unbindIPv6(t, luid)
	return dev, luid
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

	// Even after a disable that failed halfway.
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

// testTunConfig is what the core asks for, with the narrow routes.
func testTunConfig() TunNetConfig {
	return TunNetConfig{
		Address4: testTunAddress4,
		Address6: testTunAddress6,
		DNS:      []netip.Addr{testTunResolver},
		MTU:      1500,
		Routes:   testRoutes,
	}
}

// configuredForIPv4Alone checks the adapter has the tunnel's IPv4 address and
// route, and nothing of its IPv6.
func configuredForIPv4Alone(t *testing.T, luid winipcfg.LUID) {
	t.Helper()
	if _, err := luid.IPAddress(testTunAddress4.Addr()); err != nil {
		t.Errorf("the adapter does not have %s: %v", testTunAddress4.Addr(), err)
	}
	if _, err := luid.IPAddress(testTunAddress6.Addr()); err == nil {
		t.Errorf("the adapter has %s", testTunAddress6.Addr())
	}
	for _, route := range testRoutes {
		if has, want := hasRoute(luid, route), route.Addr().Is4(); has != want {
			t.Errorf("the adapter has a %s route: %v, want %v\n%s", route, has, want, describeRoutes(luid))
		}
	}
}

// The usual case: a new adapter gets its IPv6 interface, so IPv6 is
// configured as before.
func TestANewAdapterGetsIPv6(t *testing.T) {
	_, luid := openAdapter(t)

	started := time.Now()
	has4, has6, err := awaitIPInterfaces(context.Background(), luid, true)
	if err != nil {
		t.Fatalf("wait for the IP interfaces: %v", err)
	}
	if !has4 {
		t.Fatalf("no IPv4 interface on a new adapter after %s", ipInterfaceWait)
	}
	if !has6 {
		elsewhere := machineIPv6Elsewhere(luid)
		if elsewhere == nil {
			t.Skip("IPv6 is off on this machine")
		}
		t.Fatalf("no IPv6 interface on a new adapter after %s, while %v", ipInterfaceWait, elsewhere)
	}
	t.Logf("windows %s: both IP interfaces there after %s",
		windowsBuild(), time.Since(started).Round(time.Millisecond))
}

// The case this is for: IPv6 switched off through DisabledComponents, so
// neither the adapter nor anything else has any. The adapter's IPv6 is not
// waited for, since it is not coming, and the tunnel carries IPv4 alone.
func TestAnAdapterWithoutIPv6GoesWithoutWhereIPv6IsOff(t *testing.T) {
	fakeMachineIPv6(t, 0xff, noIPv6Elsewhere)
	dev, luid := openAdapterWithoutIPv6(t)
	far := startFarSide(dev)

	started := time.Now()
	if err := ConfigureTun(context.Background(), testTunConfig()); err != nil {
		t.Fatalf("ConfigureTun: %v", err)
	}
	if took := time.Since(started); took >= ipInterfaceWait/2 {
		t.Errorf("took %s: the IPv6 that is not coming was waited for", took)
	}
	configuredForIPv4Alone(t, luid)

	netMu.Lock()
	w := watch
	netMu.Unlock()
	if w == nil || !w.noIPv6 {
		t.Error("the tunnel is not watched as one without IPv6")
	}

	if err := roundTrip(5 * time.Second); err != nil {
		t.Fatalf("%v; the far side saw %d datagram(s) and answered %d\n%s",
			err, far.seen.Load(), far.answered.Load(), describeRoutes(luid))
	}
}

// A switch moves the exit's route and nothing else. The tunnel goes on without
// IPv6, under the watcher it was brought up with, which reports IPv6 that
// turns up once the new server carries the tunnel.
func TestASwitchKeepsTheWatchOfATunnelWithoutIPv6(t *testing.T) {
	physical := physicalInterface(t)
	var turnedUp atomic.Bool
	fakeMachineIPv6(t, 0xff, func() error {
		if turnedUp.Load() {
			return errors.New("enabled on Ethernet 2")
		}
		return nil
	})
	_, luid := openAdapterWithoutIPv6(t)

	lost := make(chan error, 1)
	cfg := testTunConfig()
	cfg.ExitIP = testExit
	cfg.OnLost = func(err error) { lost <- err }
	if err := ConfigureTun(context.Background(), cfg); err != nil {
		t.Fatalf("ConfigureTun: %v", err)
	}
	watching := func() *tunWatch {
		netMu.Lock()
		defer netMu.Unlock()
		return watch
	}
	before := watching()

	next := netip.MustParseAddr("192.0.2.2")
	if err := MoveExitRoute(next); err != nil {
		t.Fatalf("MoveExitRoute: %v", err)
	}
	if !hasRoute(physical, netip.PrefixFrom(next, 32)) {
		t.Errorf("no route to the new exit\n%s", describeRoutes(physical))
	}
	if hasRoute(physical, netip.PrefixFrom(testExit, 32)) {
		t.Errorf("the route to the old exit was left\n%s", describeRoutes(physical))
	}
	configuredForIPv4Alone(t, luid)
	if w := watching(); w == nil || w != before || !w.noIPv6 {
		t.Fatal("the tunnel is no longer watched as one without IPv6")
	}

	// The move wakes the watcher too. It has nothing to report yet.
	select {
	case err := <-lost:
		t.Fatalf("reported lost while nothing else had IPv6: %v", err)
	case <-time.After(watchSettle + watchRecheck + time.Second):
	}
	turnedUp.Store(true)
	before.poke()
	select {
	case err := <-lost:
		if want := "no tunnel IPv6; enabled on Ethernet 2"; err == nil || err.Error() != want {
			t.Fatalf("reported %v, want %q", err, want)
		}
	case <-time.After(watchSettle + watchRecheck + 5*time.Second):
		t.Fatal("IPv6 outside the switched tunnel was never reported")
	}
}

// Nothing would then say when IPv6 turns up outside the tunnel, so the connect
// is refused, and what was configured by then is taken back.
func TestATunnelWithoutIPv6IsRefusedWhenItCannotBeWatched(t *testing.T) {
	physical := physicalInterface(t)
	fakeMachineIPv6(t, 0xff, noIPv6Elsewhere)
	fakeRegistration(t, func() { registerInterfaceChange = noInterfaceChanges })
	_, luid := openAdapterWithoutIPv6(t)

	cfg := testTunConfig()
	cfg.ExitIP = testExit
	err := ConfigureTun(context.Background(), cfg)
	if !errors.Is(err, errNotRegistered) || !strings.HasPrefix(err.Error(), "no tunnel IPv6; watch interfaces: ") {
		t.Fatalf("ConfigureTun = %v, want it refused for its watcher", err)
	}

	if _, err := luid.IPAddress(testTunAddress4.Addr()); err == nil {
		t.Error("the refused adapter kept its address")
	}
	for _, route := range testRoutes {
		if hasRoute(luid, route) {
			t.Errorf("the refused adapter kept its %s route\n%s", route, describeRoutes(luid))
		}
	}
	if exit := netip.PrefixFrom(testExit, 32); hasRoute(physical, exit) {
		t.Errorf("the route to the exit was left on the machine\n%s", describeRoutes(physical))
	}
	netMu.Lock()
	defer netMu.Unlock()
	if watch != nil || exitRoute != nil {
		t.Error("the refused tunnel is still kept track of")
	}
}

// Without DisabledComponents to say IPv6 is off, an adapter without it may
// only be early, so it gets the whole wait before the tunnel goes without.
// 0x20 only prefers IPv4.
func TestTheAdaptersIPv6IsWaitedForUnlessItIsOff(t *testing.T) {
	fakeMachineIPv6(t, 0x20, noIPv6Elsewhere)
	_, luid := openAdapterWithoutIPv6(t)

	started := time.Now()
	if err := ConfigureTun(context.Background(), testTunConfig()); err != nil {
		t.Fatalf("ConfigureTun: %v", err)
	}
	if took := time.Since(started); took < ipInterfaceWait {
		t.Errorf("gave up on the adapter's IPv6 after %s, short of %s", took, ipInterfaceWait)
	}
	configuredForIPv4Alone(t, luid)
}

// A connect that will be refused is refused at once: a transition tunnel keeps
// its IPv6 under DisabledComponents, and the adapter's is not coming.
func TestARefusalWhereIPv6IsOffIsNotWaitedFor(t *testing.T) {
	fakeMachineIPv6(t, 0xff, func() error { return errors.New("address on Teredo") }, testLoopbackLUID, testTeredoLUID)
	_, luid := openAdapterWithoutIPv6(t)

	started := time.Now()
	err := ConfigureTun(context.Background(), testTunConfig())
	if err == nil || err.Error() != "no tunnel IPv6; address on Teredo" {
		t.Fatalf("ConfigureTun = %v, want it refused for the address on Teredo", err)
	}
	if took := time.Since(started); took >= ipInterfaceWait/2 {
		t.Errorf("took %s to refuse", took)
	}
	if _, err := luid.IPAddress(testTunAddress4.Addr()); err == nil {
		t.Error("the refused adapter was given its address")
	}
}

// DisabledComponents set and Windows not restarted since: everything still has
// IPv6, and a new adapter gets its own, if a moment after its IPv4. Refusing
// it before then would fail a connect that works.
func TestTheAdaptersIPv6IsWaitedForUntilDisabledComponentsTakesEffect(t *testing.T) {
	fakeMachineIPv6(t, 0xff, func() error { return errors.New("enabled on Ethernet") }, testLoopbackLUID, testEthernetLUID)
	_, luid := openAdapterWithoutIPv6(t)

	started := time.Now()
	_, has6, err := awaitIPInterfaces(context.Background(), luid, true)
	if err != nil {
		t.Fatalf("wait for the IP interfaces: %v", err)
	}
	if has6 {
		t.Fatal("the adapter has an IPv6 interface with IPv6 unbound")
	}
	if took := time.Since(started); took < ipInterfaceWait {
		t.Errorf("gave up on the adapter's IPv6 after %s, short of %s", took, ipInterfaceWait)
	}
}

// A stop that comes during the wait ends it rather than waiting it out, and
// nothing has been configured yet.
func TestTheWaitForTheAdaptersIPv6GivesWayToAStop(t *testing.T) {
	fakeMachineIPv6(t, 0, noIPv6Elsewhere)
	_, luid := openAdapterWithoutIPv6(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(200*time.Millisecond, cancel)

	started := time.Now()
	if err := ConfigureTun(ctx, testTunConfig()); !errors.Is(err, context.Canceled) {
		t.Fatalf("ConfigureTun = %v, want it called off", err)
	}
	if took := time.Since(started); took >= ipInterfaceWait/2 {
		t.Errorf("took %s to give way", took)
	}
	if _, err := luid.IPAddress(testTunAddress4.Addr()); err == nil {
		t.Error("the adapter was given its address")
	}
	for _, route := range testRoutes {
		if hasRoute(luid, route) {
			t.Errorf("the adapter has a %s route\n%s", route, describeRoutes(luid))
		}
	}
}

// Left out, IPv6 would leave through whatever else has it, so the adapter is
// refused before anything is configured on it.
func TestAnAdapterWithoutIPv6IsRefusedWhileTheMachineHasIPv6(t *testing.T) {
	_, luid := openAdapterWithoutIPv6(t)
	if err := machineIPv6Elsewhere(luid); err == nil {
		t.Skip("nothing else on this machine has IPv6, so the adapter would be configured without it")
	}

	err := ConfigureTun(context.Background(), testTunConfig())
	if err == nil {
		t.Fatalf("an adapter without IPv6 was configured\n%s", describeRoutes(luid))
	}
	if !strings.HasPrefix(err.Error(), "no tunnel IPv6; ") {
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
