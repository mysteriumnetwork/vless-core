package XRay

import (
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// These run against the machine's real interfaces and route table, which is
// the only place the calls underneath can be exercised at all. Nothing here
// touches a route the machine uses: the one address routed is TEST-NET-1,
// which is reserved for documentation and goes nowhere.

// No interface has this.
const noSuchAdapter = winipcfg.LUID(0x00ffffffffffffff)

var testExit = netip.MustParseAddr("192.0.2.1")

func physicalInterface(t *testing.T) winipcfg.LUID {
	t.Helper()
	hop, luid, err := defaultGatewayExcluding(0)
	if err != nil {
		t.Skipf("this machine has no default route: %v", err)
	}
	if !hop.Is4() || hop.IsUnspecified() {
		t.Fatalf("default gateway %v is not a usable next hop", hop)
	}
	return luid
}

func TestFindsTheDefaultGateway(t *testing.T) {
	luid := physicalInterface(t)
	if _, err := luid.Interface(); err != nil {
		t.Fatalf("the default route names an interface that is not there: %v", err)
	}
}

func TestAnAdapterThatIsThereIsNotLost(t *testing.T) {
	if err := adapterLost(physicalInterface(t)); err != nil {
		t.Fatalf("a working interface was reported lost: %v", err)
	}
}

func TestAnAdapterThatIsGoneIsLost(t *testing.T) {
	if err := adapterLost(noSuchAdapter); err == nil {
		t.Fatal("an interface that does not exist was not reported lost")
	}
}

// The whole path, with the real notifications: registered, woken, and the
// loss carried out to whoever asked. The adapter is one that was never
// there, which is what a removed one looks like.
func TestTheWatcherReportsALostAdapter(t *testing.T) {
	lost := make(chan error, 1)

	netMu.Lock()
	err := startWatchLocked(noSuchAdapter, false, func(err error) { lost <- err })
	w := watch
	netMu.Unlock()
	if err != nil {
		t.Fatalf("start the watcher: %v", err)
	}
	if w == nil {
		t.Fatal("no change notification could be registered")
	}
	t.Cleanup(func() {
		netMu.Lock()
		stopWatchLocked()
		netMu.Unlock()
	})

	w.poke()

	select {
	case err := <-lost:
		if err == nil {
			t.Fatal("a loss was reported without a reason")
		}
	case <-time.After(watchSettle + watchRecheck + 5*time.Second):
		t.Fatal("the lost adapter was never reported")
	}
}

func TestTheWatcherSaysNothingAboutAHealthyAdapter(t *testing.T) {
	luid := physicalInterface(t)
	// No concern of a tunnel that has IPv6 of its own.
	fakeMachineIPv6(t, 0, func() error { return errors.New("enabled on Ethernet") })
	lost := make(chan error, 1)

	netMu.Lock()
	err := startWatchLocked(luid, false, func(err error) { lost <- err })
	w := watch
	netMu.Unlock()
	if err != nil {
		t.Fatalf("start the watcher: %v", err)
	}
	if w == nil {
		t.Fatal("no change notification could be registered")
	}

	w.poke()

	select {
	case err := <-lost:
		t.Fatalf("a working interface was reported lost: %v", err)
	case <-time.After(watchSettle + watchRecheck + time.Second):
	}

	// Stopping must come back, with the notifications still registered and
	// the goroutine possibly mid-check.
	stopped := make(chan struct{})
	go func() {
		netMu.Lock()
		stopWatchLocked()
		netMu.Unlock()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("stopping the watcher did not return")
	}
}

// A tunnel without IPv6 holds only while nothing else has any. Something that
// gets some later, a dock or a tethered phone, is reported as the tunnel lost;
// until then the tunnel is left alone.
func TestTheWatcherReportsIPv6TurningUpOutsideATunnelWithoutIt(t *testing.T) {
	luid := physicalInterface(t)
	var turnedUp atomic.Bool
	fakeMachineIPv6(t, 0xff, func() error {
		if turnedUp.Load() {
			return errors.New("enabled on Ethernet 2")
		}
		return nil
	})
	lost := make(chan error, 1)

	netMu.Lock()
	err := startWatchLocked(luid, true, func(err error) { lost <- err })
	w := watch
	netMu.Unlock()
	if err != nil {
		t.Fatalf("start the watcher: %v", err)
	}
	if w == nil {
		t.Fatal("no change notification could be registered")
	}
	t.Cleanup(func() {
		netMu.Lock()
		stopWatchLocked()
		netMu.Unlock()
	})

	w.poke()
	select {
	case err := <-lost:
		t.Fatalf("reported lost while nothing else had IPv6: %v", err)
	case <-time.After(watchSettle + watchRecheck + time.Second):
	}

	turnedUp.Store(true)
	w.poke()
	select {
	case err := <-lost:
		if want := "no tunnel IPv6; enabled on Ethernet 2"; err == nil || err.Error() != want {
			t.Fatalf("reported %v, want %q", err, want)
		}
	case <-time.After(watchSettle + watchRecheck + 5*time.Second):
		t.Fatal("IPv6 outside the tunnel was never reported")
	}
}

// fakeRegistration replaces how the watcher registers for changes until the
// test ends.
func fakeRegistration(t *testing.T, replace func()) {
	t.Helper()
	netMu.Lock()
	routes, interfaces, addresses := registerRouteChange, registerInterfaceChange, registerAddressChange
	replace()
	netMu.Unlock()
	t.Cleanup(func() {
		netMu.Lock()
		registerRouteChange, registerInterfaceChange, registerAddressChange = routes, interfaces, addresses
		netMu.Unlock()
	})
}

var errNotRegistered = errors.New("no notifications today")

func noRouteChanges(func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2)) (*winipcfg.RouteChangeCallback, error) {
	return nil, errNotRegistered
}

func noInterfaceChanges(func(winipcfg.MibNotificationType, *winipcfg.MibIPInterfaceRow)) (*winipcfg.InterfaceChangeCallback, error) {
	return nil, errNotRegistered
}

func noAddressChanges(func(winipcfg.MibNotificationType, *winipcfg.MibUnicastIPAddressRow)) (*winipcfg.UnicastAddressChangeCallback, error) {
	return nil, errNotRegistered
}

// Each kind of change is one that IPv6 can turn up by, so a tunnel without it
// needs them all. One with it does as it did before there was a watcher.
func TestOnlyATunnelWithoutIPv6NeedsItsWatcher(t *testing.T) {
	luid := physicalInterface(t)
	tests := []struct {
		name string
		fail func()
		want string
	}{
		{"routes", func() { registerRouteChange = noRouteChanges }, "watch routes: "},
		{"interfaces", func() { registerInterfaceChange = noInterfaceChanges }, "watch interfaces: "},
		{"addresses", func() { registerAddressChange = noAddressChanges }, "watch addresses: "},
		{"all of them", func() {
			registerRouteChange = noRouteChanges
			registerInterfaceChange = noInterfaceChanges
			registerAddressChange = noAddressChanges
		}, "watch routes: "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeRegistration(t, tt.fail)
			netMu.Lock()
			defer netMu.Unlock()
			defer stopWatchLocked()

			if err := startWatchLocked(luid, false, nil); err != nil {
				t.Errorf("a tunnel with IPv6 was refused: %v", err)
			}
			err := startWatchLocked(luid, true, nil)
			if !errors.Is(err, errNotRegistered) || !strings.HasPrefix(err.Error(), tt.want) {
				t.Errorf("a tunnel without IPv6: %v, want %q and why", err, tt.want)
			}
			if watch != nil {
				t.Error("the refused watcher was left in place")
			}
		})
	}
}

// A refused watcher is not kept, so nothing would unregister later what it
// left registered.
func TestARefusedWatcherIsToldOfNothingMore(t *testing.T) {
	requireElevated(t)
	luid := physicalInterface(t)
	var told atomic.Int32
	fakeRegistration(t, func() {
		registerRouteChange = func(cb func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2)) (*winipcfg.RouteChangeCallback, error) {
			return winipcfg.RegisterRouteChangeCallback(func(kind winipcfg.MibNotificationType, row *winipcfg.MibIPforwardRow2) {
				told.Add(1)
				cb(kind, row)
			})
		}
		registerAddressChange = noAddressChanges
	})

	netMu.Lock()
	defer netMu.Unlock()
	defer stopWatchLocked()
	toldOfARoute := func() bool {
		t.Helper()
		before := told.Load()
		if err := addExitRouteLocked(testExit, 0); err != nil {
			t.Fatalf("add a route: %v", err)
		}
		removeExitRouteLocked()
		time.Sleep(time.Second)
		return told.Load() != before
	}

	if err := startWatchLocked(luid, false, nil); err != nil {
		t.Fatalf("start the watcher: %v", err)
	}
	if !toldOfARoute() {
		t.Fatal("a running watcher was not told of a route")
	}
	if err := startWatchLocked(luid, true, nil); !errors.Is(err, errNotRegistered) {
		t.Fatalf("start the watcher = %v, want it refused", err)
	}
	if toldOfARoute() {
		t.Error("the refused watcher is still told of routes")
	}
}

// ConfigureTun looks for IPv6 elsewhere first and registers last. What turns
// up in between wakes nobody, so it is looked for again.
func TestIPv6ThatTurnsUpBeforeTheWatcherIsFound(t *testing.T) {
	luid := physicalInterface(t)
	turnedUp := false
	fakeMachineIPv6(t, 0xff, func() error {
		if turnedUp {
			return errors.New("enabled on Ethernet 2")
		}
		return nil
	})

	netMu.Lock()
	defer netMu.Unlock()
	defer stopWatchLocked()

	if err := startWatchLocked(luid, true, nil); err != nil {
		t.Fatalf("refused while nothing else had IPv6: %v", err)
	}
	turnedUp = true
	if err := startWatchLocked(luid, true, nil); err == nil || err.Error() != "enabled on Ethernet 2" {
		t.Errorf("start the watcher = %v, want it refused for Ethernet 2", err)
	}
	if watch != nil {
		t.Error("the refused watcher was left in place")
	}
}

// A transition tunnel that gets its first routable address changes nothing but
// its addresses. So the other notifications are registered here without being
// passed on, and an address the test assigns has to be what wakes the watcher.
func TestAnAddressAloneWakesTheWatcherOfATunnelWithoutIPv6(t *testing.T) {
	_, luid := openAdapter(t)
	var turnedUp atomic.Bool
	fakeMachineIPv6(t, 0xff, func() error {
		if turnedUp.Load() {
			return errors.New("address on Teredo")
		}
		return nil
	})
	fakeRegistration(t, func() {
		registerRouteChange = func(func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2)) (*winipcfg.RouteChangeCallback, error) {
			return winipcfg.RegisterRouteChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2) {})
		}
		registerInterfaceChange = func(func(winipcfg.MibNotificationType, *winipcfg.MibIPInterfaceRow)) (*winipcfg.InterfaceChangeCallback, error) {
			return winipcfg.RegisterInterfaceChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPInterfaceRow) {})
		}
	})
	lost := make(chan error, 1)

	netMu.Lock()
	err := startWatchLocked(luid, true, func(err error) { lost <- err })
	w := watch
	netMu.Unlock()
	if err != nil {
		t.Fatalf("start the watcher: %v", err)
	}
	stop := func() {
		netMu.Lock()
		stopWatchLocked()
		netMu.Unlock()
	}
	t.Cleanup(stop)

	turnedUp.Store(true)
	if err := luid.AddIPAddress(testTunAddress4); err != nil {
		t.Fatalf("assign an address: %v", err)
	}
	select {
	case err := <-lost:
		if want := "no tunnel IPv6; address on Teredo"; err == nil || err.Error() != want {
			t.Fatalf("reported %v, want %q", err, want)
		}
	case <-time.After(watchSettle + watchRecheck + 5*time.Second):
		t.Fatal("the new address did not wake the watcher")
	}

	// Stopped, it is told of no more of them.
	stop()
	select {
	case <-w.wake:
	default:
	}
	if err := luid.DeleteIPAddress(testTunAddress4); err != nil {
		t.Fatalf("take the address back: %v", err)
	}
	time.Sleep(time.Second)
	if len(w.wake) != 0 {
		t.Error("the stopped watcher is still told of address changes")
	}
}

// A network switch, as far as the exit's route is concerned: the route is
// gone and the default route says where it belongs now.
func TestTheExitRouteIsPutBackWhenItGoesMissing(t *testing.T) {
	requireElevated(t)
	physicalInterface(t)

	netMu.Lock()
	defer netMu.Unlock()
	t.Cleanup(func() {
		netMu.Lock()
		removeExitRouteLocked()
		netMu.Unlock()
	})

	if err := addExitRouteLocked(testExit, 0); err != nil {
		t.Fatalf("pin the exit: %v", err)
	}
	pinned := *exitRoute
	if _, err := pinned.luid.Route(pinned.prefix, pinned.hop); err != nil {
		t.Fatalf("the exit route is not in the table: %v", err)
	}

	// What an interface going down and coming back does to it.
	if err := pinned.luid.DeleteRoute(pinned.prefix, pinned.hop); err != nil {
		t.Fatalf("drop the exit route: %v", err)
	}

	followDefaultRouteLocked(0)

	if exitRoute == nil {
		t.Fatal("the exit route was forgotten")
	}
	if _, err := exitRoute.luid.Route(exitRoute.prefix, exitRoute.hop); err != nil {
		t.Fatalf("the exit route was not put back: %v", err)
	}

	removeExitRouteLocked()
	if _, err := pinned.luid.Route(pinned.prefix, pinned.hop); err == nil {
		t.Fatal("the exit route outlived its removal")
	}
}

// With the route where it should be there is nothing to do, and doing
// something anyway would notify the watcher, which would do it again.
func TestAnExitRouteThatIsInPlaceIsLeftAlone(t *testing.T) {
	requireElevated(t)
	physicalInterface(t)

	netMu.Lock()
	defer netMu.Unlock()
	t.Cleanup(func() {
		netMu.Lock()
		removeExitRouteLocked()
		netMu.Unlock()
	})

	if err := addExitRouteLocked(testExit, 0); err != nil {
		t.Fatalf("pin the exit: %v", err)
	}
	before := exitRoute

	followDefaultRouteLocked(0)

	if exitRoute != before {
		t.Fatal("a route that was already right was replaced")
	}
}
