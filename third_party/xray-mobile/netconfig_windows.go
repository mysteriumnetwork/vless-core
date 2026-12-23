package XRay

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Android gets addressing, routing and DNS from VpnService.Builder, and Apple
// from NEPacketTunnelProvider. On Windows nothing does it for us, so this file
// does: it is the only part of the tunnel with no mobile counterpart.

const (
	// What Windows network settings displays for the adapter.
	adapterTunnelType = "Mysterium VPN"

	// Low enough to beat the physical interface, without touching automatic
	// metrics anywhere else.
	tunInterfaceMetric = 1

	// How long a new adapter's IP interfaces get to appear: TCP/IP can bind
	// to it after wintun has returned it.
	ipInterfaceWait = 5 * time.Second
	ipInterfacePoll = 100 * time.Millisecond

	tcpip6ParametersKeyPath = `SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters`
)

// Fixed rather than random so the adapter's LUID is known before the adapter
// exists. Resolving it by name instead would race the interface table, which a
// freshly created adapter takes a moment to appear in.
var adapterGUID = windows.GUID{
	Data1: 0x6041f8d3,
	Data2: 0x1cd4,
	Data3: 0x49a9,
	Data4: [8]byte{0x9c, 0xb3, 0x63, 0xc4, 0x8c, 0x87, 0xa4, 0xf8},
}

// Halves rather than a single default route. They win on longest-prefix match
// without replacing the existing default route, so tearing the tunnel down
// cannot leave the machine with no default route at all.
var defaultHalves = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/1"),
	netip.MustParsePrefix("128.0.0.0/1"),
	netip.MustParsePrefix("::/1"),
	netip.MustParsePrefix("8000::/1"),
}

var (
	netMu sync.Mutex
	// The one piece of configuration that does not die with the adapter: it
	// lives on the physical interface, so teardown has to remove it by hand.
	exitRoute *exitRouteState
)

type exitRouteState struct {
	luid   winipcfg.LUID
	prefix netip.Prefix
	hop    netip.Addr
}

// TunNetConfig is what Windows has to be told about the tunnel interface.
type TunNetConfig struct {
	// Address4 is assigned to the adapter, e.g. 198.18.0.1/24.
	Address4 netip.Prefix
	// Address6 is captured rather than left out. An address family with no
	// route does not get dropped, it falls through to the physical interface,
	// which leaks the real address while the UI says connected. The exits are
	// IPv4-only, so v6 is refused inside the tunnel instead, which is where
	// the client can see it fail.
	//
	// An adapter that gets no IPv6 interface, as with DisabledComponents, is
	// configured without IPv6 only when nothing else on the machine has IPv6
	// to fall through to, and the machine can be watched for it: the tunnel is
	// reported lost if something gets some later. Otherwise ConfigureTun fails.
	Address6 netip.Prefix
	// DNS servers published on the adapter. Queries to them are routed into
	// the tunnel and answered by Xray's dns-out.
	DNS []netip.Addr
	// ExitIP is the proxy endpoint, which must stay reachable off-tunnel.
	ExitIP netip.Addr
	// Routes is what is sent into the tunnel. Nil means everything: the
	// default route as two halves, for both families. A test names something
	// narrower, so that it does not take the machine's own traffic with it.
	Routes []netip.Prefix
	MTU    uint32
	// OnLost is told when the adapter goes away under a configured tunnel, or
	// IPv6 turns up outside one configured without it, at most once. Nothing
	// else would say so: traffic leaves through the physical interface, and
	// the tunnel would still be reported as up. Called on the watcher's own
	// goroutine, so it must not block and must not call back into this
	// package.
	OnLost func(error)
}

// ConfigureTun assigns the addresses, routes and DNS for the adapter opened by
// [StartTun2SocksTun]. Call it once the adapter exists and before reporting a
// tunnel as up.
//
// Any failure rolls the whole thing back, so a half-configured interface never
// outlives the call. Cancelling ctx ends the wait for the adapter's IP
// interfaces, before anything is configured.
//
// It does not install the DNS policy. That is [ApplyDNSPolicy], and it comes
// last.
func ConfigureTun(ctx context.Context, cfg TunNetConfig) error {
	netMu.Lock()
	defer netMu.Unlock()

	if !cfg.Address4.IsValid() {
		return errors.New("no tunnel address")
	}

	luid, err := winipcfg.LUIDFromGUID(&adapterGUID)
	if err != nil {
		return fmt.Errorf("resolve adapter luid: %w", err)
	}

	// Before anything is changed, so a refusal has nothing to undo.
	want6 := cfg.Address6.IsValid()
	has4, has6, err := awaitIPInterfaces(ctx, luid, want6)
	if err != nil {
		return err
	}
	if !has4 {
		if err := adapterLost(luid); err != nil {
			return err
		}
		return fmt.Errorf("tunnel has no IPv4 after %s", ipInterfaceWait)
	}
	without6 := want6 && !has6
	if without6 {
		if err := ipv6ElsewhereOnMachine(luid); err != nil {
			return noIPv6Error(err)
		}
		fmt.Fprintf(os.Stderr, "vless_core: tunnel without IPv6: neither its adapter nor anything else has any (DisabledComponents %#x)\n",
			ipv6DisabledComponents())
		cfg.Address6 = netip.Prefix{}
	}

	// Before the default routes below, not after. In between the two the
	// proxy's own connection would be routed into the tunnel it is carrying.
	if cfg.ExitIP.IsValid() {
		if err := addExitRouteLocked(cfg.ExitIP, luid); err != nil {
			return err
		}
	}

	families := []winipcfg.AddressFamily{windows.AF_INET}
	if cfg.Address6.IsValid() {
		families = append(families, windows.AF_INET6)
	}

	// The flush comes before the addresses, never after. Windows gives an
	// address routes of its own the moment it is assigned -- the on-link
	// subnet, the address itself, its broadcast -- and a flush that follows
	// deletes them for good. Whether they exist yet when the flush reads the
	// table is a race, so the adapter came up with them on one machine and
	// without them on the next.
	//
	// Measured on Windows Server 26100 and Windows 11 26200, an adapter
	// without them still delivers. A machine on a later build that reported a
	// tunnel carrying nothing was in exactly that state, and it is not known
	// whether that was why. Either way the adapter should not be left unlike
	// every other interface on the machine; wireguard-windows sets routes
	// first and addresses second.
	//
	// Not SetRoutes, which flushes and adds in one call. Its flush reports the
	// last delete failure even though it carried on, and a fresh adapter's
	// auto-created routes are routinely gone between being enumerated and
	// being deleted. That returned "Element not found" before a single route
	// had been added.
	for _, family := range families {
		if err := luid.FlushRoutes(family); err != nil &&
			!errors.Is(err, windows.ERROR_NOT_FOUND) {
			unconfigureLocked(luid)
			return fmt.Errorf("flush %s routes: %w", ipVersion(family == windows.AF_INET6), err)
		}
	}

	addresses := []netip.Prefix{cfg.Address4}
	if cfg.Address6.IsValid() {
		addresses = append(addresses, cfg.Address6)
	}
	// SetIPAddresses, one address at a time so a failure says which.
	if err := luid.FlushIPAddresses(windows.AF_UNSPEC); err != nil {
		unconfigureLocked(luid)
		return fmt.Errorf("flush addresses: %w", err)
	}
	for _, address := range addresses {
		if err := luid.AddIPAddress(address); err != nil {
			unconfigureLocked(luid)
			return fmt.Errorf("set %s address %s: %w", ipVersion(address.Addr().Is6()), address, err)
		}
	}

	routes := cfg.Routes
	if routes == nil {
		routes = defaultHalves
	}
	for _, route := range routes {
		if route.Addr().Is6() && !cfg.Address6.IsValid() {
			continue
		}
		hop := netip.IPv4Unspecified()
		if route.Addr().Is6() {
			hop = netip.IPv6Unspecified()
		}
		// Named individually: one prefix failing says which family and which
		// half, where the batch call could only say that something did.
		if err := luid.AddRoute(route, hop, 0); err != nil {
			unconfigureLocked(luid)
			return fmt.Errorf("add %s route %s: %w", ipVersion(route.Addr().Is6()), route, err)
		}
	}
	for _, family := range families {
		if err := setInterfaceParams(luid, family, cfg.MTU); err != nil {
			unconfigureLocked(luid)
			return err
		}
	}

	// The adapter's own servers are not enough on their own: see the comment
	// in nrpt_windows.go for why the query would otherwise still reach the
	// LAN router in the clear.
	if len(cfg.DNS) > 0 {
		if err := luid.SetDNS(windows.AF_INET, cfg.DNS, nil); err != nil {
			unconfigureLocked(luid)
			return fmt.Errorf("set dns: %w", err)
		}
	}

	if err := startWatchLocked(luid, without6, cfg.OnLost); err != nil {
		unconfigureLocked(luid)
		return noIPv6Error(err)
	}
	return nil
}

// UnconfigureTun removes what [ConfigureTun] added. Safe to call when nothing
// was configured, and safe to call before the adapter is closed or after.
func UnconfigureTun() {
	netMu.Lock()
	defer netMu.Unlock()

	luid, err := winipcfg.LUIDFromGUID(&adapterGUID)
	if err != nil {
		// The adapter is already gone, which takes its own configuration with
		// it. The exit route and the DNS policy live outside the adapter and
		// are not covered by that, so they still have to go.
		stopWatchLocked()
		removeNRPT()
		removeExitRouteLocked()
		return
	}
	unconfigureLocked(luid)
}

func unconfigureLocked(luid winipcfg.LUID) {
	// Best effort throughout: this runs on failure paths, where the thing
	// being undone may never have been applied.
	//
	// The watcher before anything it watches, or it would read this teardown
	// as the adapter being lost.
	stopWatchLocked()
	// Then the policy. It outlives the adapter, so leaving it in place while
	// the rest goes would point every lookup on the machine at a resolver
	// reached through a tunnel that no longer exists.
	removeNRPT()
	_ = luid.FlushDNS(windows.AF_INET)
	_ = luid.FlushRoutes(windows.AF_UNSPEC)
	_ = luid.FlushIPAddresses(windows.AF_UNSPEC)
	removeExitRouteLocked()
}

func addExitRouteLocked(exit netip.Addr, tunLUID winipcfg.LUID) error {
	if !exit.Is4() {
		return fmt.Errorf("exit address %s is not ipv4", exit)
	}

	hop, physical, err := defaultGatewayExcluding(tunLUID)
	if err != nil {
		return err
	}

	prefix := netip.PrefixFrom(exit, exit.BitLen())
	if err := physical.AddRoute(prefix, hop, 0); err != nil &&
		!errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return fmt.Errorf("add exit route %s via %s: %w", prefix, hop, err)
	}

	exitRoute = &exitRouteState{luid: physical, prefix: prefix, hop: hop}
	return nil
}

func removeExitRouteLocked() {
	if exitRoute == nil {
		return
	}
	_ = exitRoute.luid.DeleteRoute(exitRoute.prefix, exitRoute.hop)
	exitRoute = nil
}

// MoveExitRoute points the configured tunnel's exit host route at another
// exit, for a tunnel switching servers. The new route goes in before the old
// one comes out, as when the default route moves.
func MoveExitRoute(exit netip.Addr) error {
	netMu.Lock()
	defer netMu.Unlock()

	if exitRoute == nil {
		return errors.New("no tunnel is configured")
	}
	if exitRoute.prefix == netip.PrefixFrom(exit, exit.BitLen()) {
		return nil
	}
	luid, err := winipcfg.LUIDFromGUID(&adapterGUID)
	if err != nil {
		return fmt.Errorf("resolve adapter luid: %w", err)
	}

	previous := *exitRoute
	// Replaces exitRoute only once the new route is in.
	if err := addExitRouteLocked(exit, luid); err != nil {
		return err
	}
	_ = previous.luid.DeleteRoute(previous.prefix, previous.hop)
	return nil
}

// defaultGatewayExcluding finds the default route the machine would use if the
// tunnel were not there, which is the one the proxy's own traffic has to keep
// using.
func defaultGatewayExcluding(exclude winipcfg.LUID) (netip.Addr, winipcfg.LUID, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("read route table: %w", err)
	}

	var (
		bestHop  netip.Addr
		bestLUID winipcfg.LUID
		best     uint32
		found    bool
	)
	for i := range rows {
		row := &rows[i]
		if row.DestinationPrefix.PrefixLength != 0 || row.InterfaceLUID == exclude {
			continue
		}
		hop := row.NextHop.Addr()
		if !hop.IsValid() || hop.IsUnspecified() {
			continue
		}
		// Windows ranks by route metric plus interface metric, so comparing
		// route metrics alone picks the wrong gateway on a machine with both
		// wifi and ethernet up.
		total := row.Metric + interfaceMetric(row.InterfaceLUID)
		if !found || total < best {
			bestHop, bestLUID, best, found = hop, row.InterfaceLUID, total, true
		}
	}
	if !found {
		return netip.Addr{}, 0, errors.New("no default route to reach the exit through")
	}
	return bestHop, bestLUID, nil
}

func interfaceMetric(luid winipcfg.LUID) uint32 {
	row, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		return 0
	}
	return row.Metric
}

func setInterfaceParams(luid winipcfg.LUID, family winipcfg.AddressFamily, mtu uint32) error {
	row, err := luid.IPInterface(family)
	if err != nil {
		return fmt.Errorf("read %s interface: %w", ipVersion(family == windows.AF_INET6), err)
	}
	row.UseAutomaticMetric = false
	row.Metric = tunInterfaceMetric
	if mtu > 0 {
		row.NLMTU = mtu
	}
	if err := row.Set(); err != nil {
		return fmt.Errorf("set %s interface metric: %w", ipVersion(family == windows.AF_INET6), err)
	}
	return nil
}

// ipVersion names an address family in errors.
func ipVersion(v6 bool) string {
	if v6 {
		return "IPv6"
	}
	return "IPv4"
}

// What the machine says about its IPv6, as variables only so that tests can
// stand in for it. Replaced under netMu.
var (
	ipv6ElsewhereOnMachine  = machineIPv6Elsewhere
	ipv6InterfacesOnMachine = readIPv6Interfaces
	ipv6DisabledComponents  = readDisabledComponents
)

// awaitIPInterfaces waits for TCP/IP to bind to the adapter, and reports which
// families it did. IPv6 is not waited for where DisabledComponents has it off:
// it is not coming, whether the tunnel then goes without it or is refused. The
// registry alone cannot say so, as a change to it waits for a restart.
func awaitIPInterfaces(ctx context.Context, luid winipcfg.LUID, want6 bool) (has4, has6 bool, err error) {
	off := want6 && ipv6SwitchedOff(ipv6DisabledComponents())
	deadline := time.Now().Add(ipInterfaceWait)
	poll := time.NewTicker(ipInterfacePoll)
	defer poll.Stop()
	for {
		_, err4 := luid.IPInterface(windows.AF_INET)
		_, err6 := luid.IPInterface(windows.AF_INET6)
		has4, has6 = err4 == nil, err6 == nil
		settled := has4 && (!want6 || has6 || (off && ipv6OffOnMachine(luid)))
		if settled || !time.Now().Before(deadline) {
			return has4, has6, nil
		}
		select {
		case <-ctx.Done():
			return has4, has6, ctx.Err()
		case <-poll.C:
		}
	}
}

// ipv6OffOnMachine is [ipv6OffTookEffect] for this machine. Interfaces that
// cannot be read do not show that it did.
func ipv6OffOnMachine(tun winipcfg.LUID) bool {
	interfaces, err := ipv6InterfacesOnMachine()
	return err == nil && ipv6OffTookEffect(uint64(tun), interfaces)
}

// machineIPv6Elsewhere is [ipv6Elsewhere] for this machine. Tables that cannot
// be read are reported too: they cannot rule IPv6 out.
func machineIPv6Elsewhere(tun winipcfg.LUID) error {
	state, err := readIPv6State()
	if err != nil {
		return err
	}
	return ipv6Elsewhere(uint64(tun), state, interfaceName)
}

// readDisabledComponents is the registry's DisabledComponents, or 0 where it
// is not set.
func readDisabledComponents() uint32 {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, tcpip6ParametersKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return 0
	}
	defer key.Close()
	value, _, err := key.GetIntegerValue("DisabledComponents")
	if err != nil {
		return 0
	}
	return uint32(value)
}

// readIPv6Interfaces is every interface IPv6 is enabled on.
func readIPv6Interfaces() ([]uint64, error) {
	rows, err := winipcfg.GetIPInterfaceTable(windows.AF_INET6)
	if err != nil && !noIPv6Entries(err) {
		return nil, fmt.Errorf("read IPv6 interfaces: %w", err)
	}
	var interfaces []uint64
	for i := range rows {
		interfaces = append(interfaces, uint64(rows[i].InterfaceLUID))
	}
	return interfaces, nil
}

func readIPv6State() (ipv6State, error) {
	var state ipv6State

	interfaces, err := readIPv6Interfaces()
	if err != nil {
		return state, err
	}
	state.interfaces = interfaces

	addresses, err := winipcfg.GetUnicastIPAddressTable(windows.AF_INET6)
	if err != nil && !noIPv6Entries(err) {
		return state, fmt.Errorf("read IPv6 addresses: %w", err)
	}
	for i := range addresses {
		state.addresses = append(state.addresses, ipv6Address{
			luid: uint64(addresses[i].InterfaceLUID),
			addr: addresses[i].Address.Addr(),
		})
	}

	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET6)
	if err != nil && !noIPv6Entries(err) {
		return state, fmt.Errorf("read IPv6 routes: %w", err)
	}
	for i := range routes {
		if routes[i].DestinationPrefix.PrefixLength == 0 {
			state.defaultRoutes = append(state.defaultRoutes, uint64(routes[i].InterfaceLUID))
		}
	}
	return state, nil
}

// noIPv6Entries is how the table reads say there is nothing to return: no
// entries, or no IPv6 stack.
func noIPv6Entries(err error) bool {
	return errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_NOT_SUPPORTED)
}

// interfaceName is what Windows network settings calls the interface.
func interfaceName(luid uint64) string {
	if row, err := winipcfg.LUID(luid).Interface(); err == nil && row.Alias() != "" {
		return row.Alias()
	}
	return fmt.Sprintf("interface %#x", luid)
}
