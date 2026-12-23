package XRay

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	wgtun "golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// These run against a real wintun adapter, on a real route table. Nothing
// else here does: the rest of the Windows tests exercise the registry and the
// logic around it, and a tunnel whose adapter carried nothing passed all of
// them.
//
// They need wintun.dll where the system can load it and an elevated process.
// CI has both and sets requireWintun, so that an adapter which cannot be made
// there fails the run instead of skipping it.

const requireWintun = "VLESS_REQUIRE_WINTUN"

var (
	// What the core assigns, so the adapter is the one it would be.
	testTunAddress4 = netip.MustParsePrefix("198.18.0.1/24")
	testTunAddress6 = netip.MustParsePrefix("fd00:2::1/64")
	testTunResolver = netip.MustParseAddr("198.18.0.2")

	// Documentation ranges, not the default route: on a CI runner the
	// machine's own traffic is the job itself.
	testRoutes = []netip.Prefix{
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
)

// Adapters of the tests' own, never the app's. Windows keeps an adapter's
// settings by GUID after the adapter is gone, IPv6 unbound from it included,
// and a test run can be killed before it puts anything back.
var (
	testAdapterGUID = windows.GUID{
		Data1: 0x5401dc5e,
		Data2: 0x2126,
		Data3: 0x4c92,
		Data4: [8]byte{0xa8, 0xe1, 0x5b, 0xcd, 0x0f, 0x13, 0xe8, 0x9d},
	}
	// Apart from the one above, which has to keep its IPv6.
	testNoIPv6AdapterGUID = windows.GUID{
		Data1: 0x8f1e8a8f,
		Data2: 0x1533,
		Data3: 0x4995,
		Data4: [8]byte{0x9b, 0xc9, 0x06, 0xd3, 0xa1, 0xf6, 0xb8, 0x73},
	}
)

func init() { adapterGUID = testAdapterGUID }

func windowsBuild() string {
	v := windows.RtlGetVersion()
	return fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
}

func openAdapter(t *testing.T) (wgtun.Device, winipcfg.LUID) {
	t.Helper()
	return openAdapterNamed(t, "Mysterium VPN Test")
}

func openAdapterNamed(t *testing.T, name string) (wgtun.Device, winipcfg.LUID) {
	t.Helper()
	requireElevated(t)

	wgtun.WintunTunnelType = adapterTunnelType
	wgtun.WintunStaticRequestedGUID = &adapterGUID

	var (
		dev wgtun.Device
		err error
	)
	func() {
		// The wintun binding panics when the DLL is not there to load.
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("%v", r)
			}
		}()
		dev, err = wgtun.CreateTUN(name, 1500)
	}()
	if err != nil {
		if os.Getenv(requireWintun) != "" {
			t.Fatalf("create the adapter: %v", err)
		}
		t.Skipf("no wintun adapter to test against: %v", err)
	}
	t.Cleanup(func() {
		UnconfigureTun()
		_ = dev.Close()
	})
	return dev, winipcfg.LUID(dev.(*wgtun.NativeTun).LUID())
}

func adapterRoutes(luid winipcfg.LUID) []netip.Prefix {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return nil
	}
	var routes []netip.Prefix
	for i := range rows {
		if rows[i].InterfaceLUID == luid {
			routes = append(routes, rows[i].DestinationPrefix.Prefix())
		}
	}
	return routes
}

func describeRoutes(luid winipcfg.LUID) string {
	routes := adapterRoutes(luid)
	lines := make([]string, 0, len(routes))
	for _, route := range routes {
		lines = append(lines, "  "+route.String())
	}
	sort.Strings(lines)
	return "routes on the adapter:\n" + strings.Join(lines, "\n")
}

func hasRoute(luid winipcfg.LUID, want netip.Prefix) bool {
	for _, route := range adapterRoutes(luid) {
		if route == want {
			return true
		}
	}
	return false
}

func waitForRoute(luid winipcfg.LUID, want netip.Prefix, within time.Duration) bool {
	deadline := time.Now().Add(within)
	for {
		if hasRoute(luid, want) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// farSide stands in for everything behind the adapter: it reads what the
// system sends into it and answers datagrams for the resolver's address, the
// way the bridge and Xray do in a real tunnel.
type farSide struct {
	seen     atomic.Int32
	answered atomic.Int32
}

const replyPrefix = "re:"

func startFarSide(dev wgtun.Device) *farSide {
	far := &farSide{}
	go func() {
		bufs := [][]byte{make([]byte, 2048)}
		sizes := make([]int, 1)
		for {
			if _, err := dev.Read(bufs, sizes, 0); err != nil {
				return
			}
			reply := far.replyTo(bufs[0][:sizes[0]])
			if reply == nil {
				continue
			}
			far.answered.Add(1)
			_, _ = dev.Write([][]byte{reply}, 0)
		}
	}()
	return far
}

// replyTo answers an IPv4 UDP datagram addressed to the resolver's port 53,
// and ignores everything else Windows sends an adapter on its own.
func (far *farSide) replyTo(packet []byte) []byte {
	const udp = 17
	if len(packet) < 28 || packet[0]>>4 != 4 || packet[9] != udp {
		return nil
	}
	ihl := int(packet[0]&0x0f) * 4
	if len(packet) < ihl+8 {
		return nil
	}
	src, _ := netip.AddrFromSlice(packet[12:16])
	dst, _ := netip.AddrFromSlice(packet[16:20])
	srcPort := binary.BigEndian.Uint16(packet[ihl:])
	dstPort := binary.BigEndian.Uint16(packet[ihl+2:])
	if dst != testTunResolver || dstPort != 53 {
		return nil
	}
	far.seen.Add(1)

	payload := append([]byte(replyPrefix), packet[ihl+8:]...)
	reply := make([]byte, 28+len(payload))
	reply[0] = 0x45
	binary.BigEndian.PutUint16(reply[2:], uint16(len(reply)))
	reply[8] = 64
	reply[9] = udp
	copy(reply[12:16], dst.AsSlice())
	copy(reply[16:20], src.AsSlice())
	binary.BigEndian.PutUint16(reply[10:], headerChecksum(reply[:20]))
	binary.BigEndian.PutUint16(reply[20:], dstPort)
	binary.BigEndian.PutUint16(reply[22:], srcPort)
	binary.BigEndian.PutUint16(reply[24:], uint16(8+len(payload)))
	// The UDP checksum stays zero, which IPv4 reads as "none".
	copy(reply[28:], payload)
	return reply
}

func headerChecksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// roundTrip sends a datagram to the resolver's address from an ordinary
// socket, as the system's own lookups do, and waits for the far side's answer
// to arrive on it.
func roundTrip(within time.Duration) error {
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(testTunResolver, 53)))
	if err != nil {
		return fmt.Errorf("open a socket to the resolver: %w", err)
	}
	defer conn.Close()

	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	message := []byte("tunpath-" + hex.EncodeToString(nonce[:]))
	want := append([]byte(replyPrefix), message...)

	deadline := time.Now().Add(within)
	buf := make([]byte, 512)
	for time.Now().Before(deadline) {
		_, _ = conn.Write(message)
		_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		for {
			n, err := conn.Read(buf)
			if err != nil {
				break
			}
			if bytes.Equal(buf[:n], want) {
				return nil
			}
		}
	}
	return fmt.Errorf("no reply reached the socket in %s (sent from %s)", within, conn.LocalAddr())
}

// The whole point of the adapter, and the thing no other test here covers:
// what the system sends into it arrives, and what comes back out of it is
// delivered.
func TestAConfiguredAdapterCarriesTrafficBothWays(t *testing.T) {
	dev, luid := openAdapter(t)
	far := startFarSide(dev)

	err := ConfigureTun(context.Background(), TunNetConfig{
		Address4: testTunAddress4,
		Address6: testTunAddress6,
		DNS:      []netip.Addr{testTunResolver},
		MTU:      1500,
		Routes:   testRoutes,
	})
	if err != nil {
		t.Fatalf("ConfigureTun: %v", err)
	}

	// Windows adds these for an address when it is assigned. Without them
	// the adapter has an address nothing can be delivered to.
	own := netip.PrefixFrom(testTunAddress4.Addr(), 32)
	for _, route := range []netip.Prefix{own, testTunAddress4.Masked()} {
		if !waitForRoute(luid, route, 5*time.Second) {
			t.Errorf("the adapter has no %s route\n%s", route, describeRoutes(luid))
		}
	}
	for _, route := range testRoutes {
		if !hasRoute(luid, route) {
			t.Errorf("the adapter has no %s route\n%s", route, describeRoutes(luid))
		}
	}

	if err := roundTrip(5 * time.Second); err != nil {
		t.Fatalf("%v; the far side saw %d datagram(s) and answered %d\n%s",
			err, far.seen.Load(), far.answered.Load(), describeRoutes(luid))
	}
	t.Logf("windows %s: the far side saw %d datagram(s) and answered %d\n%s",
		windowsBuild(), far.seen.Load(), far.answered.Load(), describeRoutes(luid))
}

// Why ConfigureTun flushes before it assigns the address, shown on the real
// thing: do it the other way round, once the routes Windows adds for the
// address are there to be deleted, and they are gone for good. That order
// shipped, and left them or not depending on which of the two the machine got
// to first.
func TestFlushingAfterTheAddressDeletesItsRoutes(t *testing.T) {
	dev, luid := openAdapter(t)
	far := startFarSide(dev)

	if err := luid.SetIPAddresses([]netip.Prefix{testTunAddress4}); err != nil {
		t.Fatalf("set the address: %v", err)
	}
	own := netip.PrefixFrom(testTunAddress4.Addr(), 32)
	subnet := testTunAddress4.Masked()
	for _, route := range []netip.Prefix{own, subnet} {
		if !waitForRoute(luid, route, 5*time.Second) {
			t.Fatalf("Windows gave the address no %s route, which is what this test is about\n%s",
				route, describeRoutes(luid))
		}
	}
	before := describeRoutes(luid)

	if err := luid.FlushRoutes(windows.AF_INET); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
		t.Fatalf("flush: %v", err)
	}
	// What the tunnel adds next: a route that sends the resolver's address
	// into the adapter, as the default route's halves do.
	if err := luid.AddRoute(netip.MustParsePrefix("198.18.0.0/16"), netip.IPv4Unspecified(), 0); err != nil {
		t.Fatalf("add the route into the adapter: %v", err)
	}

	time.Sleep(time.Second)
	for _, route := range []netip.Prefix{own, subnet} {
		if hasRoute(luid, route) {
			t.Fatalf("Windows put %s back after the flush, so the order no longer matters here\nbefore the flush, %s\nafter, %s",
				route, before, describeRoutes(luid))
		}
	}

	// Recorded, not asserted. Whether an adapter in this state still carries
	// traffic has not been the same on every Windows this was tried on, and
	// the tunnel does not rely on either answer: it keeps the routes.
	delivery := "a reply still got through"
	if err := roundTrip(3 * time.Second); err != nil {
		delivery = err.Error()
	}
	t.Logf("windows %s, adapter without its address routes: %s (far side saw %d, answered %d)\nbefore the flush, %s\nafter, %s",
		windowsBuild(), delivery, far.seen.Load(), far.answered.Load(), before, describeRoutes(luid))
}
