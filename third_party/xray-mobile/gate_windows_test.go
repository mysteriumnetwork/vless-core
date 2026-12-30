package XRay

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/mysteriumnetwork/vless-core/xray-mobile/internal/loopback"
)

// The readiness check that goes through the adapter, run against everything
// it goes through in a real tunnel: the adapter, the bridge, Xray's SOCKS
// inbound and the dns outbound behind it. Only the exit is missing. A resolver
// on this machine stands in for it, and Xray is told to reach that directly,
// so nothing here needs a server or a credential.

const gateName = "example.test"

// localUpstream is the resolver Xray asks: it answers every A question with
// one address, and everything else with nothing.
func localUpstream(t *testing.T) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen for the stand-in resolver: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			// The question ends after its name's root label, type and class.
			end := 12
			for end < n && buf[end] != 0 {
				end += int(buf[end]) + 1
			}
			end += 5
			if n < 12 || end > n {
				continue
			}
			const typeA = 1
			isA := binary.BigEndian.Uint16(buf[end-4:]) == typeA

			reply := append([]byte(nil), buf[:end]...)
			reply[2], reply[3] = 0x81, 0x80
			binary.BigEndian.PutUint16(reply[4:], 1)
			binary.BigEndian.PutUint16(reply[6:], 0)
			binary.BigEndian.PutUint16(reply[8:], 0)
			binary.BigEndian.PutUint16(reply[10:], 0)
			if isA {
				binary.BigEndian.PutUint16(reply[6:], 1)
				// The name again by pointer, A, IN, a minute, 192.0.2.1.
				reply = append(reply, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1)
			}
			_, _ = conn.WriteToUDPAddrPort(reply, from)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

// gateConfig is the config the app sends, with the resolver pointed at
// [upstream] and the exit swapped for a direct connection to it.
func gateConfig(t *testing.T, upstream netip.AddrPort, socksPort int, user, pass string) []byte {
	t.Helper()
	var parsed map[string]any
	if err := json.Unmarshal([]byte(dartConfig), &parsed); err != nil {
		t.Fatalf("parse the fixture: %v", err)
	}
	dns, _ := parsed["dns"].(map[string]any)
	outbounds, _ := parsed["outbounds"].([]any)
	if dns == nil || len(outbounds) == 0 {
		t.Fatal("the fixture no longer has the dns block and outbounds this expects")
	}
	dns["servers"] = []any{map[string]any{
		"address": upstream.Addr().String(),
		"port":    int(upstream.Port()),
	}}
	outbounds[0] = map[string]any{"tag": "proxy", "protocol": "freedom"}

	raw, err := json.Marshal(parsed)
	if err != nil {
		t.Fatalf("encode the config: %v", err)
	}
	prepared, err := PrepareSocksInbound(raw, socksPort, user, pass)
	if err != nil {
		t.Fatalf("prepare the socks inbound: %v", err)
	}
	return prepared
}

func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	port, err := loopback.FreePort()
	if err != nil {
		t.Fatalf("find a free port: %v", err)
	}
	return port
}

func secret(t *testing.T) string {
	t.Helper()
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw[:])
}

// bringUp starts Xray, the bridge and the adapter the way the core does, up
// to the point where it asks whether the tunnel is ready. [bridgePass] is the
// password the bridge presents to Xray, which a test can get wrong.
func bringUp(t *testing.T, bridgePass func(real string) string) {
	t.Helper()
	requireElevated(t)

	upstream := localUpstream(t)
	port := freeLoopbackPort(t)
	user, pass := secret(t), secret(t)

	if err := Start(gateConfig(t, upstream, port, user, pass)); err != nil {
		t.Fatalf("start xray: %v", err)
	}

	var err error
	func() {
		// The wintun binding panics when the DLL is not there to load.
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("%v", r)
			}
		}()
		err = StartTun2SocksTun("Mysterium VPN Test",
			net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), user, bridgePass(pass), 1500)
	}()
	if err != nil {
		Stop()
		if os.Getenv(requireWintun) != "" {
			t.Fatalf("start the bridge: %v", err)
		}
		t.Skipf("no wintun adapter to test against: %v", err)
	}

	if err := ConfigureTun(context.Background(), TunNetConfig{
		Address4: testTunAddress4,
		Address6: testTunAddress6,
		DNS:      []netip.Addr{testTunResolver},
		MTU:      1500,
		Routes:   testRoutes,
	}); err != nil {
		StopTun2Socks()
		Stop()
		t.Fatalf("configure the adapter: %v", err)
	}
}

// takeDown is the core's teardown, in its order.
func takeDown() {
	UnconfigureTun()
	StopTun2Socks()
	Stop()
}

func askThroughAdapter(within time.Duration) error {
	return ProbeResolver(context.Background(), netip.AddrPortFrom(testTunResolver, 53), gateName, within)
}

func TestTheGatePassesThroughTheRealBridge(t *testing.T) {
	bringUp(t, func(real string) string { return real })
	t.Cleanup(takeDown)

	// What the core asks first, and what it used to stop at.
	if err := Probe(gateName, 5000); err != nil {
		t.Fatalf("xray could not resolve on its own, so this says nothing about the adapter: %v", err)
	}
	started := time.Now()
	if err := askThroughAdapter(8 * time.Second); err != nil {
		t.Fatalf("a working tunnel failed the check through its adapter: %v", err)
	}
	t.Logf("windows %s: answered through the adapter, the bridge and xray in %s",
		windowsBuild(), time.Since(started).Round(time.Millisecond))
}

// The fault the check exists for: everything looks up, Xray answers when
// asked directly, and nothing the system sends gets as far as Xray. Here the
// bridge is refused by the proxy; a misconfigured adapter looks the same from
// the outside. Before this check, that was reported as connected.
func TestTheGateFailsWhenNothingBehindTheAdapterAnswers(t *testing.T) {
	bringUp(t, func(real string) string { return real + "-wrong" })
	down := false
	t.Cleanup(func() {
		if !down {
			takeDown()
		}
	})

	if err := Probe(gateName, 5000); err != nil {
		t.Fatalf("xray could not resolve on its own, which is not the fault under test: %v", err)
	}
	if err := askThroughAdapter(3 * time.Second); err == nil {
		t.Fatal("the check passed with a bridge the proxy refuses")
	} else {
		t.Logf("failed as it should: %v", err)
	}

	// What the core does next is take everything down. Nothing may be left,
	// and the next connect has to work.
	takeDown()
	down = true

	if IsRunning() {
		t.Error("xray is still running after the teardown")
	}
	if Tun2SocksRunning() {
		t.Error("the bridge is still running after the teardown")
	}
	if luid, err := winipcfg.LUIDFromGUID(&adapterGUID); err == nil {
		gone := false
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if adapterLost(luid) != nil {
				gone = true
				break
			}
		}
		if !gone {
			t.Errorf("the adapter is still there after the teardown\n%s", describeRoutes(luid))
		}
	}
	// The policy goes in only after the check passes, so a failed start has
	// none to leave behind.
	for _, table := range []string{nrptLocalKeyPath, nrptPolicyKeyPath} {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, table+`\`+nrptRuleName, registry.READ)
		if err == nil {
			key.Close()
			t.Errorf("a dns policy was left under %s", table)
		} else if !errors.Is(err, registry.ErrNotExist) {
			t.Errorf("look for a leftover dns policy under %s: %v", table, err)
		}
	}

	bringUp(t, func(real string) string { return real })
	down = false
	if err := askThroughAdapter(8 * time.Second); err != nil {
		t.Fatalf("the connect after a failed one did not come up: %v", err)
	}
}

// An app shows "Disconnecting" until the teardown is through, whatever the
// system sends into the tunnel by then: nothing at all, or connections that
// open the moment it begins.
func TestTheTeardownIsBounded(t *testing.T) {
	// Mostly the time Windows takes to remove an adapter.
	const limit = 30 * time.Second
	for round, dialers := range []int{0, 16, 16, 16} {
		// The wrong password: Xray would let the connections through, and each
		// would come back into the tunnel by the route that brought it here.
		bringUp(t, func(real string) string { return real + "x" })

		stop := make(chan struct{})
		var dialing sync.WaitGroup
		for range dialers {
			dialing.Add(1)
			go func() {
				defer dialing.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					conn, err := net.DialTimeout("tcp4", "198.51.100.7:443", 200*time.Millisecond)
					if err == nil {
						conn.Close()
					}
				}
			}()
		}
		time.Sleep(time.Second)

		started := time.Now()
		done := make(chan struct{})
		go func() {
			takeDown()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(limit):
			t.Fatalf("round %d, %d dialers: the teardown was still running after %s", round, dialers, limit)
		}
		t.Logf("round %d, %d dialers: %s", round, dialers, time.Since(started).Round(time.Millisecond))
		close(stop)
		dialing.Wait()
	}
}
