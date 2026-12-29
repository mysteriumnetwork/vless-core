package XRay

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mysteriumnetwork/wireguard_svc/splittunnel"
	"golang.org/x/sys/windows/registry"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

// Set in a copy of this test: where to send what, which is all the copy is for.
const sendInstead = "VLESS_TEST_SEND"

func init() {
	where, text, ok := strings.Cut(os.Getenv(sendInstead), " ")
	if !ok {
		return
	}
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(where)))
	if err == nil {
		_, err = conn.Write([]byte(text))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// arrivals is every UDP packet that came through the adapter: where to, and what.
func arrivals(dev wgtun.Device) <-chan string {
	texts := make(chan string, 64)
	go func() {
		bufs, sizes := [][]byte{make([]byte, 2048)}, make([]int, 1)
		for {
			if _, err := dev.Read(bufs, sizes, 0); err != nil {
				return
			}
			packet := bufs[0][:sizes[0]]
			const udp = 17
			if len(packet) < 28 || packet[0]>>4 != 4 || packet[9] != udp {
				continue
			}
			header := int(packet[0]&0x0f) * 4
			to, _ := netip.AddrFromSlice(packet[16:20])
			if len(packet) < header+8 {
				continue
			}
			select {
			case texts <- fmt.Sprintf("%s %s", netip.AddrPortFrom(to, binary.BigEndian.Uint16(packet[header+2:])), packet[header+8:]):
			default: // Windows sends some of its own.
			}
		}
	}()
	return texts
}

// What splittunnel does is tested where it lives. This is whether the core sets
// it up right, with its adapter, its routes and in its order.
func TestATunnelIsForTheProgramsItIsTold(t *testing.T) {
	dev, luid := openAdapter(t)
	if !splittunnel.Supported() {
		if os.Getenv(requireWintun) != "" {
			t.Fatalf("windows %s cannot split", windowsBuild())
		}
		t.Skip("this Windows cannot split")
	}
	texts := arrivals(dev)

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	install := func(name string) string {
		path := filepath.Join(dir, name, name+".exe")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, executable, 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	picked, other := install("Größe 1"), install("other")
	list := []string{filepath.Join(filepath.Dir(picked), "*")}

	// In testRoutes, so a tunnel for all programs carries it.
	const somewhere = "198.51.100.7:7"
	sent := 0
	arrives := func(program, where string) bool {
		t.Helper()
		for len(texts) > 0 {
			<-texts
		}
		sent++
		text := fmt.Sprintf("%s text %d", where, sent)
		cmd := exec.Command(program)
		cmd.Env = append(os.Environ(), sendInstead+"="+text)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", filepath.Base(program), err, strings.TrimSpace(string(out)))
		}
		for late := time.After(time.Second); ; {
			select {
			case got := <-texts:
				if got == text {
					return true
				}
			case <-late:
				return false
			}
		}
	}

	for name, c := range map[string]struct {
		excluded, included []string
		picked, other      bool
	}{
		"all programs":           {nil, nil, true, true},
		"all but the chosen one": {list, nil, false, true},
		"only the chosen one":    {nil, list, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ConfigureTun(context.Background(), TunNetConfig{
				Address4: testTunAddress4,
				Address6: testTunAddress6,
				DNS:      []netip.Addr{testTunResolver},
				MTU:      1500,
				Routes:   testRoutes,
				Excluded: c.excluded,
				Included: c.included,
			}); err != nil {
				t.Fatal(err)
			}
			if got := arrives(picked, somewhere); got != c.picked {
				t.Errorf("the chosen program is in the tunnel: %v", got)
			}
			if got := arrives(other, somewhere); got != c.other {
				t.Errorf("another program is in the tunnel: %v", got)
			}
			// The core asks it before it calls a tunnel connected.
			if !arrives(other, netip.AddrPortFrom(testTunResolver, 53).String()) {
				t.Error("the resolver of the tunnel is out of reach")
			}
			// Windows waits for the other servers without it.
			if got, want := hasDNSPolicy(), c.included != nil; got != want {
				t.Errorf("the dns policy is there: %v", got)
			}
			UnconfigureTun()
			if splitSession != nil {
				t.Error("the split outlives the tunnel")
			}
			if hasDNSPolicy() {
				t.Error("the dns policy outlives the tunnel")
			}
		})
	}

	// Nothing may be left of a tunnel that could not be split.
	refuses := func(what string, included ...string) {
		t.Helper()
		err := ConfigureTun(context.Background(), TunNetConfig{
			Address4: testTunAddress4,
			DNS:      []netip.Addr{testTunResolver},
			MTU:      1500,
			Included: included,
		})
		if err == nil {
			UnconfigureTun()
			t.Errorf("%s: a tunnel came up", what)
			return
		}
		if strings.Contains(err.Error(), included[0]) {
			t.Errorf("%s: the error names the program: %v", what, err)
		}
		for _, route := range includedRoutes {
			if hasRoute(luid, route) {
				t.Errorf("%s: %s is left", what, route)
			}
		}
		if hasDNSPolicy() {
			t.Errorf("%s: the dns policy is left", what)
		}
	}
	refuses("a program that nobody can find", "not a path")

	table, _, err := registry.CreateKey(registry.LOCAL_MACHINE, nrptPolicyKeyPath, registry.READ)
	if err != nil {
		t.Fatal(err)
	}
	table.Close()
	defer registry.DeleteKey(registry.LOCAL_MACHINE, nrptPolicyKeyPath)
	refuses("group policies for names", list...)
}

func hasDNSPolicy() bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptLocalKeyPath+`\`+nrptRuleName, registry.READ)
	if err != nil {
		return false
	}
	key.Close()
	return true
}
