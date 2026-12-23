package XRay

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	M "github.com/xjasonlyu/tun2socks/v2/metadata"
	"github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/proxy/socks5"

	"github.com/mysteriumnetwork/vless-core/xray-mobile/internal/bridge"
	"github.com/mysteriumnetwork/vless-core/xray-mobile/internal/loopback"
)

const patience = 5 * time.Second

// destination is an echo server the flows under test go to.
func destination(t *testing.T, network M.Network) *M.Metadata {
	t.Helper()
	var addr netip.AddrPort
	if network == M.TCP {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		go func() {
			for {
				c, err := listener.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					_, _ = io.Copy(c, c)
				}()
			}
		}()
		addr = listener.Addr().(*net.TCPAddr).AddrPort()
	} else {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		go func() {
			buf := make([]byte, 1500)
			for {
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo(buf[:n], from)
			}
		}()
		addr = pc.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	return &M.Metadata{Network: network, DstIP: addr.Addr().Unmap(), DstPort: addr.Port()}
}

func dialContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(t.Context(), patience)
	t.Cleanup(cancel)
	return ctx
}

func echoTCP(t *testing.T, p proxy.Proxy, to *M.Metadata) net.Conn {
	t.Helper()
	c, err := p.DialContext(dialContext(t), to)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(patience))
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
		t.Fatalf("read: %v", err)
	}
	return c
}

func echoUDP(t *testing.T, p proxy.Proxy, to *M.Metadata) net.PacketConn {
	t.Helper()
	c, err := p.DialUDP(to)
	if err != nil {
		t.Fatalf("associate: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(patience))
	if _, err := c.WriteTo([]byte("hello"), to.UDPAddr()); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, _, err := c.ReadFrom(make([]byte, 1500)); err != nil {
		t.Fatalf("read: %v", err)
	}
	return c
}

// startXray serves a SOCKS inbound that goes nowhere but this machine.
func startXray(t *testing.T, port int, user, pass string) string {
	t.Helper()
	config := fmt.Sprintf(`{
		"log": {"loglevel": "none"},
		"inbounds": [{
			"protocol": "socks", "listen": "127.0.0.1", "port": %d,
			"settings": {
				"auth": "password", "udp": true,
				"accounts": [{"user": %q, "pass": %q}]
			}
		}],
		"outbounds": [{"protocol": "freedom"}]
	}`, port, user, pass)
	if err := Start([]byte(config)); err != nil {
		t.Fatalf("start xray: %v", err)
	}
	t.Cleanup(Stop)
	return fmt.Sprintf("127.0.0.1:%d", port)
}

func freePort(t *testing.T) int {
	t.Helper()
	port, err := loopback.FreePort()
	if err != nil {
		t.Fatalf("find a free port: %v", err)
	}
	return port
}

func socksTo(t *testing.T, addr, user, pass string) proxy.Proxy {
	t.Helper()
	p, err := socks5.New(addr, user, pass)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// take binds the port Xray has just left. Its side of the flows that were
// closed can hold on to it a moment longer.
func take[T any](t *testing.T, bind func() (T, error)) T {
	t.Helper()
	deadline := time.Now().Add(patience)
	for {
		bound, err := bind()
		if err == nil {
			return bound
		}
		if time.Now().After(deadline) {
			t.Fatalf("take the old port: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// What a server switch does, with somebody else on the port the moment Xray
// lets go of it. They must hear nothing: not a new flow with the session's
// credentials, and not the rest of one that was open.
func TestWhoeverTakesTheOldPortHearsNothing(t *testing.T) {
	overTCP, overUDP := destination(t, M.TCP), destination(t, M.UDP)

	old := startXray(t, freePort(t), "old", "secret")
	gate := bridge.NewGate(socksTo(t, old, "old", "secret"))
	openTCP, openUDP := echoTCP(t, gate, overTCP), echoUDP(t, gate, overUDP)

	if err := gate.Shut(patience); err != nil {
		t.Fatal(err)
	}
	Stop()

	stranger := take(t, func() (net.Listener, error) { return net.Listen("tcp", old) })
	defer stranger.Close()
	dialled := make(chan struct{}, 8)
	go func() {
		for {
			c, err := stranger.Accept()
			if err != nil {
				return
			}
			dialled <- struct{}{}
			c.Close()
		}
	}()
	strangerUDP := take(t, func() (net.PacketConn, error) { return net.ListenPacket("udp", old) })
	defer strangerUDP.Close()

	if c, err := gate.DialContext(dialContext(t), overTCP); err == nil {
		c.Close()
		t.Error("a flow was opened while the proxy was away")
	}
	if c, err := gate.DialUDP(overUDP); err == nil {
		c.Close()
		t.Error("a udp flow was opened while the proxy was away")
	}
	if _, err := openTCP.Write([]byte("more")); err == nil {
		t.Error("a flow through the old proxy is still open")
	}
	if _, err := openUDP.WriteTo([]byte("more"), overUDP.UDPAddr()); err == nil {
		t.Error("a udp flow through the old proxy is still open")
	}

	_ = strangerUDP.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, _, err := strangerUDP.ReadFrom(make([]byte, 1500)); err == nil {
		t.Errorf("%d bytes were sent to the old port", n)
	}
	select {
	case <-dialled:
		t.Error("the old port was dialled")
	default:
	}

	// The next one, somewhere else and with credentials of its own.
	next := startXray(t, freePort(t), "new", "other")
	gate.Open(socksTo(t, next, "new", "other"))
	echoTCP(t, gate, overTCP).Close()
	echoUDP(t, gate, overUDP).Close()
}
