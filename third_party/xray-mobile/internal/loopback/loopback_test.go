package loopback

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
)

// What Xray's SOCKS inbound does with the port: binds it for TCP and for UDP.
func TestTheFreePortTakesTCPAndUDP(t *testing.T) {
	port, err := FreePort()
	if err != nil {
		t.Fatalf("FreePort: %v", err)
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: localhost, Port: port})
	if err != nil {
		t.Fatalf("tcp could not bind port %d: %v", port, err)
	}
	defer listener.Close()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: localhost, Port: port})
	if err != nil {
		t.Fatalf("udp could not bind port %d: %v", port, err)
	}
	conn.Close()
}

var errReserved = errors.New("reserved")

type closeFunc func() error

func (f closeFunc) Close() error { return f() }

// fakeProtocol is one protocol as Windows presents it: asked for any port it
// offers the next in sequence, and it refuses the ports reserved for it.
type fakeProtocol struct {
	next     int
	reserved func(port int) bool
	asked    int // binds to any port
	open     int // sockets not yet closed
}

func (f *fakeProtocol) bind(port int) (io.Closer, int, error) {
	if port == 0 {
		f.asked++
		port = f.next
		f.next++
	} else if f.reserved(port) {
		return nil, 0, fmt.Errorf("port %d: %w", port, errReserved)
	}
	f.open++
	return closeFunc(func() error { f.open--; return nil }), port, nil
}

// The failure seen on users' machines and in CI: TCP offers ports in a block
// reserved for UDP alone, and asking TCP again would only walk further into it.
func TestARefusedPortIsNotReturned(t *testing.T) {
	tcp := &fakeProtocol{next: 50000, reserved: func(int) bool { return false }}
	udp := &fakeProtocol{next: 60000, reserved: func(port int) bool { return port >= 50000 && port < 50100 }}

	port, err := freePort(tcp.bind, udp.bind)
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	if port != 60000 {
		t.Errorf("port = %d, want 60000, the one udp chose once tcp's was refused", port)
	}
	if tcp.asked != 1 || udp.asked != 1 {
		t.Errorf("tcp chose %d times and udp %d, want once each", tcp.asked, udp.asked)
	}
	if tcp.open != 0 || udp.open != 0 {
		t.Errorf("left open: %d tcp, %d udp", tcp.open, udp.open)
	}
}

func TestItGivesUpNamingBothProtocols(t *testing.T) {
	always := func(int) bool { return true }
	tcp := &fakeProtocol{next: 50000, reserved: always}
	udp := &fakeProtocol{next: 60000, reserved: always}

	port, err := freePort(tcp.bind, udp.bind)
	if err == nil {
		t.Fatalf("freePort = %d, want an error", port)
	}
	if !errors.Is(err, errReserved) || !strings.Contains(err.Error(), "tcp and udp") {
		t.Errorf("err = %v, want one naming tcp and udp and wrapping the refusal", err)
	}
	if tries := tcp.asked + udp.asked; tries != attempts {
		t.Errorf("tried %d ports, want %d", tries, attempts)
	}
	if tcp.open != 0 || udp.open != 0 {
		t.Errorf("left open: %d tcp, %d udp", tcp.open, udp.open)
	}
}
