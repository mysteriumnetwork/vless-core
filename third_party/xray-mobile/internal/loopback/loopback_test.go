package loopback

import (
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"
)

// A smoke test on real sockets: binds the port for TCP and for UDP, as Xray's
// SOCKS inbound does. Only Windows reserves ports for one protocol, so only
// there could it catch a check that forgets one.
func TestTheFreePortTakesTCPAndUDP(t *testing.T) {
	port, err := FreePort()
	if err != nil {
		t.Fatalf("FreePort: %v", err)
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: localhost, Port: port})
	if err != nil {
		skipIfTaken(t, err)
		t.Fatalf("tcp could not bind port %d: %v", port, err)
	}
	defer listener.Close()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: localhost, Port: port})
	if err != nil {
		skipIfTaken(t, err)
		t.Fatalf("udp could not bind port %d: %v", port, err)
	}
	conn.Close()
}

// skipIfTaken skips when another process took the port after FreePort released
// it. A reserved port is refused with WSAEACCES instead, and must still fail.
// Rarely that is a taken one too: Windows also gives WSAEACCES for a port held
// on 0.0.0.0 by another account or with SO_EXCLUSIVEADDRUSE.
func skipIfTaken(t *testing.T, err error) {
	t.Helper()
	// Windows returns its own code; syscall.EADDRINUSE is made up there.
	const wsaEADDRINUSE = syscall.Errno(10048)
	if errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, wsaEADDRINUSE) {
		t.Skipf("another process took the port: %v", err)
	}
}

var (
	errReserved  = errors.New("reserved")
	errExhausted = errors.New("exhausted")
)

type closeFunc func() error

func (f closeFunc) Close() error { return f() }

// fakeProtocol is one protocol as Windows presents it: asked for any port it
// offers the next in sequence, and it refuses the ports reserved for it.
type fakeProtocol struct {
	next      int
	reserved  func(port int) bool
	exhausted bool // has no port to offer
	asked     int  // binds to any port
	open      int  // sockets not yet closed
}

func (f *fakeProtocol) bind(port int) (io.Closer, int, error) {
	if port == 0 {
		f.asked++
		if f.exhausted {
			return nil, 0, errExhausted
		}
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

	port, err := freePort(binder{"tcp", tcp.bind}, binder{"udp", udp.bind})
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

// The same on real sockets, where only the bind itself can say that somebody
// else has the port. A switch would otherwise find out from Xray, with the old
// server already stopped.
func TestAPortTakenForUDPIsPassedOver(t *testing.T) {
	held, taken, err := bindUDP(0)
	if err != nil {
		t.Fatalf("take a port for udp: %v", err)
	}
	defer held.Close()

	offered := false
	tcp := func(port int) (io.Closer, int, error) {
		if port == 0 && !offered {
			offered, port = true, taken
		}
		return bindTCP(port)
	}
	port, err := freePort(binder{"tcp", tcp}, binder{"udp", bindUDP})
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	if port == taken {
		t.Errorf("settled for port %d, which is taken for udp", port)
	}
}

// Both ends of the search, because the first refusal is the reservation that
// started it, and the protocols ahead of the reasons, which analytics cut off.
func TestItGivesUpNamingTheFirstRefusalAndTheLast(t *testing.T) {
	always := func(int) bool { return true }
	tcp := &fakeProtocol{next: 50000, reserved: always}
	udp := &fakeProtocol{next: 60000, reserved: always}

	port, err := freePort(binder{"tcp", tcp.bind}, binder{"udp", udp.bind})
	if err == nil {
		t.Fatalf("freePort = %d, want an error", port)
	}
	// udp refuses tcp's first choice, tcp the tenth and last of udp's.
	want := "udp refused first and tcp last in 20 tries: port 50000: reserved; port 60009: reserved"
	if err.Error() != want {
		t.Errorf("err = %q\nwant  %q", err, want)
	}
	if !errors.Is(err, errReserved) {
		t.Errorf("err = %v, want one wrapping the refusal", err)
	}
	if tries := tcp.asked + udp.asked; tries != attempts {
		t.Errorf("tried %d ports, want %d", tries, attempts)
	}
	if tcp.open != 0 || udp.open != 0 {
		t.Errorf("left open: %d tcp, %d udp", tcp.open, udp.open)
	}
}

// A protocol with no port to offer refuses its own turn to choose.
func TestAProtocolWithNothingToOfferIsTheOneNamed(t *testing.T) {
	tcp := &fakeProtocol{next: 50000, reserved: func(int) bool { return false }}
	udp := &fakeProtocol{reserved: func(int) bool { return true }, exhausted: true}

	port, err := freePort(binder{"tcp", tcp.bind}, binder{"udp", udp.bind})
	if err == nil {
		t.Fatalf("freePort = %d, want an error", port)
	}
	want := "udp refused first and udp last in 20 tries: port 50000: reserved; exhausted"
	if err.Error() != want {
		t.Errorf("err = %q\nwant  %q", err, want)
	}
	if !errors.Is(err, errReserved) || !errors.Is(err, errExhausted) {
		t.Errorf("err = %v, want one wrapping both refusals", err)
	}
	if tcp.open != 0 || udp.open != 0 {
		t.Errorf("left open: %d tcp, %d udp", tcp.open, udp.open)
	}
}
