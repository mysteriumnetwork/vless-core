package bridge

import (
	"net"
	"testing"
)

// halfTaken listens on a port that somebody else has for UDP.
func halfTaken(t *testing.T) net.Listener {
	t.Helper()
	for range portAttempts {
		udp, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { udp.Close() })
		if tcp, err := net.Listen("tcp", udp.LocalAddr().String()); err == nil {
			t.Cleanup(func() { tcp.Close() })
			return tcp
		}
	}
	t.Fatal("no port to take half of")
	return nil
}

// Xray would fail to start on it, which during a switch is after the old one
// is gone.
func TestAPortTakenForUDPIsPassedOver(t *testing.T) {
	taken := halfTaken(t)
	offers := 0
	port, err := freePort(func() (net.Listener, error) {
		if offers++; offers == 1 {
			return taken, nil
		}
		return net.Listen("tcp", "127.0.0.1:0")
	})
	if err != nil {
		t.Fatal(err)
	}
	if port == taken.Addr().(*net.TCPAddr).Port {
		t.Fatal("settled for a port that is taken for udp")
	}
}

func TestNoPortFreeForBothIsAnError(t *testing.T) {
	taken := halfTaken(t)
	if port, err := freePort(func() (net.Listener, error) { return taken, nil }); err == nil {
		t.Fatalf("settled for port %d, which is taken for udp", port)
	}
}
