// Package loopback picks the port for Xray's SOCKS inbound. Kept apart from
// the command so that it is tested on every platform, and so the Windows tests
// that start Xray pick their ports the same way.
package loopback

import (
	"fmt"
	"io"
	"net"
)

// attempts bounds the search. The first nearly always succeeds.
const attempts = 20

var localhost = net.IPv4(127, 0, 0, 1)

// FreePort returns a port on 127.0.0.1 that TCP and UDP could both bind when
// it was checked, as Xray's SOCKS inbound does. Neither is held on return.
//
// Windows reserves port ranges per protocol (Hyper-V, WinNAT, WSL, Docker), so
// a port free for TCP can be refused for UDP. Each protocol's allocator skips
// its own reservations, so after a refusal the other one chooses: asked again,
// Windows tends to offer the next port in the same reserved block.
func FreePort() (int, error) {
	return freePort(binder{"tcp", bindTCP}, binder{"udp", bindUDP})
}

// binder takes a port on 127.0.0.1 for one protocol, any free one for 0, and
// returns the port it took.
type binder struct {
	protocol string
	bind     func(port int) (io.Closer, int, error)
}

// refusal is a failed bind and the protocol it was for.
type refusal struct {
	protocol string
	err      error
}

func freePort(choose, check binder) (int, error) {
	var first, last *refusal
	for range attempts {
		var port int
		if port, last = pair(choose, check); last == nil {
			return port, nil
		}
		if first == nil {
			first = last
		}
		choose, check = check, choose
	}
	// The protocols lead: the app's analytics keep 100 characters.
	return 0, fmt.Errorf("%s refused first and %s last in %d tries: %w; %w",
		first.protocol, last.protocol, attempts, first.err, last.err)
}

// pair has [choose] pick a port and checks that [check] can bind it too.
func pair(choose, check binder) (int, *refusal) {
	first, port, err := choose.bind(0)
	if err != nil {
		return 0, &refusal{choose.protocol, err}
	}
	defer first.Close()
	second, _, err := check.bind(port)
	if err != nil {
		return 0, &refusal{check.protocol, err}
	}
	second.Close()
	return port, nil
}

func bindTCP(port int) (io.Closer, int, error) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: localhost, Port: port})
	if err != nil {
		return nil, 0, err
	}
	return listener, listener.Addr().(*net.TCPAddr).Port, nil
}

func bindUDP(port int) (io.Closer, int, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: localhost, Port: port})
	if err != nil {
		return nil, 0, err
	}
	return conn, conn.LocalAddr().(*net.UDPAddr).Port, nil
}
