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
	return freePort(bindTCP, bindUDP)
}

// binder takes a port on 127.0.0.1 for one protocol, any free one for 0, and
// returns the port it took.
type binder func(port int) (io.Closer, int, error)

func freePort(choose, check binder) (int, error) {
	var err error
	for range attempts {
		var port int
		if port, err = pair(choose, check); err == nil {
			return port, nil
		}
		choose, check = check, choose
	}
	return 0, fmt.Errorf("no port both tcp and udp can bind in %d tries: %w", attempts, err)
}

// pair has [choose] pick a port and checks that [check] can bind it too.
func pair(choose, check binder) (int, error) {
	first, port, err := choose(0)
	if err != nil {
		return 0, err
	}
	defer first.Close()
	second, _, err := check(port)
	if err != nil {
		return 0, err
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
