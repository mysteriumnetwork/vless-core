package bridge

import (
	"fmt"
	"net"
)

// Windows can reserve ports for UDP alone, often a hundred in a row, and the
// next one offered can be from the same block.
const portAttempts = 200

// FreePort finds a loopback port for the SOCKS inbound, free for TCP and for
// UDP: Xray listens on the same number for both, and does not start without
// either.
//
// Nobody holds the port from here until Xray does. That is at once for a
// start. A switch pauses the bridge, stops the old Xray and moves the exit's
// route first, and fails with the tunnel empty if the port is taken by then.
func FreePort() (int, error) {
	return freePort(func() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") })
}

func freePort(listen func() (net.Listener, error)) (int, error) {
	var taken error
	for range portAttempts {
		listener, err := listen()
		if err != nil {
			return 0, fmt.Errorf("reserve a loopback port: %w", err)
		}
		// Not before one is found, or the next could be the same again.
		defer listener.Close()

		udp, err := net.ListenPacket("udp", listener.Addr().String())
		if err != nil {
			taken = err
			continue
		}
		defer udp.Close()
		return listener.Addr().(*net.TCPAddr).Port, nil
	}
	return 0, fmt.Errorf("no loopback port is free for both tcp and udp: %w", taken)
}
