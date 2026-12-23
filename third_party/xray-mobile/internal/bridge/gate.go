// Package bridge is the tun bridge's way to the loopback SOCKS inbound.
//
// The inbound goes away while a server switch replaces Xray, and its port is
// then anybody's. A bridge left pointing at it would hand the session's
// credentials and the user's traffic to whoever took it.
package bridge

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	M "github.com/xjasonlyu/tun2socks/v2/metadata"
	"github.com/xjasonlyu/tun2socks/v2/proxy"
)

var errShut = errors.New("the proxy is being replaced")

// Gate is a proxy that can be shut and pointed at another one. While it is
// shut every dial fails, so the flow it was for ends inside the tunnel.
type Gate struct {
	mu sync.Mutex
	// Nil while shut.
	proxy proxy.Proxy
	// Dials begun and not finished, and, while Shut waits for them, closed at
	// the last one.
	dialing int
	drained chan struct{}
	// What the dials brought back and nobody has closed yet.
	open map[io.Closer]struct{}
}

var _ proxy.Proxy = (*Gate)(nil)

// NewGate returns a gate open on p.
func NewGate(p proxy.Proxy) *Gate {
	return &Gate{proxy: p, open: make(map[io.Closer]struct{})}
}

// Open lets dials through to p.
func (g *Gate) Open(p proxy.Proxy) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.proxy = p
}

// Shut refuses new dials, waits out those in flight and closes everything
// they opened. Once it returns nothing is sent to the proxy any more.
//
// The flows are closed rather than left to end with the proxy: Xray closes its
// listeners and not its connections, and a UDP association goes on sending to
// a port that is no longer Xray's.
//
// Dials that are not done within limit are an error, and leave the gate as it
// was.
func (g *Gate) Shut(limit time.Duration) error {
	g.mu.Lock()
	was := g.proxy
	g.proxy = nil
	var drained chan struct{}
	if g.dialing > 0 {
		drained = make(chan struct{})
	}
	g.drained = drained
	g.mu.Unlock()

	if drained != nil {
		timeout := time.NewTimer(limit)
		defer timeout.Stop()
		select {
		case <-drained:
		case <-timeout.C:
			g.mu.Lock()
			defer g.mu.Unlock()
			g.proxy, g.drained = was, nil
			return errors.New("the proxy does not finish the connections it is opening")
		}
	}

	g.mu.Lock()
	open := g.open
	g.open = make(map[io.Closer]struct{})
	g.mu.Unlock()
	for c := range open {
		_ = c.Close()
	}
	return nil
}

func (g *Gate) DialContext(ctx context.Context, metadata *M.Metadata) (net.Conn, error) {
	p, err := g.enter()
	if err != nil {
		return nil, err
	}
	c, err := p.DialContext(ctx, metadata)
	if err != nil {
		g.leave(nil)
		return nil, err
	}
	g.leave(c)
	return &conn{Conn: c, gate: g}, nil
}

func (g *Gate) DialUDP(metadata *M.Metadata) (net.PacketConn, error) {
	p, err := g.enter()
	if err != nil {
		return nil, err
	}
	c, err := p.DialUDP(metadata)
	if err != nil {
		g.leave(nil)
		return nil, err
	}
	g.leave(c)
	return &packetConn{PacketConn: c, gate: g}, nil
}

func (g *Gate) enter() (proxy.Proxy, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.proxy == nil {
		return nil, errShut
	}
	g.dialing++
	return g.proxy, nil
}

// leave ends a dial, and keeps what it opened, if anything, in one step: Shut
// must not find the dial gone and its connection not there yet.
func (g *Gate) leave(opened io.Closer) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if opened != nil {
		g.open[opened] = struct{}{}
	}
	g.dialing--
	if g.dialing == 0 && g.drained != nil {
		close(g.drained)
		g.drained = nil
	}
}

func (g *Gate) forget(c io.Closer) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.open, c)
}

type conn struct {
	net.Conn
	gate *Gate
}

func (c *conn) Close() error {
	c.gate.forget(c.Conn)
	return c.Conn.Close()
}

// The bridge half-closes what it is given, when it can.

func (c *conn) CloseRead() error {
	if half, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return half.CloseRead()
	}
	return errors.ErrUnsupported
}

func (c *conn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return errors.ErrUnsupported
}

type packetConn struct {
	net.PacketConn
	gate *Gate
}

func (c *packetConn) Close() error {
	c.gate.forget(c.PacketConn)
	return c.PacketConn.Close()
}
