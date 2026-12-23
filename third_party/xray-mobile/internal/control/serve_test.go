package control_test

import (
	"bufio"
	"errors"
	"maps"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/mysteriumnetwork/vless-core/xray-mobile/internal/control"
	"github.com/mysteriumnetwork/vless-core/xray-mobile/internal/wire"
)

// memListener hands out the server ends of in-memory pipes, standing in for
// the named pipe the service listens on.
type memListener struct {
	conns     chan net.Conn
	done      chan struct{}
	closeOnce sync.Once
}

func newListener() *memListener {
	return &memListener{conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *memListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return nil
}

func (l *memListener) Addr() net.Addr { return memAddr{} }

type memAddr struct{}

func (memAddr) Network() string { return "mem" }
func (memAddr) String() string  { return "mem" }

// service is a running Serve and the means to stop it.
type service struct {
	t        *testing.T
	listener *memListener
	quit     chan struct{}
	quitOnce sync.Once
	returned chan struct{}
}

func serveClients(t *testing.T, engine *fakeEngine, idle time.Duration) *service {
	t.Helper()
	s := &service{
		t:        t,
		listener: newListener(),
		quit:     make(chan struct{}),
		returned: make(chan struct{}),
	}
	go func() {
		control.Serve(s.listener, engine, s.quit, idle)
		close(s.returned)
	}()
	t.Cleanup(func() {
		s.stop()
		s.waitReturned()
	})
	return s
}

func (s *service) stop() {
	s.quitOnce.Do(func() { close(s.quit) })
}

func (s *service) waitReturned() {
	s.t.Helper()
	select {
	case <-s.returned:
	case <-time.After(patience):
		s.t.Fatal("Serve did not return")
	}
}

func (s *service) hasReturned(within time.Duration) bool {
	select {
	case <-s.returned:
		return true
	case <-time.After(within):
		return false
	}
}

// pipeClient is one app attached to the service.
type pipeClient struct {
	t      *testing.T
	conn   net.Conn
	events chan wire.Fields
}

// attach connects a client and checks it is greeted with wantStatus.
func (s *service) attach(wantStatus string) *pipeClient {
	s.t.Helper()
	server, conn := net.Pipe()
	select {
	case s.listener.conns <- server:
	case <-time.After(patience):
		s.t.Fatal("the service did not accept a client")
	}

	c := &pipeClient{t: s.t, conn: conn, events: make(chan wire.Fields, 64)}
	go func() {
		defer close(c.events)
		scanner := bufio.NewScanner(conn)
		for scanner.Scan() {
			fields, err := wire.Decode(scanner.Text())
			if err != nil {
				s.t.Errorf("the service wrote a line that does not decode: %q", scanner.Text())
				continue
			}
			c.events <- fields
		}
	}()
	s.t.Cleanup(func() { conn.Close() })

	c.expect(wire.Fields{"event": "ready", "status": wantStatus, "version": "test"})
	return c
}

func (c *pipeClient) send(fields wire.Fields) {
	c.t.Helper()
	if _, err := c.conn.Write([]byte(wire.Encode(fields) + "\n")); err != nil {
		c.t.Fatalf("write to the service: %v", err)
	}
}

func (c *pipeClient) next() wire.Fields {
	c.t.Helper()
	select {
	case fields, ok := <-c.events:
		if !ok {
			c.t.Fatal("the service closed the client while an event was still expected")
		}
		return fields
	case <-time.After(patience):
		c.t.Fatal("no event from the service")
		return nil
	}
}

func (c *pipeClient) expect(want ...wire.Fields) {
	c.t.Helper()
	for _, fields := range want {
		if got := c.next(); !maps.Equal(got, fields) {
			c.t.Fatalf("got %v, want %v", got, fields)
		}
	}
}

// quiet checks nothing arrives for a moment.
func (c *pipeClient) quiet() {
	c.t.Helper()
	select {
	case fields, ok := <-c.events:
		if ok {
			c.t.Fatalf("got %v, want nothing", fields)
		}
	case <-time.After(50 * time.Millisecond):
	}
}

// closed waits for the service to close this client, and hands back what it
// wrote before doing so.
func (c *pipeClient) closed() []wire.Fields {
	c.t.Helper()
	var all []wire.Fields
	deadline := time.After(patience)
	for {
		select {
		case fields, ok := <-c.events:
			if !ok {
				return all
			}
			all = append(all, fields)
		case <-deadline:
			c.t.Fatal("the service did not close the client")
			return nil
		}
	}
}

func connected(c *pipeClient) {
	c.t.Helper()
	c.send(start)
	c.expect(status("connecting"), wire.Fields{"event": "started"}, status("connected"))
}

func TestATunnelOutlivesTheClientThatStartedIt(t *testing.T) {
	engine := newEngine()
	s := serveClients(t, engine, 0)

	first := s.attach("disconnected")
	connected(first)
	first.conn.Close()

	// The app comes back after a crash and is told what it left behind.
	second := s.attach("connected")
	if _, stops := engine.counts(); stops != 0 {
		t.Fatalf("engine saw %d stops after its client left, want none", stops)
	}

	second.send(stop)
	second.expect(status("disconnecting"), status("disconnected"), wire.Fields{"event": "stopped"})
}

func TestEveryClientHearsTheStatusButOnlyTheAskerItsReply(t *testing.T) {
	engine := newEngine()
	s := serveClients(t, engine, 0)

	asker := s.attach("disconnected")
	other := s.attach("disconnected")

	asker.send(wire.Fields{"cmd": "stats", "id": "1"})
	asker.expect(wire.Fields{"event": "stats", "id": "1", "uplink": "7", "downlink": "9"})
	other.quiet()

	asker.send(wire.Fields{"cmd": "dance", "id": "2"})
	asker.expect(wire.Fields{"event": "error", "id": "2", "message": "unknown command dance"})
	other.quiet()

	connected(asker)
	other.expect(status("connecting"), status("connected"))

	asker.send(stop)
	asker.expect(status("disconnecting"), status("disconnected"), wire.Fields{"event": "stopped"})
	other.expect(status("disconnecting"), status("disconnected"))
	other.quiet()
}

// The plugin sends its starts without an id. Another client told of the
// refusal would take it for its own tunnel failing.
func TestARefusedStartIsNewsOnlyToItsSender(t *testing.T) {
	engine := newEngine()
	s := serveClients(t, engine, 0)
	owner := s.attach("disconnected")
	other := s.attach("disconnected")

	connected(owner)
	other.expect(status("connecting"), status("connected"))

	other.send(start)
	other.expect(wire.Fields{"event": "error", "message": "a tunnel is already running"})
	owner.quiet()

	other.send(wire.Fields{"cmd": "version"})
	other.expect(wire.Fields{"event": "version", "version": "test"})
	owner.quiet()
}

func TestAFailedStartIsExplainedOnlyToItsSender(t *testing.T) {
	engine := newEngine()
	engine.err = errors.New("no route to the exit")
	s := serveClients(t, engine, 0)
	asker := s.attach("disconnected")
	other := s.attach("disconnected")

	asker.send(start)
	asker.expect(
		status("connecting"),
		wire.Fields{"event": "error", "message": "no route to the exit"},
		status("disconnected"),
	)
	other.expect(status("connecting"), status("disconnected"))
}

func TestALostTunnelIsNewsToEveryone(t *testing.T) {
	engine := newEngine()
	s := serveClients(t, engine, 0)
	owner := s.attach("disconnected")
	other := s.attach("disconnected")
	connected(owner)
	other.expect(status("connecting"), status("connected"))

	engine.lose(0, errors.New("the tunnel adapter is gone"))
	for _, c := range []*pipeClient{owner, other} {
		c.expect(
			wire.Fields{"event": "error", "message": "the tunnel was lost: the tunnel adapter is gone"},
			status("disconnecting"),
			status("disconnected"),
		)
	}
}

func TestServeStopsOnceNothingNeedsIt(t *testing.T) {
	s := serveClients(t, newEngine(), 20*time.Millisecond)
	s.waitReturned()
}

func TestServeStaysWhileAClientIsAttached(t *testing.T) {
	s := serveClients(t, newEngine(), 20*time.Millisecond)
	c := s.attach("disconnected")

	if s.hasReturned(100 * time.Millisecond) {
		t.Fatal("Serve returned with a client attached")
	}

	c.conn.Close()
	s.waitReturned()
}

func TestServeStaysWhileATunnelIsUpWithNobodyAttached(t *testing.T) {
	engine := newEngine()
	s := serveClients(t, engine, 20*time.Millisecond)

	first := s.attach("disconnected")
	connected(first)
	first.conn.Close()

	if s.hasReturned(100 * time.Millisecond) {
		t.Fatal("Serve returned with a tunnel up")
	}

	second := s.attach("connected")
	second.send(stop)
	second.expect(status("disconnecting"), status("disconnected"), wire.Fields{"event": "stopped"})
	second.conn.Close()
	s.waitReturned()
}

func TestQuitTakesTheTunnelDownAndTellsEveryone(t *testing.T) {
	engine := newEngine()
	s := serveClients(t, engine, 0)
	c := s.attach("disconnected")
	connected(c)

	s.stop()
	events := c.closed()
	s.waitReturned()

	want := []wire.Fields{status("disconnecting"), status("disconnected")}
	if len(events) != len(want) || !maps.Equal(events[0], want[0]) || !maps.Equal(events[1], want[1]) {
		t.Fatalf("got %v, want %v", events, want)
	}
	if _, stops := engine.counts(); stops != 1 {
		t.Fatalf("engine saw %d stops, want 1", stops)
	}
}

func TestQuitCallsOffAStartInFlight(t *testing.T) {
	engine := newEngine()
	engine.hold = make(chan struct{})
	s := serveClients(t, engine, 0)
	c := s.attach("disconnected")

	c.send(start)
	c.expect(status("connecting"))
	select {
	case <-engine.entered:
	case <-time.After(patience):
		t.Fatal("the engine was never asked to start")
	}

	s.stop()
	events := c.closed()
	s.waitReturned()

	if has(events, status("connected")) {
		t.Fatalf("reported connected after quit: %v", events)
	}
	if !has(events, status("disconnected")) {
		t.Fatalf("never reported disconnected: %v", events)
	}
}

func TestAClientAttachingAfterAStartIsGreetedWithIt(t *testing.T) {
	engine := newEngine()
	engine.hold = make(chan struct{})
	s := serveClients(t, engine, 0)
	first := s.attach("disconnected")

	first.send(start)
	first.expect(status("connecting"))

	// Attached mid-start: greeted with connecting, then told the rest.
	second := s.attach("connecting")
	close(engine.hold)
	second.expect(status("connected"))
}
