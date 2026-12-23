package bridge_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	M "github.com/xjasonlyu/tun2socks/v2/metadata"

	"github.com/mysteriumnetwork/vless-core/xray-mobile/internal/bridge"
)

const patience = 5 * time.Second

// slowProxy is one that has accepted a connection and not answered yet.
type slowProxy struct {
	entered chan struct{}
	answer  chan net.Conn
}

func (p *slowProxy) DialContext(context.Context, *M.Metadata) (net.Conn, error) {
	p.entered <- struct{}{}
	return <-p.answer, nil
}

func (p *slowProxy) DialUDP(*M.Metadata) (net.PacketConn, error) {
	return nil, errors.New("not in this test")
}

// closeRecorder is a connection that knows it was closed.
type closeRecorder struct {
	net.Conn
	closed chan struct{}
}

func (c *closeRecorder) Close() error {
	close(c.closed)
	return nil
}

// A dial begun before the gate was shut sends the credentials when it gets its
// turn, so the proxy must not be stopped under it.
func TestShutWaitsForADialInFlight(t *testing.T) {
	slow := &slowProxy{entered: make(chan struct{}, 1), answer: make(chan net.Conn)}
	gate := bridge.NewGate(slow)
	go func() { _, _ = gate.DialContext(context.Background(), nil) }()
	<-slow.entered

	shut := make(chan error, 1)
	go func() { shut <- gate.Shut(patience) }()
	select {
	case err := <-shut:
		t.Fatalf("shut with a dial still in flight: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	c := &closeRecorder{closed: make(chan struct{})}
	slow.answer <- c
	select {
	case err := <-shut:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(patience):
		t.Fatal("still waiting for a dial that is done")
	}
	select {
	case <-c.closed:
	default:
		t.Fatal("what the dial opened is still open")
	}
}

// The switch is given up on before the old server is stopped, so the tunnel
// has to go on as it was.
func TestAGateThatCannotBeShutStaysOpen(t *testing.T) {
	slow := &slowProxy{entered: make(chan struct{}, 1), answer: make(chan net.Conn)}
	gate := bridge.NewGate(slow)
	dialled := make(chan net.Conn, 2)
	dial := func() {
		c, err := gate.DialContext(context.Background(), nil)
		if err != nil {
			t.Errorf("dial: %v", err)
		}
		dialled <- c
	}
	go dial()
	<-slow.entered

	if err := gate.Shut(10 * time.Millisecond); err == nil {
		t.Fatal("shut over a dial that never finished")
	}

	first := &closeRecorder{closed: make(chan struct{})}
	slow.answer <- first
	<-dialled
	select {
	case <-first.closed:
		t.Fatal("the flow was closed all the same")
	default:
	}
	go dial()
	<-slow.entered
	slow.answer <- &closeRecorder{closed: make(chan struct{})}
	<-dialled
}

// A flow that ended on its own is not kept until the next switch.
func TestAClosedFlowIsForgotten(t *testing.T) {
	slow := &slowProxy{entered: make(chan struct{}, 1), answer: make(chan net.Conn, 1)}
	gate := bridge.NewGate(slow)
	slow.answer <- &closeRecorder{closed: make(chan struct{})}
	c, err := gate.DialContext(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	// Closing it a second time would panic.
	if err := gate.Shut(patience); err != nil {
		t.Fatal(err)
	}
}
