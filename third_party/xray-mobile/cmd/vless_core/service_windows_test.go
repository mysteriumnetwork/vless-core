package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/mysteriumnetwork/vless-core/xray-mobile/internal/control"
)

// fakeEngine is a tunnel that only counts.
type fakeEngine struct {
	control.Engine
	starts, stops int
	// When set, Stop waits for it.
	hold chan struct{}
	err  error
}

func (e *fakeEngine) Start(context.Context, string, func(error)) error {
	e.starts++
	return e.err
}

func (e *fakeEngine) Stop() {
	e.stops++
	if e.hold != nil {
		<-e.hold
	}
}

// nobody is a listener that no client comes to.
type nobody struct {
	closed    chan struct{}
	closeOnce sync.Once
}

func (l *nobody) Accept() (net.Conn, error) {
	<-l.closed
	return nil, net.ErrClosed
}

func (l *nobody) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *nobody) Addr() net.Addr { return nil }

// manager is the Service Control Manager's side of a running service. In a
// synctest bubble, so the idle period passes at once.
type manager struct {
	t        *testing.T
	requests chan svc.ChangeRequest
	changes  chan svc.Status
	exited   chan uint32
}

func runInManager(t *testing.T, engine control.Engine) *manager {
	m := &manager{
		t:        t,
		requests: make(chan svc.ChangeRequest),
		changes:  make(chan svc.Status),
		exited:   make(chan uint32, 1),
	}
	s := service{
		listen: func() (net.Listener, error) { return &nobody{closed: make(chan struct{})}, nil },
		engine: engine,
	}
	go func() {
		_, code := s.Execute(nil, m.requests, m.changes)
		m.exited <- code
	}()
	m.expect(svc.StartPending)
	return m
}

func (m *manager) expect(state svc.State) svc.Status {
	m.t.Helper()
	select {
	case status := <-m.changes:
		if status.State != state {
			m.t.Fatalf("reported state %d, want %d", status.State, state)
		}
		return status
	case code := <-m.exited:
		m.t.Fatalf("exited with %d, want state %d", code, state)
	}
	return svc.Status{}
}

func (m *manager) expectExit() {
	m.t.Helper()
	select {
	case status := <-m.changes:
		m.t.Fatalf("reported %+v, want an exit", status)
	case code := <-m.exited:
		if code != 0 {
			m.t.Fatalf("exited with %d, want 0", code)
		}
	}
}

func TestEveryKindOfStopIsAnsweredWhileTheTunnelGoesDown(t *testing.T) {
	for name, command := range map[string]svc.Cmd{
		"stop":        svc.Stop,
		"shutdown":    svc.Shutdown,
		"preshutdown": svc.PreShutdown,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				engine := &fakeEngine{hold: make(chan struct{})}
				m := runInManager(t, engine)

				const want = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPreShutdown
				if running := m.expect(svc.Running); running.Accepts != want {
					t.Errorf("accepts %b, want %b", running.Accepts, want)
				}

				m.requests <- svc.ChangeRequest{Cmd: command}
				if pending := m.expect(svc.StopPending); pending.WaitHint == 0 {
					t.Error("stopping without saying how long it may take")
				}

				// Its teardown is still going on. A second notice is not a
				// second stop, and a question gets an answer.
				synctest.Wait()
				m.requests <- svc.ChangeRequest{Cmd: svc.Shutdown}
				m.requests <- svc.ChangeRequest{
					Cmd:           svc.Interrogate,
					CurrentStatus: svc.Status{State: svc.Running},
				}
				m.expect(svc.StopPending)

				close(engine.hold)
				m.expectExit()
				if engine.stops != 1 {
					t.Errorf("engine saw %d stops, want 1", engine.stops)
				}
			})
		})
	}
}

func TestAnIdleServiceSaysItIsStoppingBeforeItIsDone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		engine := &fakeEngine{hold: make(chan struct{})}
		m := runInManager(t, engine)
		m.expect(svc.Running)

		m.expect(svc.StopPending)
		// A stop that crosses with it changes nothing.
		m.requests <- svc.ChangeRequest{Cmd: svc.Stop}
		close(engine.hold)
		m.expectExit()
	})
}

func TestAFailureKeepsTheSystemsOwnError(t *testing.T) {
	taken := fmt.Errorf("listen: %w", &os.PathError{Op: "open", Path: pipePath, Err: windows.ERROR_ACCESS_DENIED})
	if got := exitCode(taken); got != uint32(windows.ERROR_ACCESS_DENIED) {
		t.Errorf("got %d, want ERROR_ACCESS_DENIED", got)
	}
	if got := exitCode(errors.New("no code in here")); got == 0 {
		t.Error("a failure was reported as success")
	}
}

func TestServiceRunning(t *testing.T) {
	// Always there, and always running.
	if running, err := serviceRunning("EventLog"); err != nil || !running {
		t.Errorf("EventLog: got %v, %v, want running", running, err)
	}
	if running, err := serviceRunning("MysteriumVPNVlessNoSuchService"); err != nil || running {
		t.Errorf("a service that does not exist: got %v, %v, want not running", running, err)
	}
}

// Stop runs whenever a core started by hand ends, tunnel or not, and would
// take the service's adapter and DNS policy for its own.
func TestACoreStartedByHandLeavesTheServicesTunnelAlone(t *testing.T) {
	inner := &fakeEngine{}
	running := true
	var queryErr error
	hand := &byHand{Engine: inner, serviceRunning: func() (bool, error) { return running, queryErr }}
	start := func() error { return hand.Start(t.Context(), "{}", func(error) {}) }

	if err := start(); err == nil {
		t.Error("started a tunnel over the service's")
	}
	hand.Stop()

	running, queryErr = false, errors.New("cannot tell")
	if err := start(); err == nil {
		t.Error("started a tunnel without knowing whether the service has one")
	}
	hand.Stop()

	running, queryErr = false, nil
	inner.err = errors.New("no route to the exit")
	if err := start(); err == nil {
		t.Error("a failed start was reported as a success")
	}
	hand.Stop()
	if inner.starts != 1 || inner.stops != 0 {
		t.Fatalf("got %d starts and %d stops, want the one start that failed", inner.starts, inner.stops)
	}

	inner.err = nil
	if err := start(); err != nil {
		t.Fatal(err)
	}
	hand.Stop()
	hand.Stop()
	if inner.starts != 2 || inner.stops != 1 {
		t.Fatalf("got %d starts and %d stops, want its own tunnel taken down once", inner.starts, inner.stops)
	}
}
