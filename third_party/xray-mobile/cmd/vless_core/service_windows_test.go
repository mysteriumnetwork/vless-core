package main

import (
	"net"
	"sync"
	"testing"
	"testing/synctest"

	"golang.org/x/sys/windows/svc"

	"github.com/mysteriumnetwork/vless-core/xray-mobile/internal/control"
)

// fakeEngine is a tunnel that only counts.
type fakeEngine struct {
	control.Engine
	stops int
	// When set, Stop waits for it.
	hold chan struct{}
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
