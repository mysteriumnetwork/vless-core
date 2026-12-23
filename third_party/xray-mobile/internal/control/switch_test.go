package control_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/mysteriumnetwork/vless-core/xray-mobile/internal/control"
	"github.com/mysteriumnetwork/vless-core/xray-mobile/internal/wire"
)

// The point of a switch: the app moves to another server without the tunnel
// going away, so nothing it hears may read as a drop.
func TestASwitchMovesTheTunnelWithoutAStatus(t *testing.T) {
	engine := newEngine()
	s := serve(t, engine)

	s.send(start)
	s.expect(status("connecting"), wire.Fields{"event": "started"}, status("connected"))

	s.send(wire.Fields{"cmd": "switch", "config": `{"next":1}`, "id": "7"})
	s.expect(wire.Fields{"event": "switched", "id": "7"})

	// The next thing said is about the stop, so nothing was said in between.
	s.send(stop)
	s.expect(status("disconnecting"), status("disconnected"), wire.Fields{"event": "stopped"})

	if got := engine.switches(); !slices.Equal(got, []string{`{"next":1}`}) {
		t.Fatalf("engine switched to %q, want the one config", got)
	}
	if starts, stops := engine.counts(); starts != 1 || stops != 1 {
		t.Fatalf("engine saw %d starts and %d stops, want one of each", starts, stops)
	}
}

func TestASwitchWithoutATunnelIsRefused(t *testing.T) {
	engine := newEngine()
	s := serve(t, engine)

	s.send(wire.Fields{"cmd": "switch", "config": "{}", "id": "2"})
	s.expect(wire.Fields{"event": "error", "id": "2", "message": "no tunnel to switch"})

	if got := engine.switches(); len(got) != 0 {
		t.Fatalf("engine switched %d times, want none", len(got))
	}
}

func TestASwitchWithoutAConfigNeverReachesTheEngine(t *testing.T) {
	engine := newEngine()
	s := serve(t, engine)

	s.send(start)
	s.expect(status("connecting"), wire.Fields{"event": "started"}, status("connected"))

	s.send(wire.Fields{"cmd": "switch", "id": "3"})
	s.expect(wire.Fields{"event": "error", "id": "3", "message": "no config", "intact": "true"})

	if got := engine.switches(); len(got) != 0 {
		t.Fatalf("engine switched %d times, want none", len(got))
	}
}

// Taking the tunnel down here would send the machine's traffic out by its own
// address. It stays, and the stop that follows is what takes it down.
func TestAFailedSwitchLeavesTheTunnelToTheNextStop(t *testing.T) {
	engine := newEngine()
	engine.switchErr = errors.New("the new server refused the probe")
	s := serve(t, engine)

	s.send(start)
	s.expect(status("connecting"), wire.Fields{"event": "started"}, status("connected"))

	s.send(wire.Fields{"cmd": "switch", "config": "{}", "id": "4"})
	s.expect(wire.Fields{"event": "error", "id": "4", "message": "the new server refused the probe"})

	if _, stops := engine.counts(); stops != 0 {
		t.Fatalf("a failed switch stopped the tunnel %d times", stops)
	}

	s.send(stop)
	s.expect(status("disconnecting"), status("disconnected"), wire.Fields{"event": "stopped"})
}

// Told apart, so that whoever asked knows whether it still has a tunnel: one
// that failed before the old server was stopped has changed nothing. After one
// that did not, there is no working server for a later one to leave alone.
func TestAFailedSwitchSaysWhetherTheOldServerStillCarriesTheTunnel(t *testing.T) {
	engine := newEngine()
	s := serve(t, engine)

	s.send(start)
	s.expect(status("connecting"), wire.Fields{"event": "started"}, status("connected"))

	untouched := control.Intact(errors.New("no such host"))
	gone := errors.New("the new server refused the probe")
	attempt := func(id string, err error, want wire.Fields) {
		t.Helper()
		engine.set(func(e *fakeEngine) { e.switchErr = err })
		s.send(wire.Fields{"cmd": "switch", "config": "{}", "id": id})
		want["id"] = id
		s.expect(want)
	}

	attempt("1", untouched, wire.Fields{"event": "error", "message": "no such host", "intact": "true"})
	attempt("2", gone, wire.Fields{"event": "error", "message": "the new server refused the probe"})
	attempt("3", untouched, wire.Fields{"event": "error", "message": "no such host"})
	attempt("4", nil, wire.Fields{"event": "switched"})
	attempt("5", untouched, wire.Fields{"event": "error", "message": "no such host", "intact": "true"})

	attempt("6", gone, wire.Fields{"event": "error", "message": "the new server refused the probe"})
	s.send(stop)
	s.expect(status("disconnecting"), status("disconnected"), wire.Fields{"event": "stopped"})
	s.send(start)
	s.expect(status("connecting"), wire.Fields{"event": "started"}, status("connected"))
	attempt("7", untouched, wire.Fields{"event": "error", "message": "no such host", "intact": "true"})
}

// A disconnect must not wait out a switch that may be probing for seconds.
func TestAStopCallsOffASwitchInFlight(t *testing.T) {
	engine := newEngine()
	engine.switchHold = make(chan struct{})
	s := serve(t, engine)

	s.send(start)
	s.expect(status("connecting"), wire.Fields{"event": "started"}, status("connected"))

	s.send(wire.Fields{"cmd": "switch", "config": "{}", "id": "5"})
	select {
	case <-engine.switchEntered:
	case <-time.After(patience):
		t.Fatal("the engine was never asked to switch")
	}

	s.send(stop)
	// Neither switched nor an error: the stop answers for the tunnel.
	s.expect(status("disconnecting"), status("disconnected"), wire.Fields{"event": "stopped"})
}

// A switch leaves the tunnel its watcher, and what the watcher reports is still
// about this tunnel: during the switch, once that is done, and after it.
func TestALossDuringASwitchOrAfterItTakesTheTunnelDown(t *testing.T) {
	lost := errors.New("no tunnel IPv6; enabled on Ethernet 2")
	for name, during := range map[string]bool{"during": true, "after": false} {
		t.Run(name, func(t *testing.T) {
			engine := newEngine()
			engine.switchHold = make(chan struct{})
			s := serve(t, engine)

			s.send(start)
			s.expect(status("connecting"), wire.Fields{"event": "started"}, status("connected"))

			s.send(wire.Fields{"cmd": "switch", "config": "{}", "id": "8"})
			select {
			case <-engine.switchEntered:
			case <-time.After(patience):
				t.Fatal("the engine was never asked to switch")
			}
			if during {
				engine.lose(0, lost)
			}
			close(engine.switchHold)
			s.expect(wire.Fields{"event": "switched", "id": "8"})
			if !during {
				engine.lose(0, lost)
			}
			s.expect(
				wire.Fields{"event": "error", "message": "the tunnel was lost: no tunnel IPv6; enabled on Ethernet 2"},
				status("disconnecting"),
				status("disconnected"),
			)
		})
	}
}

// A switch waits its turn behind a start, and runs against the tunnel that
// start brought up.
func TestASwitchQueuedBehindAStartRunsOnceItIsUp(t *testing.T) {
	engine := newEngine()
	engine.hold = make(chan struct{})
	s := serve(t, engine)

	s.send(start)
	s.expect(status("connecting"))
	s.enteredStart()

	s.send(wire.Fields{"cmd": "switch", "config": "{}", "id": "6"})
	close(engine.hold)
	s.expect(
		wire.Fields{"event": "started"},
		status("connected"),
		wire.Fields{"event": "switched", "id": "6"},
	)
}
