package traffic_test

import (
	"sync"
	"testing"

	"github.com/mysteriumnetwork/vless-core/xray-mobile/internal/traffic"
)

// xray is the running instance's counters, which go when it does.
type xray struct {
	mu       sync.Mutex
	up, down int64
}

func (x *xray) counters() (int64, int64) {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.up, x.down
}

func (x *xray) set(up, down int64) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.up, x.down = up, down
}

func expect(t *testing.T, totals *traffic.Totals, up, down int64) {
	t.Helper()
	if gotUp, gotDown := totals.Read(); gotUp != up || gotDown != down {
		t.Fatalf("got %d up and %d down, want %d and %d", gotUp, gotDown, up, down)
	}
}

func TestTheTotalsGoOnAcrossSwitches(t *testing.T) {
	x := &xray{}
	totals := traffic.NewTotals(x.counters)
	stop := func() { x.set(0, 0) }

	x.set(100, 2000)
	expect(t, totals, 100, 2000)

	// Nothing is running yet, and nothing is forgotten.
	totals.Carry(stop)
	expect(t, totals, 100, 2000)
	x.set(5, 50)
	expect(t, totals, 105, 2050)

	totals.Carry(stop)
	x.set(1, 1)
	expect(t, totals, 106, 2051)

	// The next tunnel starts over.
	stop()
	totals.Reset()
	expect(t, totals, 0, 0)
}

// The counters are asked for once a second, whatever else is going on. One
// that went back would be a negative speed.
func TestAReadDuringASwitchNeverGoesBack(t *testing.T) {
	x := &xray{}
	totals := traffic.NewTotals(x.counters)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 1000 {
			x.set(3, 7)
			totals.Carry(func() { x.set(0, 0) })
		}
	}()

	var lastUp, lastDown int64
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		up, down := totals.Read()
		if up < lastUp || down < lastDown {
			t.Fatalf("went from %d/%d back to %d/%d", lastUp, lastDown, up, down)
		}
		lastUp, lastDown = up, down
	}
	expect(t, totals, 3000, 7000)
}
