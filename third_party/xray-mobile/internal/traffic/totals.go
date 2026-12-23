// Package traffic counts what a tunnel has carried.
package traffic

import "sync"

// Totals is a tunnel's traffic across the Xray instances that carry it. Each
// counts from zero, and a server switch replaces it under a running tunnel.
type Totals struct {
	running func() (uplink, downlink int64)

	mu sync.Mutex
	// What the instances that are gone had counted.
	uplink, downlink int64
}

// NewTotals counts on from running, which reports the running instance's own
// counters, and zero when there is none.
func NewTotals(running func() (uplink, downlink int64)) *Totals {
	return &Totals{running: running}
}

func (t *Totals) Read() (uplink, downlink int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	uplink, downlink = t.running()
	return t.uplink + uplink, t.downlink + downlink
}

// Carry runs stop, which ends the running instance, and keeps what that one
// had counted. In one step, or a read in between would miss it or count it
// twice.
func (t *Totals) Carry(stop func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	uplink, downlink := t.running()
	stop()
	t.uplink += uplink
	t.downlink += downlink
}

// Reset is for the end of the tunnel.
func (t *Totals) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.uplink, t.downlink = 0, 0
}
