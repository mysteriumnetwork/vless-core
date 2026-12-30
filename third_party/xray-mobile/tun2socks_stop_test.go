//go:build android || windows || linux

package XRay

import (
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core/device"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// An app shows "Disconnecting" until [StopTun2Socks] returns, so it has to
// return soon whatever the tunnel is doing.

// Far above what a stop takes, far below the two minutes of a handshake.
const stopsWithin = 2 * time.Second

// stopBridge returns how long the stop took. More than [limit] fails the test.
func stopBridge(t *testing.T, limit time.Duration) time.Duration {
	t.Helper()
	started := time.Now()
	stopped := make(chan struct{})
	go func() {
		StopTun2Socks()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(limit):
		t.Fatalf("the bridge was still stopping after %s", limit)
	}
	return time.Since(started)
}

// someoneIn tells whether any goroutine is in [function].
func someoneIn(function string) bool {
	stacks := make([]byte, 1<<20)
	return strings.Contains(string(stacks[:runtime.Stack(stacks, true)]), "."+function+"(")
}

// deafDevice has a reader that does not notice when the stack lets go of it.
type deafDevice struct {
	*channel.Endpoint
	// Whether it ends once the device is closed.
	endsWithDevice bool

	ended chan struct{}
	once  sync.Once
}

func newDeafDevice(endsWithDevice bool) *deafDevice {
	return &deafDevice{
		Endpoint:       channel.New(1, defaultMTU, ""),
		endsWithDevice: endsWithDevice,
		ended:          make(chan struct{}),
	}
}

func (d *deafDevice) Name() string { return "deaf" }
func (d *deafDevice) Type() string { return "test" }
func (d *deafDevice) Wait()        { <-d.ended }

func (d *deafDevice) Attach(dispatcher stack.NetworkDispatcher) {
	d.Endpoint.Attach(dispatcher)
	if dispatcher == nil {
		d.Wait()
	}
}

func (d *deafDevice) Close() {
	d.Endpoint.Close()
	if d.endsWithDevice {
		d.once.Do(func() { close(d.ended) })
	}
}

func TestTheBridgeStopsWithADeafReader(t *testing.T) {
	for _, test := range []struct {
		reader         string
		endsWithDevice bool
		limit          time.Duration
	}{
		// Android's looks for the stop only when it finds no packet to read.
		{"that packets keep busy", true, stopsWithin},
		// The worst case, which costs the whole limit and no more.
		{"that never ends", false, stopLimit + stopsWithin},
	} {
		t.Run(test.reader, func(t *testing.T) {
			// Twice: whatever a stop leaves behind, the next tunnel comes up.
			for range 2 {
				if err := startTun2Socks(func() (device.Device, error) {
					return newDeafDevice(test.endsWithDevice), nil
				}, "127.0.0.1:9", "", ""); err != nil {
					t.Fatal(err)
				}
				t.Logf("stopped after %s", stopBridge(t, test.limit).Round(time.Millisecond))
				if Tun2SocksRunning() {
					t.Fatal("the bridge still counts as running")
				}
				// Also after a stack that never ends: each would leave one that wakes
				// up 50 times a second for as long as the app runs.
				for tries := 0; someoneIn("endConnections"); tries++ {
					if tries == 50 {
						t.Fatal("connections are still being ended after the stop")
					}
					time.Sleep(stopStep)
				}
			}
		})
	}
}
