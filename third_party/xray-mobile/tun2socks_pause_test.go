//go:build android || windows

package XRay

import (
	"testing"

	"github.com/xjasonlyu/tun2socks/v2/core/device"
	M "github.com/xjasonlyu/tun2socks/v2/metadata"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
)

// idleDevice is a tun device that no packet ever comes from.
type idleDevice struct{ *channel.Endpoint }

func (idleDevice) Name() string { return "idle" }
func (idleDevice) Type() string { return "test" }

func TestAPausedBridgeMovesToTheNextXray(t *testing.T) {
	if err := PauseTun2Socks(); err == nil {
		t.Error("paused a bridge that is not running")
	}
	if err := ResumeTun2Socks("127.0.0.1:1", "u", "p"); err == nil {
		t.Error("resumed a bridge that is not running")
	}

	overTCP := destination(t, M.TCP)
	old := startXray(t, freePort(t), "old", "secret")
	open := func() (device.Device, error) { return idleDevice{channel.New(1, defaultMTU, "")}, nil }
	if err := startTun2Socks(open, old, "old", "secret"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(StopTun2Socks)
	echoTCP(t, tunnel.T().Proxy(), overTCP)

	if err := PauseTun2Socks(); err != nil {
		t.Fatal(err)
	}
	if c, err := tunnel.T().Proxy().DialContext(dialContext(t), overTCP); err == nil {
		c.Close()
		t.Error("a paused bridge opened a flow")
	}

	Stop()
	next := startXray(t, freePort(t), "new", "other")
	if err := ResumeTun2Socks(next, "new", "other"); err != nil {
		t.Fatal(err)
	}
	echoTCP(t, tunnel.T().Proxy(), overTCP).Close()
}
