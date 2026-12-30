package XRay

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core/device"
	"github.com/xjasonlyu/tun2socks/v2/core/device/fdbased"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// The device here is the one Android uses, on a pair of sockets instead of a
// tun: what a test writes into one end is what the system sends into the
// tunnel.

// startBridge returns the system's end of the tunnel.
func startBridge(t *testing.T) int {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Ends a reader that still waits for a packet, which would hold up the
		// tests after this one.
		_, _ = unix.Write(pair[1], syn(1))
		_ = unix.Close(pair[1])
	})
	err = startTun2Socks(func() (device.Device, error) {
		return fdbased.Open(strconv.Itoa(pair[0]), defaultMTU, 0)
	}, "127.0.0.1:9", "", "")
	if err != nil {
		t.Fatal(err)
	}
	return pair[1]
}

// syn is a packet that opens a connection, a different one for each n.
func syn(n uint32) []byte {
	from := netip.AddrFrom4([4]byte{198, 18, byte(n >> 24), byte(n>>16) | 1})
	to := netip.MustParseAddr("192.0.2.1")
	packet := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ip := header.IPv4(packet)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(from.As4()),
		DstAddr:     tcpip.AddrFrom4(to.As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	tcp := header.TCP(packet[header.IPv4MinimumSize:])
	tcp.Encode(&header.TCPFields{
		SrcPort:    uint16(n),
		DstPort:    443,
		SeqNum:     n,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 65535,
	})
	sum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(tcp)))
	tcp.SetChecksum(^tcp.CalculateChecksum(checksum.Checksum(nil, sum)))
	return packet
}

// Android takes the VPN away and sets its interface down: no packet comes any
// more, not even one that would wake whoever waits for it.
func TestTheBridgeStopsWithoutAPacket(t *testing.T) {
	system := startBridge(t)
	// An answer to one shows that the bridge reads, and a moment later it waits
	// for the next.
	if _, err := unix.Write(system, syn(1)); err != nil {
		t.Fatal(err)
	}
	ready := []unix.PollFd{{Fd: int32(system), Events: unix.POLLIN}}
	if n, err := unix.Poll(ready, 5000); n != 1 || err != nil {
		t.Fatalf("the bridge answers nothing: %d, %v", n, err)
	}
	time.Sleep(100 * time.Millisecond)

	t.Logf("stopped after %s", stopBridge(t, stopsWithin))
}

// A connection that opens at the moment of the stop is easily missed by what
// ends the others, and left to itself it takes 127 seconds to give up.
func TestTheBridgeStopsWhileConnectionsOpen(t *testing.T) {
	var longest time.Duration
	for round := range 100 {
		system := startBridge(t)

		stop, stopped := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(stopped)
			for n := uint32(1); ; n++ {
				select {
				case <-stop:
					return
				case <-time.After(20 * time.Microsecond):
					_, _ = unix.Write(system, syn(uint32(round)<<20|n))
				}
			}
		}()
		time.Sleep(time.Duration(5+round%5) * time.Millisecond)
		longest = max(longest, stopBridge(t, stopsWithin))
		close(stop)
		<-stopped
	}
	t.Logf("the longest of 100 stops took %s", longest)
}

func TestSynIsWellFormed(t *testing.T) {
	packet := syn(1<<20 | 7)
	ip := header.IPv4(packet)
	if !ip.IsValid(len(packet)) || !ip.IsChecksumValid() {
		t.Fatal("the stack would drop the packets of these tests")
	}
	if port := binary.BigEndian.Uint16(packet[header.IPv4MinimumSize:]); port != 7 {
		t.Fatalf("source port %d", port)
	}
}
