package XRay

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeResolver answers UDP questions the way [answer] decides. A nil reply
// means say nothing.
func fakeResolver(t *testing.T, answer func(question []byte, asked int) []byte) (netip.AddrPort, *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	var asked atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			question := append([]byte(nil), buf[:n]...)
			if reply := answer(question, int(asked.Add(1))); reply != nil {
				_, _ = conn.WriteToUDPAddrPort(reply, from)
			}
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort(), &asked
}

// replyTo is a well-formed answer to [question] with [rcode].
func replyTo(question []byte, rcode byte) []byte {
	reply := append([]byte(nil), question...)
	reply[2] |= 0x80
	reply[3] = reply[3]&0xf0 | rcode
	return reply
}

func TestTheResolverProbePassesWhenSomethingAnswers(t *testing.T) {
	resolver, _ := fakeResolver(t, func(q []byte, _ int) []byte { return replyTo(q, 0) })

	if err := ProbeResolver(context.Background(), resolver, "cloudflare.com", 2*time.Second); err != nil {
		t.Fatalf("a resolver that answers failed the probe: %v", err)
	}
}

// The first datagrams into an adapter that has only just been configured can
// be lost, and one lost datagram is not a dead tunnel.
func TestTheResolverProbeAsksAgain(t *testing.T) {
	resolver, asked := fakeResolver(t, func(q []byte, n int) []byte {
		if n < 3 {
			return nil
		}
		return replyTo(q, 0)
	})

	if err := ProbeResolver(context.Background(), resolver, "cloudflare.com", 5*time.Second); err != nil {
		t.Fatalf("gave up before the third question was answered: %v", err)
	}
	if asked.Load() < 3 {
		t.Fatalf("asked %d times, want at least 3", asked.Load())
	}
}

func TestTheResolverProbeFailsWhenNothingAnswers(t *testing.T) {
	resolver, asked := fakeResolver(t, func([]byte, int) []byte { return nil })

	started := time.Now()
	err := ProbeResolver(context.Background(), resolver, "cloudflare.com", 1200*time.Millisecond)
	if err == nil {
		t.Fatal("a resolver that never answers passed the probe")
	}
	if !strings.Contains(err.Error(), "no answer") {
		t.Fatalf("the failure does not say what happened: %v", err)
	}
	if took := time.Since(started); took > 3*time.Second {
		t.Fatalf("took %s to give up on a 1.2s limit", took)
	}
	if asked.Load() < 2 {
		t.Fatalf("asked only %d time(s) before giving up", asked.Load())
	}
}

// What is being tested is the path. A refusal came back along it.
func TestARefusalStillProvesThePath(t *testing.T) {
	resolver, _ := fakeResolver(t, func(q []byte, _ int) []byte { return replyTo(q, 5) })

	if err := ProbeResolver(context.Background(), resolver, "cloudflare.com", 2*time.Second); err != nil {
		t.Fatalf("a refusal was treated as silence: %v", err)
	}
}

func TestAnAnswerToAnotherQuestionDoesNotCount(t *testing.T) {
	resolver, _ := fakeResolver(t, func(q []byte, _ int) []byte {
		reply := replyTo(q, 0)
		binary.BigEndian.PutUint16(reply, binary.BigEndian.Uint16(reply)+1)
		return reply
	})

	if err := ProbeResolver(context.Background(), resolver, "cloudflare.com", 900*time.Millisecond); err == nil {
		t.Fatal("an answer carrying someone else's id passed the probe")
	}
}

// A question is not an answer: a path that only reflects what it is sent has
// not shown that anything on the far side replied.
func TestAnEchoedQuestionDoesNotCount(t *testing.T) {
	resolver, _ := fakeResolver(t, func(q []byte, _ int) []byte { return q })

	if err := ProbeResolver(context.Background(), resolver, "cloudflare.com", 900*time.Millisecond); err == nil {
		t.Fatal("the question bounced back passed as an answer")
	}
}

func TestACancelledResolverProbeReturnsAtOnce(t *testing.T) {
	resolver, _ := fakeResolver(t, func([]byte, int) []byte { return nil })
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(150*time.Millisecond, cancel)

	started := time.Now()
	err := ProbeResolver(ctx, resolver, "cloudflare.com", 10*time.Second)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want the cancellation", err)
	}
	if took := time.Since(started); took > 2*time.Second {
		t.Fatalf("took %s to notice a cancel", took)
	}
}

func TestTheResolverProbeRefusesANameItCannotAsk(t *testing.T) {
	resolver, asked := fakeResolver(t, func(q []byte, _ int) []byte { return replyTo(q, 0) })

	for _, name := range []string{"", "a..b", strings.Repeat("x", 64) + ".com"} {
		if err := ProbeResolver(context.Background(), resolver, name, time.Second); err == nil {
			t.Fatalf("%q was accepted as a name", name)
		}
	}
	if asked.Load() != 0 {
		t.Fatalf("sent %d question(s) for names that cannot be asked", asked.Load())
	}
}
