package XRay

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// How long a question waits for its answer before it is asked again.
const resolverProbeResend = 500 * time.Millisecond

// ProbeResolver asks [resolver] for [domain] over UDP, the way the system's
// own lookups travel, and returns once something answers.
//
// [Probe] resolves inside Xray, so it says nothing about how a packet gets
// there. On Android and Apple the platform builds that path. On Windows this
// package builds it, and a mistake in it looks like nothing at all: every
// packet goes into the adapter, none comes back, and the tunnel still reports
// connected. This is the check that goes the way the user's traffic does.
//
// Any answer counts, a refusal included. What is being tested is that a
// datagram gets through and a reply gets back; whether the exit works is
// [Probe]'s question. The question is asked again every half second, because
// the first datagrams into an adapter that has only just been configured can
// be lost and one lost datagram is not a dead tunnel.
func ProbeResolver(ctx context.Context, resolver netip.AddrPort, domain string, timeout time.Duration) error {
	question, id, err := dnsQuestion(domain)
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(resolver))
	if err != nil {
		return fmt.Errorf("reach %s: %w", resolver, err)
	}
	defer conn.Close()

	// A read in progress is what a cancel has to interrupt.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()

	deadline := time.Now().Add(timeout)
	reply := make([]byte, 1500)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now()
		if !now.Before(deadline) {
			return fmt.Errorf("no answer from %s in %s", resolver, timeout)
		}
		// Not checked: a send can fail while the adapter is settling, and the
		// next one is the retry either way.
		_, _ = conn.Write(question)

		until := now.Add(resolverProbeResend)
		if until.After(deadline) {
			until = deadline
		}
		_ = conn.SetReadDeadline(until)
		for {
			n, err := conn.Read(reply)
			if err != nil {
				break
			}
			if answersQuestion(reply[:n], id) {
				return nil
			}
		}
		// A read can also fail at once, when the system reports the last send
		// as refused. Asking again straight away would spin until the limit.
		if wait := time.Until(until); wait > 0 && ctx.Err() == nil {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
			case <-timer.C:
			}
			timer.Stop()
		}
	}
}

// dnsQuestion is a recursive query for the A record of [domain].
func dnsQuestion(domain string) ([]byte, uint16, error) {
	name := strings.TrimSuffix(domain, ".")
	if name == "" {
		return nil, 0, errors.New("no name to ask for")
	}
	var raw [2]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, 0, fmt.Errorf("pick a query id: %w", err)
	}
	id := binary.BigEndian.Uint16(raw[:])

	// Header: id, recursion desired, one question.
	question := []byte{raw[0], raw[1], 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return nil, 0, fmt.Errorf("%q is not a name that can be asked for", domain)
		}
		question = append(question, byte(len(label)))
		question = append(question, label...)
	}
	// Root label, type A, class IN.
	question = append(question, 0, 0, 1, 0, 1)
	return question, id, nil
}

// answersQuestion reports a response, of any kind, to the query with [id].
func answersQuestion(message []byte, id uint16) bool {
	const header, response = 12, 0x80
	return len(message) >= header &&
		binary.BigEndian.Uint16(message) == id &&
		message[2]&response != 0
}
