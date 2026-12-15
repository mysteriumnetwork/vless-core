// Package control is the core's end of the line protocol: it reads commands,
// runs them against an [Engine], and writes the replies and status events.
//
// Kept apart from the command that hosts it so that it builds and is tested
// on every platform. What it has to get right is ordering under concurrency,
// and none of that is Windows's business; the engine that is lives in
// cmd/vless_core.
package control

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mysteriumnetwork/vless-core/xray-mobile/internal/wire"
)

// Engine is the tunnel, as far as the protocol is concerned.
//
// Start, Switch and Stop are only ever called one at a time. Stats and
// Version can arrive during any of them.
type Engine interface {
	// Start brings a tunnel up and returns once it carries traffic, or with
	// an error once it has undone whatever it did. It gives up early when ctx
	// is cancelled.
	//
	// onLost is how a tunnel that later goes away on its own is reported. It
	// may be called from any goroutine and does not block.
	Start(ctx context.Context, config string, onLost func(error)) error
	// Switch moves a running tunnel to the server in config without taking
	// it down: what the system sees of the tunnel stays, and only the proxy
	// behind it is replaced. It returns once the new server carries traffic.
	// On an error the tunnel is left up carrying nothing, until it is
	// stopped. It gives up early when ctx is cancelled.
	Switch(ctx context.Context, config string) error
	// Stop tears everything down. Safe to call when nothing is up.
	Stop()
	Stats() (uplink, downlink int64)
	Version() string
}

const (
	// Configs run to a few KB, and percent-encoding inflates them further.
	// bufio's default 64 KB cap would truncate one into a parse error that
	// looks like a malformed request.
	maxLineBytes = 4 * 1024 * 1024

	// Only starts, switches and stops wait here, and the plugin sends one at
	// a time.
	queueDepth = 16

	// A client that stops reading fills its pipe, and every event after that
	// would wait on it, the tunnel's own bookkeeping included. Past this it
	// is dropped instead.
	writeTimeout = 5 * time.Second

	// How long Serve waits before accepting again after a failed accept.
	acceptRetry = 100 * time.Millisecond
)

type request struct {
	// Position among the starts and stops, in the order they were read.
	seq    uint64
	from   *client
	fields wire.Fields
}

type lostTunnel struct {
	generation uint64
	err        error
}

// client is one reader of events.
type client struct {
	mu  sync.Mutex
	out io.Writer
	// Set for a connection, which can stall and can be dropped. Stdout can
	// do neither, and keeps the old behaviour: writes that fail are ignored.
	setDeadline func(time.Time) error
	closer      io.Closer
	dead        bool
}

func (c *client) write(line string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dead {
		return
	}
	if c.setDeadline != nil {
		_ = c.setDeadline(time.Now().Add(writeTimeout))
	}
	if _, err := io.WriteString(c.out, line); err != nil && c.closer != nil {
		// Its reader sees the close and detaches it.
		c.dead = true
		_ = c.closer.Close()
	}
}

func (c *client) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dead = true
	if c.closer != nil {
		_ = c.closer.Close()
	}
}

type loop struct {
	engine Engine
	queue  chan request

	// Who hears events, and the status a newcomer is greeted with. One lock
	// for both, so a client attaching mid-transition sees each status
	// exactly once: in its greeting or as an event, never both or neither.
	clientsMu  sync.Mutex
	clients    map[*client]struct{}
	status     string
	clientWake chan struct{}

	// Numbers starts and stops and queues them in one step, so the order
	// they are numbered in is the order they are queued in, whichever
	// client sent them.
	queueMu     sync.Mutex
	seq         uint64
	queueClosed bool

	// Touched only by the goroutine that runs commands, which is what
	// serialises start and stop: Xray keeps one package-wide instance, and a
	// stop landing inside a start would leave it set.
	running    bool
	generation uint64

	// The reader's way in to a start the worker is inside of.
	cancelMu sync.Mutex
	cancel   context.CancelFunc
	// Every start numbered below this was followed by a stop.
	stopSeq atomic.Uint64
	// Set once nothing more will be asked for.
	closing atomic.Bool

	// Losses reported by the engine, for the worker to take in its own time.
	// A list and a wake rather than a channel of them: a report must neither
	// block its caller nor be dropped, and the worker can be inside a start
	// for seconds while they arrive.
	lostMu   sync.Mutex
	losses   []lostTunnel
	lostWake chan struct{}
}

func newLoop(engine Engine) *loop {
	return &loop{
		engine:     engine,
		queue:      make(chan request, queueDepth),
		clients:    make(map[*client]struct{}),
		status:     "disconnected",
		clientWake: make(chan struct{}, 1),
		lostWake:   make(chan struct{}, 1),
	}
}

// Run serves commands from in until it is closed or interrupt fires, then
// takes down whatever is up and returns.
//
// A closed stdin means the plugin is gone, and an interrupt that the session
// is ending. Either way nothing is left to drive the tunnel, and the machine
// must not stay routed into it.
func Run(in io.Reader, out io.Writer, engine Engine, interrupt <-chan struct{}) {
	l := newLoop(engine)
	c := l.attach(&client{out: out})

	// Never waits on a start: that is the point of it being separate from
	// the goroutine that runs one.
	go func() {
		defer l.shut()
		l.read(c, in)
	}()

	// Its own goroutine, because the worker is inside the start for as long
	// as a start takes, and that is exactly when an interrupt has to get
	// through.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-interrupt:
			l.close()
		case <-done:
		}
	}()

	l.serve(interrupt, 0)
}

// Serve is [Run] for a host that outlives its clients: a Windows service,
// which the app attaches to over a named pipe and can leave at any moment,
// including by crashing.
//
// The tunnel belongs to the loop rather than to the client that started it,
// so a client going away changes nothing. Any number can be attached. Each is
// greeted with the current status, events go to all of them, and a reply to
// a request that carried an id goes only to the client that sent it.
//
// It returns once quit is closed, which takes the tunnel down, or, when idle
// is positive, once that long has passed with no tunnel and no client.
func Serve(listener net.Listener, engine Engine, quit <-chan struct{}, idle time.Duration) {
	l := newLoop(engine)

	var readers sync.WaitGroup
	var stopping atomic.Bool
	accepting := make(chan struct{})
	go func() {
		defer close(accepting)
		for {
			conn, err := listener.Accept()
			if err != nil {
				if stopping.Load() || errors.Is(err, net.ErrClosed) {
					return
				}
				// A pipe instance that could not be made is no reason to
				// stop taking clients for the rest of the tunnel's life.
				time.Sleep(acceptRetry)
				continue
			}
			c := l.attach(&client{out: conn, setDeadline: conn.SetWriteDeadline, closer: conn})
			readers.Add(1)
			go func() {
				defer readers.Done()
				l.read(c, conn)
				l.detach(c)
				_ = conn.Close()
			}()
		}
	}()

	served := make(chan struct{})
	go func() {
		select {
		case <-quit:
			l.shut()
		case <-served:
		}
	}()

	l.serve(nil, idle)
	close(served)

	// The acceptor first, so no client can attach after the rest are told
	// to go.
	stopping.Store(true)
	_ = listener.Close()
	<-accepting
	l.closeClients()
	readers.Wait()
}

// serve runs starts, stops and losses until the queue is closed, interrupt
// fires or the loop has been idle for idle, then takes down whatever is up.
func (l *loop) serve(interrupt <-chan struct{}, idle time.Duration) {
	var idleTimer *time.Timer
	defer func() {
		if idleTimer != nil {
			idleTimer.Stop()
		}
	}()

serve:
	for {
		var idleC <-chan time.Time
		if idle > 0 {
			switch {
			case !l.idle():
				if idleTimer != nil {
					idleTimer.Stop()
					idleTimer = nil
				}
			case idleTimer == nil:
				idleTimer = time.NewTimer(idle)
			}
			if idleTimer != nil {
				idleC = idleTimer.C
			}
		}

		select {
		case req, ok := <-l.queue:
			if !ok {
				break serve
			}
			l.handle(req)
		case <-l.lostWake:
			for _, lost := range l.takeLosses() {
				l.tunnelLost(lost)
			}
		case <-l.clientWake:
		case <-idleC:
			idleTimer = nil
			if !l.idle() {
				continue
			}
			// Refuse what comes next, but answer what already came: a
			// request can be queued by a client that has since gone.
			l.shut()
			for req := range l.queue {
				l.handle(req)
			}
			break serve
		case <-interrupt:
			break serve
		}
	}

	l.stop()
}

// idle is whether nothing needs the loop: no tunnel, and nobody attached.
// Worker only, which is the one goroutine that writes running.
func (l *loop) idle() bool {
	l.clientsMu.Lock()
	defer l.clientsMu.Unlock()
	return !l.running && len(l.clients) == 0
}

func (l *loop) attach(c *client) *client {
	l.clientsMu.Lock()
	l.clients[c] = struct{}{}
	c.write(encode(wire.Fields{
		"event":   "ready",
		"version": l.engine.Version(),
		"status":  l.status,
	}))
	l.clientsMu.Unlock()
	l.wakeWorker()
	return c
}

func (l *loop) detach(c *client) {
	l.clientsMu.Lock()
	delete(l.clients, c)
	l.clientsMu.Unlock()
	l.wakeWorker()
}

func (l *loop) closeClients() {
	l.clientsMu.Lock()
	defer l.clientsMu.Unlock()
	for c := range l.clients {
		c.close()
	}
}

// wakeWorker has the worker look again at whether it is idle.
func (l *loop) wakeWorker() {
	select {
	case l.clientWake <- struct{}{}:
	default:
	}
}

// read turns one client's input into requests.
func (l *loop) read(c *client, in io.Reader) {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), maxLineBytes)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields, err := wire.Decode(line)
		if err != nil {
			c.write(encode(wire.Fields{"event": "error", "message": fmt.Sprintf("parse request: %v", err)}))
			continue
		}

		id := fields["id"]
		switch fields["cmd"] {
		case "start", "switch":
			l.enqueue(c, fields, false)

		case "stop":
			l.enqueue(c, fields, true)

		// Answered here rather than queued: they change nothing, and behind
		// a start they would wait out the whole of it.
		case "stats":
			up, down := l.engine.Stats()
			l.reply(c, id, wire.Fields{
				"event":    "stats",
				"uplink":   strconv.FormatInt(up, 10),
				"downlink": strconv.FormatInt(down, 10),
			})

		case "version":
			l.reply(c, id, wire.Fields{"event": "version", "version": l.engine.Version()})

		default:
			// To the sender alone: it is that client's mistake, and on a
			// shared service another client would take it for a failure.
			refusal := wire.Fields{"event": "error", "message": "unknown command " + fields["cmd"]}
			if id != "" {
				refusal["id"] = id
			}
			c.write(encode(refusal))
		}
	}
}

// enqueue numbers a start or a stop and hands it to the worker. Dropped once
// the queue is closed: nothing will run it.
func (l *loop) enqueue(c *client, fields wire.Fields, stop bool) {
	l.queueMu.Lock()
	defer l.queueMu.Unlock()
	if l.queueClosed {
		return
	}
	l.seq++
	if stop {
		// Before it is queued. The worker may be inside the start this is
		// meant to end, and would not look at the queue until that start
		// had run its course.
		l.stopSeq.Store(l.seq)
		l.cancelStart()
	}
	l.queue <- request{seq: l.seq, from: c, fields: fields}
}

// shut calls off a start in flight and closes the queue, so the worker
// finishes what was asked before and nothing after.
func (l *loop) shut() {
	// In this order: whatever is in flight is called off before the worker
	// is told there is nothing more.
	l.close()
	l.queueMu.Lock()
	defer l.queueMu.Unlock()
	if !l.queueClosed {
		l.queueClosed = true
		close(l.queue)
	}
}

// close calls off a start in flight and refuses any that follow.
func (l *loop) close() {
	l.closing.Store(true)
	l.cancelStart()
}

func (l *loop) cancelStart() {
	l.cancelMu.Lock()
	defer l.cancelMu.Unlock()
	if l.cancel != nil {
		l.cancel()
	}
}

func (l *loop) handle(req request) {
	id := req.fields["id"]
	switch req.fields["cmd"] {
	case "start":
		l.start(req, id)
	case "switch":
		l.switchServer(req, id)
	case "stop":
		l.stop()
		l.reply(req.from, id, wire.Fields{"event": "stopped"})
	}
}

// cancellable is the context a start or a switch runs under, published so
// that a stop read meanwhile can call it off. release unpublishes it.
func (l *loop) cancellable(req request) (ctx context.Context, release func()) {
	ctx, cancel := context.WithCancel(context.Background())
	l.cancelMu.Lock()
	l.cancel = cancel
	l.cancelMu.Unlock()

	// A stop read while this request was still queued found nothing to
	// cancel. Checked after the cancel is published, so one arriving now
	// finds it.
	if l.closing.Load() || req.seq < l.stopSeq.Load() {
		cancel()
	}
	return ctx, func() {
		l.cancelMu.Lock()
		l.cancel = nil
		l.cancelMu.Unlock()
		cancel()
	}
}

func (l *loop) start(req request, id string) {
	// Reported without a status: a start refused because a tunnel is already
	// running tears nothing down, and saying disconnected would leave the UI
	// claiming so while traffic is still flowing.
	if l.running {
		l.reply(req.from, id, wire.Fields{"event": "error", "message": "a tunnel is already running"})
		return
	}
	config := req.fields["config"]
	if config == "" {
		l.reply(req.from, id, wire.Fields{"event": "error", "message": "no config"})
		l.setStatus("disconnected")
		return
	}

	ctx, release := l.cancellable(req)
	defer release()
	if ctx.Err() != nil {
		l.setStatus("disconnected")
		return
	}

	l.setStatus("connecting")

	// Counted per attempt, not per tunnel. A start that fails has had a
	// watcher too, and its loss must not be taken for the next one's.
	l.generation++
	generation := l.generation
	err := l.engine.Start(ctx, config, func(err error) {
		l.reportLoss(lostTunnel{generation: generation, err: err})
	})

	if ctx.Err() != nil {
		// Called off, whatever Start returned: it can come up in the instant
		// it is told not to. Not an error either way. Whoever called it off
		// knows why, and an error event would reach the app as a failed
		// connect. What it left up goes with the stop that called it off,
		// which is the next thing this goroutine does.
		l.setStatus("disconnected")
		return
	}
	if err != nil {
		l.reply(req.from, id, wire.Fields{"event": "error", "message": err.Error()})
		l.setStatus("disconnected")
		return
	}

	l.running = true
	l.reply(req.from, id, wire.Fields{"event": "started"})
	l.setStatus("connected")
}

// switchServer moves the running tunnel to another server.
//
// No status is reported, before or after: to the system the tunnel never goes
// away, and a status in between would read to the app as a drop. Apps see
// their connections fail while the proxy is replaced, rather than leave by the
// machine's own address.
func (l *loop) switchServer(req request, id string) {
	if !l.running {
		l.reply(req.from, id, wire.Fields{"event": "error", "message": "no tunnel to switch"})
		return
	}
	config := req.fields["config"]
	if config == "" {
		l.reply(req.from, id, wire.Fields{"event": "error", "message": "no config"})
		return
	}

	ctx, release := l.cancellable(req)
	defer release()
	if ctx.Err() != nil {
		// A stop is next, and it answers for the tunnel.
		return
	}

	err := l.engine.Switch(ctx, config)
	if ctx.Err() != nil {
		// Called off by a stop, whatever Switch returned, as with a start.
		return
	}
	if err != nil {
		// Left running, not taken down: the tunnel still holds the machine's
		// traffic, and taking it down would send that traffic out by the real
		// address. Whoever asked decides what follows, a stop or a start
		// elsewhere, and is told here.
		l.reply(req.from, id, wire.Fields{"event": "error", "message": err.Error()})
		return
	}
	l.reply(req.from, id, wire.Fields{"event": "switched"})
}

func (l *loop) stop() {
	if !l.running {
		// Still unwind: a failed start can leave pieces up, and this is the
		// only thing that runs when stdin closes.
		l.engine.Stop()
		return
	}

	l.setStatus("disconnecting")
	l.engine.Stop()
	l.running = false
	l.setStatus("disconnected")
}

// reportLoss is what the engine calls, from wherever it is.
func (l *loop) reportLoss(lost lostTunnel) {
	l.lostMu.Lock()
	l.losses = append(l.losses, lost)
	l.lostMu.Unlock()

	select {
	case l.lostWake <- struct{}{}:
	default:
	}
}

func (l *loop) takeLosses() []lostTunnel {
	l.lostMu.Lock()
	defer l.lostMu.Unlock()
	losses := l.losses
	l.losses = nil
	return losses
}

func (l *loop) tunnelLost(lost lostTunnel) {
	// A loss can arrive after its tunnel was stopped and another started.
	// That one is not lost.
	if !l.running || lost.generation != l.generation {
		return
	}
	// No id: nobody asked. The plugin passes these on as they come.
	l.emit(wire.Fields{"event": "error", "message": fmt.Sprintf("the tunnel was lost: %v", lost.err)})
	l.stop()
}

// reply answers a request. One that carried an id goes to its sender alone,
// tagged so the plugin can match it. One without (connect, disconnect) is
// news for every client, since none is waiting on it by id.
func (l *loop) reply(to *client, id string, fields wire.Fields) {
	if id == "" {
		l.emit(fields)
		return
	}
	fields["id"] = id
	to.write(encode(fields))
}

// setStatus records the status a newcomer is greeted with and tells everyone
// attached, under the one lock so the two cannot disagree.
func (l *loop) setStatus(status string) {
	l.clientsMu.Lock()
	defer l.clientsMu.Unlock()
	l.status = status
	l.broadcastLocked(encode(wire.Fields{"event": "status", "status": status}))
}

// emit writes one message to every client. Written whole and at once on
// purpose: the plugin is waiting on these, and a buffered status change would
// arrive only once something else happened to push it out.
func (l *loop) emit(fields wire.Fields) {
	l.clientsMu.Lock()
	defer l.clientsMu.Unlock()
	l.broadcastLocked(encode(fields))
}

func (l *loop) broadcastLocked(line string) {
	for c := range l.clients {
		c.write(line)
	}
}

func encode(fields wire.Fields) string {
	return wire.Encode(fields) + "\n"
}
