package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip42"
	"github.com/ohstr/nmilat/utils"
	"github.com/ohstr/nmilat/wire"
)

// Defaults of SharedPoolConfig.
const (
	DefaultPoolDialTimeout    = 10 * time.Second
	DefaultPoolPublishTimeout = 10 * time.Second
	DefaultPoolReconnectBase  = time.Second
	DefaultPoolReconnectMax   = 5 * time.Minute
	DefaultSubscriptionBuffer = 256
)

// ErrPoolClosed is returned once a SharedPool is closed.
var ErrPoolClosed = errors.New("client: pool closed")

// ErrTooManyRelays fails the use of a new relay when the pool holds
// MaxRelays relays besides the pinned ones and every one of them is in use.
var ErrTooManyRelays = errors.New("client: pool at MaxRelays, every relay in use")

// ErrRelayEvicted ends the connection of a relay the pool let go: idle for
// IdleTimeout, or the least recently used one when MaxRelays was reached.
var ErrRelayEvicted = errors.New("client: relay evicted from the pool")

// SharedPoolConfig configures a SharedPool. The zero value works: no
// authentication, system TLS roots, the defaults above.
type SharedPoolConfig struct {
	// Auth answers a relay's NIP-42 challenge. By default only on demand:
	// when the relay refuses a publication or closes a subscription with
	// "auth-required:", the pool authenticates and tries once more on that
	// connection. Nil never authenticates.
	Auth keys.Signer
	// AuthOnChallenge also answers every challenge as soon as it arrives.
	AuthOnChallenge bool

	// Accept admits a received event before it is delivered; one it refuses
	// counts as Invalid in the relay's health and is dropped. Nil checks the
	// id and signature (nip01 Verify without proof of work). An application
	// that reads unsigned events (SNP-01 notes) supplies its own check.
	Accept func(*nip01.Event) error
	// AcceptRaw, when set, admits a received event in place of Accept,
	// given also the event's JSON exactly as the relay sent it: a reader
	// stricter than encoding/json (no duplicate or case-variant keys, valid
	// UTF-8) reads raw and refuses what it does not take.
	AcceptRaw func(raw json.RawMessage, ev *nip01.Event) error

	// Connection is the base configuration of every connection: TLS
	// roots, handshake headers, a dialer, ping and write timeouts, the
	// read limit (MaxMessageBytes). Its Signer and SigningKeyHex are
	// ignored (see Auth), HandshakeTimeout is DialTimeout, and
	// RelayMaxMessageLength comes from RelayMaxMessageLength below. It is
	// not modified.
	Connection *ConnectionConfig
	// RelayMaxMessageLength, if set, returns a relay's NIP-11
	// max_message_length when the caller knows it (zero when not), so the
	// relay's connections read no more than it says it accepts; see
	// ConnectionConfig.RelayMaxMessageLength.
	RelayMaxMessageLength func(relay string) int64
	// DialControl, if set, approves each address a relay's connection is
	// about to dial, after name resolution (see DialOptions.Control), and
	// is told which relay it is for: an application refuses internal
	// addresses for the relays peers name and lets its own through. An
	// error fails that attempt, which the pool retries after its backoff.
	// It runs after Connection's own Dial.Control, if any, and needs the
	// default dialer (no Dial.NetDialContext).
	DialControl func(relay, network, address string, c syscall.RawConn) error

	// IdleTimeout, when positive, closes and forgets a relay that has been
	// idle that long: no open subscription, and no publication, fetch or
	// authentication on it. Using it again connects anew. Pinned relays
	// are kept. Zero keeps every relay for the life of the pool.
	IdleTimeout time.Duration
	// MaxRelays, when positive, bounds the relays the pool holds besides
	// the pinned ones. A new relay over the bound evicts the least recently
	// used relay that is idle; when none is idle, using the new relay fails
	// with ErrTooManyRelays (a publication to it is Failed).
	MaxRelays int
	// Pinned relays are the operator's own: never evicted and not counted
	// in MaxRelays. Pin adds more. Entries that are not relay URLs are
	// ignored.
	Pinned []string

	// DialTimeout bounds one connection attempt (TCP, TLS and WebSocket
	// handshake). Zero is DefaultPoolDialTimeout.
	DialTimeout time.Duration
	// PublishTimeout bounds one publication to one relay: waiting for the
	// connection, authenticating and the relay's OK. Zero is
	// DefaultPoolPublishTimeout.
	PublishTimeout time.Duration
	// ReconnectBase and ReconnectMax bound the wait between attempts: it
	// doubles from the base with each failure in a row, up to the max, and
	// is spread by Jitter.
	ReconnectBase, ReconnectMax time.Duration
	// Jitter returns a number in [0, 1); nil uses math/rand. The wait is
	// scaled into [d/2, d).
	Jitter func() float64
	// Now is the clock of health timestamps and AUTH events; nil is
	// time.Now.
	Now func() time.Time
	// SubscriptionBuffer is how many events a subscription holds before
	// the relays delivering to it wait for its reader. Zero is
	// DefaultSubscriptionBuffer.
	SubscriptionBuffer int

	// OnConnect and OnDisconnect report connection changes, on the
	// relay's own goroutine: keep them short. failures counts the failed
	// attempts in a row (0 when a live connection ended).
	OnConnect    func(relay string)
	OnDisconnect func(relay string, err error, failures int)
	// Logf receives diagnostic messages.
	Logf func(format string, args ...any)
}

// PublishOutcome is how a relay answered a publication.
type PublishOutcome uint8

const (
	// Published: the relay stored the event (OK true).
	Published PublishOutcome = iota + 1
	// Duplicate: the relay had the event already ("duplicate:"), a success.
	Duplicate
	// Refused: the relay refused the event for good ("invalid:",
	// "blocked:", "pow:", "restricted:", "mute:"), or the URL is not a
	// relay's; publishing it again would be refused again.
	Refused
	// Failed: no answer that settles it (not connected, timed out,
	// connection lost, "rate-limited:", "error:", "auth-required:" without
	// a successful AUTH, or a refusal with no known prefix). Publishing
	// again later may succeed.
	Failed
)

// String names the outcome.
func (o PublishOutcome) String() string {
	switch o {
	case Published:
		return "published"
	case Duplicate:
		return "duplicate"
	case Refused:
		return "refused"
	case Failed:
		return "failed"
	}
	return "unknown"
}

// Stored reports whether the relay holds the event after the answer.
func (o PublishOutcome) Stored() bool { return o == Published || o == Duplicate }

// PublishResult is one relay's answer to a publication.
type PublishResult struct {
	// Relay is the normalized URL (utils.NormalizeRelayURL), or the URL as
	// given when it is not a relay's.
	Relay   string
	Outcome PublishOutcome
	// MaybeSent reports a Failed publication the relay may still have acted
	// on: the event was written to it, and it did not answer, or answered
	// with an error that does not say it dropped the event. A Failed result
	// without it, or a Refused one, never reached anybody.
	MaybeSent bool
	// Reason is the relay's OK message, or what made the publication fail.
	Reason string
	// RTT is from sending the event to the relay's answer; zero without one.
	RTT time.Duration
}

// SubscribeRequest is what a subscription asks of its relays.
type SubscribeRequest struct {
	Relays []string
	// Filters select the events (at least one). Their Since is where the
	// subscription starts; zero is everything the relays keep.
	Filters []nip01.SubscriptionFilter
	// Overlap is how far before the newest event a relay sent a resumed REQ
	// to it starts again, for events dated in the past (NIP-59 gift wraps
	// are up to two days back). The repeats it brings are dropped by id.
	Overlap time.Duration
	// WaitReady makes Subscribe return only once the subscription is Ready,
	// or fail with ctx's error (closing it) if ctx ends first: then an
	// ephemeral event published after Subscribe returns is not missed. The
	// stored events that come meanwhile are held, however many
	// SubscriptionBuffer is; past 65,536 of them, or 64 MiB, Subscribe
	// returns before Ready so its caller can read them. One relay that never
	// ends its stored events holds it until ctx ends: WaitAnyReady does not
	// wait for such a relay.
	WaitReady bool
}

// RelayEvent is an event and the relay it came from.
type RelayEvent struct {
	Relay string
	Event *nip01.Event
	// Raw is the event's JSON exactly as the relay sent it.
	Raw json.RawMessage
}

// RelayHealth is one relay's state as a SharedPool sees it.
type RelayHealth struct {
	URL       string
	Connected bool
	// Since is when the relay last connected or disconnected; zero before
	// the first attempt ended.
	Since time.Time
	// Failures counts the connection attempts that failed in a row.
	Failures  int
	LastError string
	// Challenged reports that the relay sent a NIP-42 challenge on the
	// current connection; Authenticated that the pool answered it and the
	// relay accepted.
	Challenged    bool
	Authenticated bool
	// RTT is the round trip of the last answered publication.
	RTT       time.Duration
	Published uint64 // events the relay stored or had already
	Refused   uint64 // events the relay refused for good
	Failed    uint64 // publications without a settling answer
	Received  uint64 // events delivered to subscriptions
	Invalid   uint64 // events dropped: not matching the filter, or refused by Accept
}

// SharedPool keeps one connection per relay, shared by every publication
// and subscription that names it, reconnecting with exponential backoff and
// jitter. It is safe for concurrent use.
//
// Subscriptions survive reconnections: each relay's new connection resumes
// them from the newest event that relay had sent, less their Overlap, or from
// their start when it had not finished its stored events (EOSE). An event
// dated in the future counts as dated now. A filter for ephemeral kinds only
// is always sent as given. Their events are
// checked (Accept), deduplicated by id across relays and reconnections, and
// delivered in the order each relay sent them: one goroutine reads each
// relay, and it waits for a subscription whose buffer is full rather than
// drop an event, so a slow reader slows its relays (backpressure) and never
// loses events. Publications wait for the relay's OK and are classified
// (PublishOutcome); a relay's open subscriptions are sent before any
// publication on a new connection, so an ephemeral answer to a request
// (NIP-46, NIP-47) is not missed.
//
// A relay is known by its normalized URL (utils.NormalizeRelayURL) and its
// query, which the pool dials as given: "wss://r.example/?token=a" and
// "wss://r.example/" are two relays, on two connections. Results, health and
// logs name both by the normalized URL alone, since a query may hold a
// credential. Userinfo is dropped (a WebSocket URL has none).
//
// A pool connects to every relay it is asked for. One that takes relays
// from peers bounds them with IdleTimeout and MaxRelays, and keeps its own
// with Pinned.
type SharedPool struct {
	cfg    SharedPoolConfig
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	subSeq atomic.Uint64

	mu     sync.Mutex
	relays map[string]*poolRelay
	pinned map[string]bool
	subs   map[*Subscription]struct{}
	closed bool
}

// NewSharedPool returns a pool; it connects to relays as they are first
// used.
func NewSharedPool(cfg SharedPoolConfig) *SharedPool {
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = DefaultPoolDialTimeout
	}
	if cfg.PublishTimeout <= 0 {
		cfg.PublishTimeout = DefaultPoolPublishTimeout
	}
	if cfg.ReconnectBase <= 0 {
		cfg.ReconnectBase = DefaultPoolReconnectBase
	}
	if cfg.ReconnectMax < cfg.ReconnectBase {
		cfg.ReconnectMax = max(DefaultPoolReconnectMax, cfg.ReconnectBase)
	}
	if cfg.Jitter == nil {
		cfg.Jitter = rand.Float64 // #nosec G404 -- spreading reconnections needs no secrecy
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.SubscriptionBuffer <= 0 {
		cfg.SubscriptionBuffer = DefaultSubscriptionBuffer
	}
	if cfg.Accept == nil {
		cfg.Accept = func(ev *nip01.Event) error { return ev.Verify(nip01.WithoutPowCheck()) }
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &SharedPool{cfg: cfg, ctx: ctx, cancel: cancel, relays: map[string]*poolRelay{}, pinned: map[string]bool{}, subs: map[*Subscription]struct{}{}}
	p.cfg.Pinned = nil
	p.Pin(cfg.Pinned...)
	if cfg.IdleTimeout > 0 {
		p.wg.Go(p.janitor)
	}
	return p
}

// Pin keeps relays in the pool for good: never evicted, not counted in
// MaxRelays. It does not connect to them. Entries that are not relay URLs
// are ignored.
func (p *SharedPool) Pin(relays ...string) {
	good, _ := relayAddrs(relays)
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, a := range good {
		p.pinned[a.key] = true
	}
}

// Unpin makes relays evictable again, as any other.
func (p *SharedPool) Unpin(relays ...string) {
	good, _ := relayAddrs(relays)
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, a := range good {
		delete(p.pinned, a.key)
	}
}

// Close ends every subscription and connection and waits for them.
func (p *SharedPool) Close() {
	p.mu.Lock()
	p.closed = true
	subs := make([]*Subscription, 0, len(p.subs))
	for s := range p.subs {
		subs = append(subs, s)
	}
	p.mu.Unlock()
	for _, s := range subs {
		s.Close()
	}
	p.cancel()
	p.wg.Wait()
}

// acquire returns the relay at a, starting its connection if the pool has
// none, and marks it in use until release.
func (p *SharedPool) acquire(a relayAddr) (*poolRelay, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, ErrPoolClosed
	}
	r, ok := p.relays[a.key]
	if !ok {
		if p.cfg.MaxRelays > 0 && !p.pinned[a.key] && p.transientLocked() >= p.cfg.MaxRelays {
			lru := p.lruIdleLocked()
			if lru == nil {
				return nil, ErrTooManyRelays
			}
			p.evictLocked(lru, "least recently used at MaxRelays")
		}
		ctx, cancel := context.WithCancelCause(p.ctx)
		r = &poolRelay{
			p: p, key: a.key, url: a.url, ctx: ctx, cancel: cancel, authSem: make(chan struct{}, 1),
			upCh: make(chan struct{}), waiters: map[string][]chan okAnswer{}, subs: map[string]*Subscription{},
		}
		r.health.URL = a.url
		p.relays[a.key] = r
		p.wg.Go(func() { r.run(ctx) })
	}
	r.refs++
	r.lastUse = p.cfg.Now()
	return r, nil
}

// release ends a use acquire began.
func (p *SharedPool) release(r *poolRelay) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r.refs--
	r.lastUse = p.cfg.Now()
}

// transientLocked counts the relays that are not pinned.
func (p *SharedPool) transientLocked() int {
	n := 0
	for u := range p.relays {
		if !p.pinned[u] {
			n++
		}
	}
	return n
}

// lruIdleLocked is the idle relay, not pinned, used least recently; nil
// when there is none.
func (p *SharedPool) lruIdleLocked() *poolRelay {
	var lru *poolRelay
	for u, r := range p.relays {
		if r.refs > 0 || p.pinned[u] {
			continue
		}
		if lru == nil || r.lastUse.Before(lru.lastUse) {
			lru = r
		}
	}
	return lru
}

// evictLocked forgets r and ends its connection.
func (p *SharedPool) evictLocked(r *poolRelay, why string) {
	delete(p.relays, r.key)
	r.cancel(ErrRelayEvicted)
	p.cfg.Logf("relay %s: evicted (%s)", r.url, why)
}

// evictIdle evicts the relays idle for IdleTimeout and returns how many.
func (p *SharedPool) evictIdle() int {
	if p.cfg.IdleTimeout <= 0 {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now, n := p.cfg.Now(), 0
	for u, r := range p.relays {
		if r.refs == 0 && !p.pinned[u] && now.Sub(r.lastUse) >= p.cfg.IdleTimeout {
			p.evictLocked(r, "idle")
			n++
		}
	}
	return n
}

// janitor evicts idle relays until the pool closes.
func (p *SharedPool) janitor() {
	t := time.NewTicker(max(p.cfg.IdleTimeout/4, 10*time.Millisecond))
	defer t.Stop()
	for {
		select {
		case <-t.C:
			p.evictIdle()
		case <-p.ctx.Done():
			return
		}
	}
}

// relayAddr is a relay as the pool knows it: key is the URL it dials, the
// normalized URL and the query as given; url is the normalized URL, what
// callers and logs see.
type relayAddr struct{ key, url string }

func relayAddrOf(raw string) (relayAddr, error) {
	n, err := utils.NormalizeRelayURL(raw)
	if err != nil {
		return relayAddr{}, err
	}
	a := relayAddr{key: n, url: n}
	if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.RawQuery != "" {
		a.key += "?" + u.RawQuery
	}
	return a, nil
}

// relayAddrs reads relay URLs, keeping the first of repeats, and returns the
// ones that are not relay URLs apart.
func relayAddrs(relays []string) (good []relayAddr, bad []string) {
	for _, raw := range relays {
		a, err := relayAddrOf(raw)
		switch {
		case err != nil:
			bad = append(bad, raw)
		case !slices.Contains(good, a):
			good = append(good, a)
		}
	}
	return good, bad
}

// Publish sends ev to each relay at once and returns one result per
// distinct relay, in the order of first appearance. It returns when every
// relay answered or failed, or ctx ended (the relays still waiting then
// fail).
func (p *SharedPool) Publish(ctx context.Context, relays []string, ev *nip01.Event) []PublishResult {
	var (
		out   []PublishResult
		conns []*poolRelay // parallel to out; nil where nothing is sent
	)
	seen := map[string]bool{}
	for _, raw := range relays {
		a, err := relayAddrOf(raw)
		if err != nil {
			a = relayAddr{key: raw, url: raw}
		}
		if seen[a.key] {
			continue
		}
		seen[a.key] = true
		if err != nil {
			out, conns = append(out, PublishResult{Relay: a.url, Outcome: Refused, Reason: "not a relay URL"}), append(conns, nil)
			continue
		}
		r, err := p.acquire(a)
		if err != nil {
			out, conns = append(out, PublishResult{Relay: a.url, Outcome: Failed, Reason: err.Error()}), append(conns, nil)
			continue
		}
		out, conns = append(out, PublishResult{Relay: a.url}), append(conns, r)
	}
	var wg sync.WaitGroup
	for i, r := range conns {
		if r != nil {
			wg.Go(func() {
				defer p.release(r)
				out[i] = r.publish(ctx, ev)
			})
		}
	}
	wg.Wait()
	return out
}

// Authenticate answers relay's current NIP-42 challenge with Auth, once per
// connection, waiting up to PublishTimeout for the connection.
func (p *SharedPool) Authenticate(ctx context.Context, relay string) error {
	if p.cfg.Auth == nil {
		return errors.New("client: pool has no Auth signer")
	}
	a, err := relayAddrOf(relay)
	if err != nil {
		return err
	}
	r, err := p.acquire(a)
	if err != nil {
		return err
	}
	defer p.release(r)
	ctx, cancel := context.WithTimeout(ctx, p.cfg.PublishTimeout)
	defer cancel()
	return r.authenticate(ctx)
}

// Health returns every relay the pool knows, sorted by URL.
func (p *SharedPool) Health() []RelayHealth {
	p.mu.Lock()
	rs := make([]*poolRelay, 0, len(p.relays))
	for _, r := range p.relays {
		rs = append(rs, r)
	}
	p.mu.Unlock()
	out := make([]RelayHealth, 0, len(rs))
	for _, r := range rs {
		r.mu.Lock()
		out = append(out, r.health)
		r.mu.Unlock()
	}
	slices.SortFunc(out, func(a, b RelayHealth) int { return strings.Compare(a.URL, b.URL) })
	return out
}

// errAuthLimit is a relay that keeps asking for authentication.
var errAuthLimit = errors.New("too many authentication requests from the relay")

const (
	authBurst = 10              // AUTH events a relay gets signed at once
	authEvery = 5 * time.Second // and one more this often
)

// authLimiter bounds the AUTH events a relay can make the signer sign, by
// repeating its challenge or by dropping the connection.
type authLimiter struct {
	mu    sync.Mutex
	used  int
	since time.Time // when used was last brought down
}

func (l *authLimiter) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if n := int(now.Sub(l.since) / authEvery); n > 0 {
		l.used = max(l.used-n, 0)
		l.since = now
	}
	if l.used >= authBurst {
		return false
	}
	l.used++
	return true
}

// okAnswer is a relay's OK, or the end of the connection it was awaited on.
type okAnswer struct {
	ok     bool
	reason string
	lost   bool
	// written: the packet was handed to the connection, so a lost answer
	// says nothing about whether the relay got it.
	written bool
}

// poolRelay is one relay's connection and the state riding on it.
type poolRelay struct {
	p   *SharedPool
	key string // the URL dialed (relayAddr)
	url string // the normalized URL, for callers and logs
	// ctx ends with the pool, or when the relay is evicted (its cause
	// ErrRelayEvicted).
	ctx    context.Context
	cancel context.CancelCauseFunc

	// Guarded by p.mu: the uses in progress (acquire to release, a
	// subscription from open to Close) and when the last one began or
	// ended.
	refs    int
	lastUse time.Time

	authSem   chan struct{} // one authentication at a time
	authLimit authLimiter   // bounds the AUTH events signed

	mu        sync.Mutex
	conn      *Connection // nil while disconnected
	gen       uint64      // connection number
	ready     bool        // conn carries the open subscriptions' REQs
	upCh      chan struct{}
	challenge string
	authed    bool
	eager     bool                       // an AuthOnChallenge answer is running
	settled   bool                       // this connection answered something: an EOSE or an OK
	waiters   map[string][]chan okAnswer // by event id (EVENT and AUTH)
	subs      map[string]*Subscription   // by subscription id
	health    RelayHealth
}

func (r *poolRelay) dialConfig() *ConnectionConfig {
	var cfg ConnectionConfig
	if base := r.p.cfg.Connection; base != nil {
		cfg = *base
	}
	cfg.skipLargeEvents = true
	cfg.Signer, cfg.SigningKeyHex = nil, ""
	cfg.HandshakeTimeout = r.p.cfg.DialTimeout
	cfg.RelayMaxMessageLength = 0
	if f := r.p.cfg.RelayMaxMessageLength; f != nil {
		cfg.RelayMaxMessageLength = f(r.url)
	}
	if f := r.p.cfg.DialControl; f != nil {
		relay := r.url
		cfg.Dial = withControl(cfg.Dial, func(network, address string, c syscall.RawConn) error {
			return f(relay, network, address, c)
		})
	}
	return &cfg
}

// delay is the wait before the next attempt after failures in a row.
func (r *poolRelay) delay(failures int) time.Duration {
	cfg := &r.p.cfg
	d := cfg.ReconnectBase
	for i := 1; i < failures && d < cfg.ReconnectMax; i++ {
		d *= 2
	}
	d = min(d, cfg.ReconnectMax)
	return d/2 + time.Duration(cfg.Jitter()*float64(d/2))
}

// stableConnection is how long a connection lasts to count as a good one,
// whatever the relay answered on it.
const stableConnection = time.Minute

// run keeps the relay connected until ctx ends: the pool closes or the
// relay is evicted. A connection that ended early without the relay having
// answered anything counts towards the backoff as a failed attempt does, so a
// relay that accepts and drops at once is not dialed every second.
func (r *poolRelay) run(ctx context.Context) {
	u, err := url.Parse(r.key)
	if err != nil { // a normalized URL always parses
		return
	}
	failures, barren := 0, 0
	for ctx.Err() == nil {
		conn, err := NewConnection(ctx, u, r.dialConfig())
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			failures++
			r.down(r.withoutQuery(err), failures)
			if !sleepCtx(ctx, r.delay(failures+barren)) {
				return
			}
			continue
		}
		failures = 0
		start := time.Now()
		r.up(conn)
		err = r.read(ctx, conn)
		conn.Close()
		r.mu.Lock()
		settled := r.settled
		r.mu.Unlock()
		if settled || time.Since(start) >= stableConnection {
			barren = 0
		}
		barren++
		r.down(err, 0)
		if !sleepCtx(ctx, r.delay(barren)) {
			return
		}
	}
}

// withoutQuery names the relay in a failed attempt's error by its
// normalized URL: the query dialed may hold a credential.
func (r *poolRelay) withoutQuery(err error) error {
	var ce *ConnectionError
	if r.key == r.url || !errors.As(err, &ce) {
		return err
	}
	u, perr := url.Parse(r.url)
	if perr != nil {
		return err
	}
	return NewConnectionError(u, ce.Message, ce.Origin)
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// up installs a new connection and sends the open subscriptions on it,
// then lets publications through: a relay reads one connection's messages
// in order, so an event published after a subscription opened reaches the
// relay after its REQ.
func (r *poolRelay) up(conn *Connection) {
	r.mu.Lock()
	r.conn = conn
	r.gen++
	gen := r.gen
	r.challenge, r.authed, r.settled = "", false, false
	r.health.Connected = true
	r.health.Since = r.p.cfg.Now()
	r.health.Failures = 0
	r.health.LastError = ""
	r.health.Challenged, r.health.Authenticated = false, false
	subs := make([]*Subscription, 0, len(r.subs))
	for _, s := range r.subs {
		subs = append(subs, s)
	}
	r.mu.Unlock()
	for _, s := range subs {
		s.connected(r.key)
		r.req(s)
	}
	r.mu.Lock()
	if r.gen == gen && r.conn != nil {
		r.ready = true
		close(r.upCh)
	}
	r.mu.Unlock()
	r.p.cfg.Logf("relay %s: connected", r.url)
	if f := r.p.cfg.OnConnect; f != nil {
		f(r.url)
	}
}

// down records a failed attempt (failures > 0) or the end of a connection,
// and fails what waited on it.
func (r *poolRelay) down(err error, failures int) {
	msg := "connection closed"
	if err != nil {
		msg = err.Error()
	}
	r.mu.Lock()
	if r.conn != nil {
		r.conn = nil
		if !r.ready {
			close(r.upCh) // wake the waiters: they wait again on the new channel
		}
		r.ready = false
		r.upCh = make(chan struct{})
	}
	r.challenge, r.authed = "", false
	r.health.Connected = false
	r.health.Challenged, r.health.Authenticated = false, false
	r.health.Since = r.p.cfg.Now()
	r.health.Failures = failures
	r.health.LastError = msg
	waiters := r.waiters
	r.waiters = map[string][]chan okAnswer{}
	subs := make([]*Subscription, 0, len(r.subs))
	for _, s := range r.subs {
		subs = append(subs, s)
	}
	r.mu.Unlock()
	for _, chs := range waiters {
		for _, ch := range chs {
			ch <- okAnswer{reason: "connection lost: " + msg, lost: true}
		}
	}
	end := FetchResult{Outcome: FetchUnreachable, Reason: "connection lost: " + msg}
	if failures > 0 {
		end.Reason = "not connected: " + msg
	}
	for _, s := range subs {
		s.relayEnd(r, end)
	}
	r.p.cfg.Logf("relay %s: disconnected: %s (failures %d)", r.url, msg, failures)
	if f := r.p.cfg.OnDisconnect; f != nil {
		f(r.url, err, failures)
	}
}

// read handles the relay's messages, in order, until the connection ends.
func (r *poolRelay) read(ctx context.Context, conn *Connection) error {
	for {
		select {
		case msg := <-conn.Read():
			r.handle(ctx, msg)
		case err := <-conn.Errors():
			if errors.Is(err, ErrConnectionClosed) || !wire.IsPacketError(err) {
				// Messages read before the connection failed still count:
				// an ephemeral answer among them never comes again.
				conn.drain(func(msg wire.SubscriptionResponse) { r.handle(ctx, msg) })
				return err
			}
			r.p.cfg.Logf("relay %s: %v", r.url, err)
		case <-conn.Closed():
			conn.drain(func(msg wire.SubscriptionResponse) { r.handle(ctx, msg) })
			return nil
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

func (r *poolRelay) handle(ctx context.Context, msg wire.SubscriptionResponse) {
	switch m := msg.(type) {
	case *wire.OkSubscriptionResponse:
		r.markSettled()
		r.answer(m.EventID, okAnswer{ok: m.Accepted, reason: m.Message})
	case *wire.AuthChallengeResponse:
		r.mu.Lock()
		r.challenge, r.authed = m.Challenge, false
		r.health.Challenged, r.health.Authenticated = true, false
		start := r.p.cfg.AuthOnChallenge && r.p.cfg.Auth != nil && !r.eager
		r.eager = r.eager || start
		r.mu.Unlock()
		if start {
			r.p.wg.Go(r.answerChallenges)
		}
	case *wire.EventSubscriptionResponse:
		r.event(ctx, m)
	case *skippedEvent:
		r.mu.Lock()
		r.health.Invalid++
		s := r.subs[m.subID]
		r.mu.Unlock()
		if s != nil {
			s.skipped(r.key)
		}
		r.p.cfg.Logf("relay %s: skipped an event over the read limit", r.url)
	case *wire.EOSESubscriptionResponse:
		r.markSettled()
		if s := r.sub(m.SubscriptionID); s != nil {
			s.storedDone(r.key)
			s.relayEnd(r, FetchResult{Outcome: FetchEOSE})
		}
	case *wire.ClosedSubscriptionResponse:
		r.closed(m)
	case *wire.NoticeSubscriptionResponse:
		r.p.cfg.Logf("relay %s: notice: %s", r.url, m.Message)
	}
}

// markSettled records that the relay answered on this connection.
func (r *poolRelay) markSettled() {
	r.mu.Lock()
	r.settled = true
	r.mu.Unlock()
}

// answerChallenges authenticates until the relay's latest challenge is
// answered or an attempt fails: one goroutine however many challenges come.
func (r *poolRelay) answerChallenges() {
	for {
		r.mu.Lock()
		challenge := r.challenge
		if challenge == "" || r.authed {
			r.eager = false
			r.mu.Unlock()
			return
		}
		r.mu.Unlock()
		ctx, cancel := context.WithTimeout(r.ctx, r.p.cfg.PublishTimeout)
		err := r.authenticate(ctx)
		cancel()
		if err == nil {
			continue
		}
		r.p.cfg.Logf("relay %s: authentication failed: %v", r.url, err)
		r.mu.Lock()
		if r.challenge == challenge || errors.Is(err, errAuthLimit) || r.ctx.Err() != nil {
			r.eager = false
			r.mu.Unlock()
			return
		}
		r.mu.Unlock()
	}
}

func (r *poolRelay) sub(id string) *Subscription {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.subs[id]
}

// accept runs AcceptRaw on m when it is set, else Accept.
func (p *SharedPool) accept(m *wire.EventSubscriptionResponse) error {
	if p.cfg.AcceptRaw != nil {
		return p.cfg.AcceptRaw(m.Raw, m.Event)
	}
	return p.cfg.Accept(m.Event)
}

func (r *poolRelay) event(ctx context.Context, m *wire.EventSubscriptionResponse) {
	s := r.sub(m.SubscriptionID)
	if s == nil || m.Event == nil {
		return
	}
	if !s.matches(m.Event) || r.p.accept(m) != nil {
		r.mu.Lock()
		r.health.Invalid++
		r.mu.Unlock()
		return
	}
	if s.deliver(ctx, r, m.Event, m.Raw) {
		r.mu.Lock()
		r.health.Received++
		r.mu.Unlock()
	}
}

// closed handles a relay ending a subscription: when it asks for
// authentication and the pool can give it, the subscription is sent again
// once authenticated (once per connection); otherwise it stays closed on
// this relay until the next connection.
func (r *poolRelay) closed(m *wire.ClosedSubscriptionResponse) {
	s := r.sub(m.SubscriptionID)
	if s == nil {
		return
	}
	gated := strings.HasPrefix(m.Message, authRequiredClosePrefix)
	if gated && r.p.cfg.Auth != nil && s.authRetry(r.key) {
		r.p.wg.Go(func() {
			ctx, cancel := context.WithTimeout(r.ctx, r.p.cfg.PublishTimeout)
			defer cancel()
			if err := r.authenticate(ctx); err != nil {
				r.p.cfg.Logf("relay %s: authentication for a subscription failed: %v", r.url, err)
				s.relayEnd(r, FetchResult{Outcome: FetchAuthFailed, Reason: err.Error()})
				return
			}
			r.req(s)
		})
		return
	}
	r.p.cfg.Logf("relay %s: subscription closed: %s", r.url, m.Message)
	end := FetchResult{Outcome: FetchClosed, Reason: m.Message}
	switch {
	case gated && r.p.cfg.Auth == nil:
		end.Outcome = FetchAuthRequired
	case gated: // authenticated on this connection, and still refused
		end.Outcome = FetchAuthFailed
	}
	s.relayEnd(r, end)
}

// answer hands an OK to whoever waits for it.
func (r *poolRelay) answer(id string, a okAnswer) {
	r.mu.Lock()
	chs := r.waiters[id]
	delete(r.waiters, id)
	r.mu.Unlock()
	for _, ch := range chs {
		ch <- a
	}
}

// waitUp returns the current connection, waiting for one until ctx ends.
func (r *poolRelay) waitUp(ctx context.Context) (*Connection, uint64, error) {
	for {
		r.mu.Lock()
		conn, gen, ch, last, ready := r.conn, r.gen, r.upCh, r.health.LastError, r.ready
		r.mu.Unlock()
		if ready {
			return conn, gen, nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			if last == "" {
				last = "not connected yet"
			}
			return nil, 0, fmt.Errorf("not connected: %s", last)
		case <-r.ctx.Done():
			return nil, 0, r.endErr()
		}
	}
}

// write queues pkt on conn, unless the connection or ctx ends first.
func (r *poolRelay) write(ctx context.Context, conn *Connection, pkt any) error {
	select {
	case conn.Outgoing() <- pkt:
		return nil
	case <-conn.Closed():
		return ErrConnectionClosed
	case <-ctx.Done():
		return ctx.Err()
	case <-r.ctx.Done():
		return r.endErr()
	}
}

// endErr is why r.ctx ended: the pool closed, or the relay was evicted.
func (r *poolRelay) endErr() error {
	if r.p.ctx.Err() != nil {
		return ErrPoolClosed
	}
	return ErrRelayEvicted
}

// send writes pkt on conn and waits for the OK of id; the waiter is
// registered before the write, so no answer is missed.
func (r *poolRelay) send(ctx context.Context, conn *Connection, gen uint64, id string, pkt any) okAnswer {
	ch := make(chan okAnswer, 1)
	r.mu.Lock()
	if r.gen != gen || r.conn == nil {
		r.mu.Unlock()
		return okAnswer{reason: "connection lost", lost: true}
	}
	r.waiters[id] = append(r.waiters[id], ch)
	r.mu.Unlock()
	if err := r.write(ctx, conn, pkt); err != nil {
		r.unwait(id, ch)
		return okAnswer{reason: err.Error(), lost: true}
	}
	select {
	case a := <-ch:
		a.written = true
		return a
	case <-ctx.Done():
		r.unwait(id, ch)
		return okAnswer{reason: "no answer: " + ctx.Err().Error(), lost: true, written: true}
	}
}

func (r *poolRelay) unwait(id string, ch chan okAnswer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	chs := slices.DeleteFunc(r.waiters[id], func(c chan okAnswer) bool { return c == ch })
	if len(chs) == 0 {
		delete(r.waiters, id)
	} else {
		r.waiters[id] = chs
	}
}

// publish sends ev and classifies the answer; a relay that requires
// authentication gets it (when the pool has a signer) and the event again.
func (r *poolRelay) publish(ctx context.Context, ev *nip01.Event) PublishResult {
	ctx, cancel := context.WithTimeout(ctx, r.p.cfg.PublishTimeout)
	defer cancel()
	res := r.publishOnce(ctx, ev)
	if res.Outcome == Failed && strings.HasPrefix(res.Reason, authRequiredClosePrefix) && r.p.cfg.Auth != nil {
		if err := r.authenticate(ctx); err != nil {
			res.Reason += "; authentication failed: " + err.Error()
		} else {
			res = r.publishOnce(ctx, ev)
		}
	}
	r.mu.Lock()
	switch res.Outcome {
	case Published, Duplicate:
		r.health.Published++
	case Refused:
		r.health.Refused++
	case Failed:
		r.health.Failed++
	}
	if res.RTT > 0 {
		r.health.RTT = res.RTT
	}
	r.mu.Unlock()
	return res
}

func (r *poolRelay) publishOnce(ctx context.Context, ev *nip01.Event) PublishResult {
	res := PublishResult{Relay: r.url, Outcome: Failed}
	conn, gen, err := r.waitUp(ctx)
	if err != nil {
		res.Reason = err.Error()
		return res
	}
	start := time.Now()
	a := r.send(ctx, conn, gen, ev.ID, wire.NewEventPacket(ev))
	if !a.lost {
		res.RTT = max(time.Since(start), time.Nanosecond)
	}
	res.Outcome, res.Reason = classifyOK(a), a.reason
	res.MaybeSent = res.Outcome == Failed && a.written && !dropped(a)
	return res
}

// dropped reports an OK false that says the relay did not take the event:
// one it is asked to send again later. Any other failure ("error:", no known
// prefix) may come after the relay forwarded it.
func dropped(a okAnswer) bool {
	return !a.lost && (strings.HasPrefix(a.reason, authRequiredClosePrefix) || strings.HasPrefix(a.reason, "rate-limited:"))
}

// classifyOK maps a relay's answer to an outcome by its NIP-01 OK prefix.
func classifyOK(a okAnswer) PublishOutcome {
	switch {
	case a.lost:
		return Failed
	case strings.HasPrefix(a.reason, "duplicate:"):
		return Duplicate
	case a.ok:
		return Published
	}
	prefix, _, _ := strings.Cut(a.reason, ":")
	switch prefix {
	case "invalid", "blocked", "pow", "restricted", "mute":
		return Refused
	default: // auth-required, rate-limited, error, or no known prefix
		return Failed
	}
}

// authenticate answers the relay's current challenge with the pool's
// signer, once per connection.
func (r *poolRelay) authenticate(ctx context.Context) error {
	if r.p.cfg.Auth == nil {
		return errors.New("no Auth signer")
	}
	select {
	case r.authSem <- struct{}{}:
		defer func() { <-r.authSem }()
	case <-ctx.Done():
		return ctx.Err()
	}
	conn, gen, err := r.waitUp(ctx)
	if err != nil {
		return err
	}
	r.mu.Lock()
	authed, challenge := r.authed && r.gen == gen, r.challenge
	r.mu.Unlock()
	if authed {
		return nil
	}
	if challenge == "" {
		return errors.New("the relay sent no challenge")
	}
	if !r.authLimit.allow() {
		return errAuthLimit
	}
	ev, err := nip42.SignAuthEvent(ctx, r.p.cfg.Auth, challenge, r.url, r.p.cfg.Now())
	if err != nil {
		return err
	}
	a := r.send(ctx, conn, gen, ev.ID, &wire.AuthPacket{Event: ev})
	if !a.ok {
		return fmt.Errorf("refused: %s", a.reason)
	}
	r.mu.Lock()
	if r.gen == gen && r.challenge == challenge { // a newer challenge asks again
		r.authed = true
		r.health.Authenticated = true
	}
	r.mu.Unlock()
	return nil
}

// addSub registers s and sends it if connected. A subscription already
// closed is not registered: Close closes done before it removes s from its
// relays, so whichever runs second sees the other.
func (r *poolRelay) addSub(s *Subscription) {
	r.mu.Lock()
	select {
	case <-s.done:
		r.mu.Unlock()
		return
	default:
	}
	r.subs[s.id] = s
	// A relay waiting out its backoff will not answer soon: it does not
	// hold Ready back.
	down := r.conn == nil && r.health.Failures > 0
	last := r.health.LastError
	r.mu.Unlock()
	if down {
		s.relayEnd(r, FetchResult{Outcome: FetchUnreachable, Reason: "not connected: " + last})
	}
	r.req(s)
}

// req sends s's REQ, resuming from where this relay left s, on the current
// connection.
func (r *poolRelay) req(s *Subscription) {
	r.mu.Lock()
	conn, live := r.conn, r.subs[s.id] == s
	r.mu.Unlock()
	if conn == nil || !live {
		return
	}
	if err := r.write(r.ctx, conn, wire.NewRequestPacket(s.id, s.resumeFilters(r.key))); err != nil {
		r.p.cfg.Logf("relay %s: subscription not sent (%v); it is sent again on reconnection", r.url, err)
	}
}

// removeSub forgets s and closes it on the relay.
func (r *poolRelay) removeSub(s *Subscription) {
	r.mu.Lock()
	delete(r.subs, s.id)
	conn := r.conn
	r.mu.Unlock()
	if conn == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.ctx, r.p.cfg.PublishTimeout)
	defer cancel()
	_ = r.write(ctx, conn, wire.NewClosePacket(s.id))
}

// Subscription is a running subscription over several relays. Its events
// come on one channel: each relay's in the order the relay sent them, each
// event once by id however many relays and reconnections bring it.
type Subscription struct {
	p      *SharedPool
	id     string
	req    SubscribeRequest
	relays []*poolRelay
	out    chan RelayEvent
	done   chan struct{}
	once   sync.Once

	sendMu sync.RWMutex // senders hold it for reading; Close for writing

	// hold keeps the events that come while Subscribe waits (WaitReady),
	// before anybody reads out. sendMu, held for writing, ends holding.
	holding  bool
	hold     []RelayEvent
	holdSize int
	holdFull chan struct{}
	holdOnce sync.Once

	mu        sync.Mutex
	newest    uint64                  // newest created_at delivered, at most the time it came
	points    map[string]*resumePoint // by relay key
	seen      map[string]seenEvent
	seenN     uint64                   // events remembered so far
	pruneAt   int                      // the size of seen that prunes it next
	authTried map[string]bool          // relays already asked to authenticate, this connection
	pending   map[string]bool          // relays not done with their stored events yet
	ends      map[string]FetchResult   // how each relay that is no longer pending got there
	ended     map[string]chan struct{} // closed when the relay stops pending
	tooLarge  map[string]int           // events skipped for their size, by relay
	asked     map[string]bool          // relays a fetch sent the query to, connected
	allDone   chan struct{}            // closed when pending empties: Ready
}

// resumePoint is how far one relay has served a subscription.
type resumePoint struct {
	// at is the newest event the relay sent, or passed as a repeat, by
	// the end of its stored events; zero when it never got to that end. All
	// it holds up to there, back-dated events aside, has come.
	at uint64
	// high is the newest it sent for the current REQ before its EOSE. Relays
	// send stored events newest first, so it says nothing about older ones.
	high   uint64
	synced bool // the current REQ is past its EOSE
}

type seenEvent struct {
	at uint64 // created_at
	n  uint64 // order of arrival
}

const (
	// seenPrune is the number of remembered ids above which the old ones
	// go, seenRecent how many of the latest to arrive stay however old they
	// are dated, and seenMax how many are remembered at most.
	seenPrune  = 1 << 14
	seenRecent = 1 << 12
	seenMax    = 1 << 18

	// holdEvents and holdBytes bound what WaitReady holds.
	holdEvents = 1 << 16
	holdBytes  = 64 << 20

	// lateRelayWait is how long Subscription.Publish waits for a relay to
	// register the subscription before it sends the event there anyway.
	lateRelayWait = 3 * time.Second
	// otherRelayWait is how long WaitAnyReady waits for the other relays
	// once one has registered the subscription.
	otherRelayWait = time.Second
)

// Subscribe opens a subscription on every relay of req.Relays. It lasts
// across disconnections until ctx ends or Close.
func (p *SharedPool) Subscribe(ctx context.Context, req SubscribeRequest) (*Subscription, error) {
	s, err := p.open(req)
	if err != nil {
		return nil, err
	}
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, s.Close)
		go func() {
			<-s.done
			stop()
		}()
	}
	for _, r := range s.relays {
		r.addSub(s)
	}
	if req.WaitReady {
		defer s.release()
		select {
		case <-s.allDone:
		case <-s.holdFull:
		case <-ctx.Done():
			s.Close()
			return nil, ctx.Err()
		case <-p.ctx.Done():
			s.Close()
			return nil, ErrPoolClosed
		}
	}
	return s, nil
}

func (p *SharedPool) open(req SubscribeRequest) (*Subscription, error) {
	if len(req.Filters) == 0 {
		return nil, errors.New("client: a subscription needs a filter")
	}
	addrs, bad := relayAddrs(req.Relays)
	if len(bad) > 0 {
		return nil, fmt.Errorf("client: not relay URLs: %q", bad)
	}
	if len(addrs) == 0 {
		return nil, errors.New("client: no relay to subscribe on")
	}
	req.Filters = slices.Clone(req.Filters)
	s := &Subscription{
		p: p, id: "nmilat:" + strconv.FormatUint(p.subSeq.Add(1), 10), req: req,
		out: make(chan RelayEvent, p.cfg.SubscriptionBuffer), done: make(chan struct{}),
		holding: req.WaitReady, holdFull: make(chan struct{}),
		points: map[string]*resumePoint{}, seen: map[string]seenEvent{}, pruneAt: seenPrune, authTried: map[string]bool{},
		pending: map[string]bool{}, ends: map[string]FetchResult{}, ended: map[string]chan struct{}{}, tooLarge: map[string]int{},
		allDone: make(chan struct{}),
	}
	fail := func(err error) (*Subscription, error) {
		for _, r := range s.relays {
			p.release(r)
		}
		return nil, err
	}
	for _, a := range addrs {
		r, err := p.acquire(a)
		if err != nil {
			return fail(err)
		}
		s.relays = append(s.relays, r)
		s.pending[a.key] = true
		s.ended[a.key] = make(chan struct{})
		s.points[a.key] = &resumePoint{}
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return fail(ErrPoolClosed)
	}
	p.subs[s] = struct{}{}
	p.mu.Unlock()
	return s, nil
}

// ID is the subscription id sent to the relays.
func (s *Subscription) ID() string { return s.id }

// Events yields the events; it is closed once the subscription ended.
func (s *Subscription) Events() <-chan RelayEvent { return s.out }

// Ready is closed once every relay of the subscription has registered it
// (sent EOSE), refused it, or is down: from then on an event a connected
// relay accepts reaches it. A relay registers a REQ some time after it
// arrives, so an ephemeral event (a NIP-46 or NIP-47 answer, never
// stored) published before Ready may be missed. It stays closed after a
// reconnection, where the pool sends the REQ again before anything else.
func (s *Subscription) Ready() <-chan struct{} { return s.allDone }

// WaitAnyReady waits until the subscription is Ready, or, for a relay that
// never says it registered it, until a second after the first relay did (a
// quarter of the time ctx has left when that is less). It returns ctx's
// error if no relay got there before ctx ended, and ErrPoolClosed if the
// subscription ended.
func (s *Subscription) WaitAnyReady(ctx context.Context) error {
	first := make(chan struct{}, len(s.relays))
	stop := make(chan struct{})
	defer close(stop)
	for _, r := range s.relays {
		go func() {
			select {
			case <-s.ended[r.key]:
				s.mu.Lock()
				ok := s.ends[r.key].registered()
				s.mu.Unlock()
				if ok {
					first <- struct{}{}
				}
			case <-stop:
			}
		}()
	}
	var late <-chan time.Time
	for {
		select {
		case <-s.allDone:
			return nil
		case <-first:
			if late == nil {
				t := time.NewTimer(shareOf(ctx, otherRelayWait))
				defer t.Stop()
				late = t.C
			}
		case <-late:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-s.done:
			if err := ctx.Err(); err != nil {
				return err
			}
			return ErrPoolClosed
		}
	}
}

// shareOf is d, or a quarter of the time ctx has left when that is less.
func shareOf(ctx context.Context, d time.Duration) time.Duration {
	if end, ok := ctx.Deadline(); ok {
		d = min(d, time.Until(end)/4)
	}
	return d
}

// Publish publishes ev, a request whose ephemeral answers the subscription
// is to catch, on each of the subscription's relays as soon as that relay
// has registered the subscription, refused it or is down, so one slow relay
// does not hold the others. A relay that says nothing gets ev after 3
// seconds (a quarter of the time ctx has left when that is less). Results
// are as SharedPool.Publish gives them; a relay ctx ended before is Failed
// and not MaybeSent.
func (s *Subscription) Publish(ctx context.Context, ev *nip01.Event) []PublishResult {
	out := make([]PublishResult, len(s.relays))
	wait := shareOf(ctx, lateRelayWait)
	var wg sync.WaitGroup
	for i, r := range s.relays {
		wg.Go(func() {
			t := time.NewTimer(wait)
			defer t.Stop()
			select {
			case <-s.ended[r.key]:
			case <-t.C:
			case <-ctx.Done():
			case <-s.done:
			}
			reason := ""
			select {
			case <-s.done:
				reason = "subscription closed"
			default:
			}
			if err := ctx.Err(); err != nil {
				reason = err.Error()
			}
			if reason != "" {
				out[i] = PublishResult{Relay: r.url, Outcome: Failed, Reason: "not sent: " + reason}
				return
			}
			out[i] = r.publish(ctx, ev)
		})
	}
	wg.Wait()
	return out
}

// Done is closed when the subscription ends.
func (s *Subscription) Done() <-chan struct{} { return s.done }

// Since is where a new subscription takes over from this one, such as
// after a restart: the newest created_at delivered (an event dated in the
// future counts as dated when it came) less the overlap, never before the
// request's own since (the lowest of its filters'). It is one point for all
// relays: a relay that was behind the others, or down, may hold older
// events the new subscription does not ask for, unless Overlap covers it.
func (s *Subscription) Since() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.less(s.newest, s.baseSince())
}

func (s *Subscription) baseSince() uint64 {
	var base uint64
	for i, f := range s.req.Filters {
		if i == 0 || f.Since < base {
			base = f.Since
		}
	}
	return base
}

// less is the point at less the overlap, never before base.
func (s *Subscription) less(at, base uint64) uint64 {
	overlap := uint64(s.req.Overlap / time.Second)
	if at <= overlap {
		return base
	}
	return max(at-overlap, base)
}

// resumeFilters are the filters of a REQ to the relay with that key: each
// from the later of its own since and where the relay left off. Another
// relay's progress does not count: it says nothing about what this one
// holds.
func (s *Subscription) resumeFilters(relay string) *nip01.SubscriptionFilterGroup {
	s.mu.Lock()
	pt := s.points[relay]
	resume := s.less(pt.at, 0)
	pt.high, pt.synced = 0, false
	s.mu.Unlock()
	g := nip01.NewSubscriptionFilterGroup()
	for _, f := range s.req.Filters {
		c := f
		if !ephemeralOnly(f.Kinds) {
			c.Since = max(c.Since, resume)
		}
		g.Add(&c)
	}
	return g
}

// ephemeralOnly reports a filter for ephemeral kinds alone. Nothing is
// stored for it, so resuming it gains nothing and could only hide a live
// event dated by a clock behind.
func ephemeralOnly(kinds []int) bool {
	return len(kinds) > 0 && !slices.ContainsFunc(kinds, func(k int) bool { return k < 20000 || k >= 30000 })
}

// storedDone records a relay's EOSE.
func (s *Subscription) storedDone(relay string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pt := s.points[relay]
	pt.synced, pt.at = true, max(pt.at, pt.high)
}

// skipped records an event the relay sent over the read limit.
func (s *Subscription) skipped(relay string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tooLarge[relay]++
}

// matches reports whether ev fits one of the filters, its time bounds
// aside: a resumed REQ starts before the filters' own since.
func (s *Subscription) matches(ev *nip01.Event) bool {
	for i := range s.req.Filters {
		if s.req.Filters[i].MatchIgnoringTimestamps(ev) {
			return true
		}
	}
	return false
}

// deliver hands an event over once; it reports whether it was new. It
// waits while the buffer is full.
func (s *Subscription) deliver(ctx context.Context, r *poolRelay, ev *nip01.Event, raw json.RawMessage) bool {
	// Anybody can date an event in the future: it must not move the resume
	// point past the honest ones that follow.
	at := min(ev.CreatedAt, uint64(max(s.p.cfg.Now().Unix(), 0)))
	s.mu.Lock()
	if pt := s.points[r.key]; pt.synced {
		pt.at = max(pt.at, at)
	} else {
		pt.high = max(pt.high, at)
	}
	if _, dup := s.seen[ev.ID]; dup {
		s.mu.Unlock()
		return false
	}
	s.seenN++
	s.seen[ev.ID] = seenEvent{at: ev.CreatedAt, n: s.seenN}
	s.newest = max(s.newest, at)
	if len(s.seen) > s.pruneAt {
		s.prune()
	}
	s.mu.Unlock()

	s.sendMu.RLock()
	defer s.sendMu.RUnlock()
	select {
	case <-s.done:
		return false
	default:
	}
	re := RelayEvent{Relay: r.url, Event: ev, Raw: raw}
	if s.holding {
		s.mu.Lock()
		s.hold = append(s.hold, re)
		before := s.holdSize
		s.holdSize += len(raw) + len(ev.Content) + 512
		full := len(s.hold) == holdEvents || (before < holdBytes && s.holdSize >= holdBytes)
		s.mu.Unlock()
		if full {
			s.holdOnce.Do(func() { close(s.holdFull) })
		}
		return true
	}
	select {
	case s.out <- re:
		return true
	case <-s.done:
	case <-ctx.Done():
	}
	return false
}

// release ends WaitReady's hold: the events held go to the channel, which
// is made large enough for them, before any that follows.
func (s *Subscription) release() {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	s.holding = false
	select {
	case <-s.done: // Close closes, or closed, the channel there is
		return
	default:
	}
	if len(s.hold) > cap(s.out) {
		s.out = make(chan RelayEvent, len(s.hold))
	}
	for _, re := range s.hold {
		s.out <- re
	}
	s.hold = nil
}

// prune forgets the ids that cannot come back from a relay that honours
// since: those older than where every relay would be asked to resume. The
// latest to arrive stay, since another relay may still send them, and past
// seenMax the first to arrive go, whatever their date. The next prune waits
// for the map to double, so its cost is spread over the events.
func (s *Subscription) prune() {
	from := ^uint64(0)
	for _, pt := range s.points {
		from = min(from, s.less(pt.at, 0))
	}
	for id, e := range s.seen {
		if e.at < from && e.n+seenRecent <= s.seenN {
			delete(s.seen, id)
		}
	}
	if len(s.seen) >= seenMax {
		for id, e := range s.seen {
			if e.n+seenMax/2 <= s.seenN {
				delete(s.seen, id)
			}
		}
	}
	s.pruneAt = min(max(seenPrune, 2*len(s.seen)), seenMax)
}

// authRetry reports whether relay may be asked to authenticate for s now:
// once per connection.
func (s *Subscription) authRetry(relay string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.authTried[relay] {
		return false
	}
	s.authTried[relay] = true
	return true
}

// connected starts a relay's new connection: it may be asked to
// authenticate once more, and sends its stored events again.
func (s *Subscription) connected(relay string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.authTried, relay)
	delete(s.tooLarge, relay)
}

// relayEnd records that a relay finished its stored events, refused the
// subscription or disconnected, and how: the first end counts.
func (s *Subscription) relayEnd(r *poolRelay, end FetchResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.pending[r.key] {
		return
	}
	end.Relay = r.url
	if n := s.tooLarge[r.key]; n > 0 && end.Outcome == FetchEOSE {
		end.Outcome, end.Reason = FetchTooLarge, fmt.Sprintf("%d events over the read limit were skipped", n)
	}
	delete(s.pending, r.key)
	s.ends[r.key] = end
	close(s.ended[r.key])
	if len(s.pending) == 0 {
		close(s.allDone)
	}
}

// Close ends the subscription on every relay and closes Events.
func (s *Subscription) Close() {
	s.once.Do(func() {
		close(s.done)
		for _, r := range s.relays {
			r.removeSub(s)
			s.p.release(r)
		}
		s.sendMu.Lock()
		close(s.out)
		s.sendMu.Unlock()
		s.p.mu.Lock()
		delete(s.p.subs, s)
		s.p.mu.Unlock()
	})
}

// Fetch returns the stored events matching filters on relays: each relay
// is asked once and is done at its end of stored events (EOSE), its
// refusal, its failure, PublishTimeout without a connection, or when ctx
// ends. Events come checked and deduplicated by id.
//
// Fetch does not say which relays answered: no events may mean that none
// was announced or that no relay answered. FetchWithReport does.
func (p *SharedPool) Fetch(ctx context.Context, relays []string, filters ...nip01.SubscriptionFilter) ([]RelayEvent, error) {
	rep, err := p.FetchWithReport(ctx, relays, filters...)
	if err != nil {
		return nil, err
	}
	return rep.Events, nil
}

// FetchOutcome is how a relay ended its part of a fetch.
type FetchOutcome uint8

const (
	// FetchEOSE: the relay sent all its stored events (EOSE). It is the
	// only complete outcome.
	FetchEOSE FetchOutcome = iota + 1
	// FetchClosed: the relay refused the query (CLOSED); Reason is its
	// message.
	FetchClosed
	// FetchAuthRequired: the relay asked for NIP-42 authentication
	// ("auth-required:") and the pool has no Auth signer.
	FetchAuthRequired
	// FetchAuthFailed: the relay asked for authentication and the pool's
	// AUTH failed or was refused, or the relay still refused the query
	// once authenticated.
	FetchAuthFailed
	// FetchTimeout: ctx ended before the relay sent EOSE (or, when Reason
	// says so, before it connected).
	FetchTimeout
	// FetchUnreachable: no connection carried the query to its end: none
	// within PublishTimeout, the connection was lost, or the pool closed.
	FetchUnreachable
	// FetchTooLarge: the relay sent all its stored events (EOSE), and the
	// pool skipped one or more over its read limit
	// (ConnectionConfig.MaxMessageBytes): the rest are in the report.
	FetchTooLarge
)

// String names the outcome.
func (o FetchOutcome) String() string {
	switch o {
	case FetchEOSE:
		return "eose"
	case FetchClosed:
		return "closed"
	case FetchAuthRequired:
		return "auth-required"
	case FetchAuthFailed:
		return "auth-failed"
	case FetchTimeout:
		return "timeout"
	case FetchUnreachable:
		return "unreachable"
	case FetchTooLarge:
		return "too-large"
	}
	return "unknown"
}

// Complete reports whether the relay sent all its stored events.
func (o FetchOutcome) Complete() bool { return o == FetchEOSE }

// registered reports a relay that has the subscription open.
func (r FetchResult) registered() bool {
	return r.Outcome == FetchEOSE || r.Outcome == FetchTooLarge
}

// FetchResult is one relay's part of a fetch.
type FetchResult struct {
	Relay   string // normalized URL
	Outcome FetchOutcome
	// Reason is the relay's CLOSED message or the failure; empty for EOSE.
	Reason string
}

// FetchReport is what FetchWithReport found: the events, and one result per
// distinct relay in the order of first appearance.
type FetchReport struct {
	Events []RelayEvent
	Relays []FetchResult
}

// Completed is the number of relays that sent EOSE.
func (r *FetchReport) Completed() int {
	n := 0
	for _, res := range r.Relays {
		if res.Outcome.Complete() {
			n++
		}
	}
	return n
}

// Require returns nil when at least k relays completed the fetch, and a
// *FetchIncompleteError otherwise. Require(1) tells "nothing was announced"
// (no events, a relay that answered in full) from "no relay answered".
func (r *FetchReport) Require(k int) error {
	if n := r.Completed(); n < k {
		return &FetchIncompleteError{Need: k, Completed: n, Relays: slices.Clone(r.Relays)}
	}
	return nil
}

// ErrFetchIncomplete is matched by every *FetchIncompleteError.
var ErrFetchIncomplete = errors.New("client: too few relays completed the fetch")

// FetchIncompleteError is FetchReport.Require's error: fewer than Need
// relays sent EOSE. Relays says what each did.
type FetchIncompleteError struct {
	Need, Completed int
	Relays          []FetchResult
}

func (e *FetchIncompleteError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "client: %d of %d relays completed the fetch, need %d", e.Completed, len(e.Relays), e.Need)
	for i, res := range e.Relays {
		if i == 0 {
			b.WriteString(": ")
		} else {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %s", res.Relay, res.Outcome)
		if res.Reason != "" {
			fmt.Fprintf(&b, " (%s)", res.Reason)
		}
	}
	return b.String()
}

// Unwrap returns ErrFetchIncomplete.
func (e *FetchIncompleteError) Unwrap() error { return ErrFetchIncomplete }

// FetchWithReport is Fetch with each relay's outcome. Its error is only for
// a request that cannot be sent (no filter, a URL that is not a relay's,
// a closed pool); a relay that fails is in the report, and the caller
// decides how many must complete (FetchReport.Require).
func (p *SharedPool) FetchWithReport(ctx context.Context, relays []string, filters ...nip01.SubscriptionFilter) (*FetchReport, error) {
	s, err := p.open(SubscribeRequest{Relays: relays, Filters: filters})
	if err != nil {
		return nil, err
	}
	defer s.Close()
	for _, r := range s.relays {
		go func() {
			wctx, cancel := context.WithTimeout(ctx, p.cfg.PublishTimeout)
			defer cancel()
			if _, _, err := r.waitUp(wctx); err != nil {
				if ctx.Err() == nil { // else ctx's end, a timeout
					s.relayEnd(r, FetchResult{Outcome: FetchUnreachable, Reason: err.Error()})
				}
				return
			}
			s.markAsked(r.key)
			r.addSub(s)
		}()
	}
	rep := &FetchReport{}
	for {
		select {
		case ev, ok := <-s.out:
			if ok {
				rep.Events = append(rep.Events, ev)
				continue
			}
			// The pool closed, and the subscription with it.
		case <-s.allDone:
		case <-ctx.Done():
		case <-p.ctx.Done():
		}
		break
	}
	rep.Relays = s.results(ctx, p.ctx)
	s.Close()
	for ev := range s.out {
		rep.Events = append(rep.Events, ev)
	}
	return rep, nil
}

// markAsked records that relay was connected when a fetch sent it the
// query.
func (s *Subscription) markAsked(relay string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.asked == nil {
		s.asked = map[string]bool{}
	}
	s.asked[relay] = true
}

// results is each relay's end, in order; a relay still pending timed out
// (ctx ended) or is cut off by the pool closing.
func (s *Subscription) results(ctx, pool context.Context) []FetchResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]FetchResult, 0, len(s.relays))
	for _, r := range s.relays {
		if end, ok := s.ends[r.key]; ok {
			out = append(out, end)
			continue
		}
		res := FetchResult{Relay: r.url, Outcome: FetchTimeout}
		switch {
		case pool.Err() != nil && ctx.Err() == nil:
			res.Outcome, res.Reason = FetchUnreachable, ErrPoolClosed.Error()
		case s.asked[r.key]:
			res.Reason = "no EOSE before the context ended"
		default:
			res.Reason = "not connected before the context ended"
		}
		out = append(out, res)
	}
	return out
}
