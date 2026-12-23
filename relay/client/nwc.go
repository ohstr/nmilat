package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip47"
	"github.com/ohstr/nmilat/wire"
)

// WalletError is returned when a wallet service declines a NIP-47 request
// (the response's Error field is set). Method is the NIP-47 method name
// that was called (e.g. nip47.MethodPayInvoice). Use errors.As to recover
// the wallet's Code/Message instead of matching on the error string.
type WalletError struct {
	Method  string
	Code    string
	Message string
}

func (e *WalletError) Error() string {
	return fmt.Sprintf("nwc: wallet declined %s: %s: %s", e.Method, e.Code, e.Message)
}

// NWCClient is a NIP-47 (Nostr Wallet Connect) client bound to one pairing.
// It holds a single persistent WebSocket connection to the wallet's relay,
// reused across every call, and a background dispatcher that demultiplexes
// concurrent in-flight calls by subscription ID. Safe for concurrent use by
// multiple goroutines. Construct with NewNWCClient and release resources
// with Close when done.
//
// A call's error is a *WalletError when the wallet declined, matches
// ErrNotSent when the request never went out, and ErrMaybeSent when no
// answer came to one that did.
type NWCClient struct {
	conn         *Connection
	walletPubkey string
	key          keys.Sealer
	encryption   string
	connCfg      *ConnectionConfig
	dialControl  func(network, address string, c syscall.RawConn) error

	// rest are the usable hints after the one conn is on, in order; a call the
	// relays it went to leave unanswered moves on to them (waitAnswer).
	rest       []*url.URL
	answerWait time.Duration
	now        func() time.Time // nil: time.Now

	mu       sync.Mutex
	subs     map[string]*nwcSub
	notifs   map[string]chan *nip47.Notification
	closed   bool
	closeErr error
	// extra are the connections to rest dialled so far, by index.
	extra   map[int]*Connection
	extraWG sync.WaitGroup

	doneCh chan struct{}
}

func (c *NWCClient) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// NWCOption configures an NWCClient.
type NWCOption func(*NWCClient)

// WithNWCKey sets the client's connection key as a key object, in place of
// the pairing's Secret (which may then be empty): the secret stays in the
// caller's keyring and every request, response and notification is
// encrypted, signed and opened through it.
func WithNWCKey(key keys.Sealer) NWCOption { return func(c *NWCClient) { c.key = key } }

// WithNWCConnectionConfig dials every relay hint with cfg: the caller's TLS
// roots, handshake headers and dialer. Its Signer is not used.
func WithNWCConnectionConfig(cfg *ConnectionConfig) NWCOption {
	return func(c *NWCClient) { c.connCfg = cfg }
}

// WithNWCDialControl approves each address a relay hint resolves to before
// it is dialed (DialOptions.Control), so a hint naming an internal address,
// or a public name resolving to one, can be refused. It applies on top of
// WithNWCConnectionConfig, whose dialer must then be the default one.
func WithNWCDialControl(control func(network, address string, c syscall.RawConn) error) NWCOption {
	return func(c *NWCClient) { c.dialControl = control }
}

// WithNWCNow sets the clock the client reads: the created_at of its
// requests, and the start of a notification subscription.
func WithNWCNow(now func() time.Time) NWCOption { return func(c *NWCClient) { c.now = now } }

// WithAnswerWait sets how long the relays a call went to are given to answer
// before it also goes to the next hint. 0, the default, shares what is left of
// the call's context deadline between them and every untried hint, or waits
// DefaultAnswerWait when the context has no deadline.
func WithAnswerWait(d time.Duration) NWCOption { return func(c *NWCClient) { c.answerWait = d } }

// DefaultAnswerWait is how long a call with no context deadline waits for an
// answer before it also goes to the next hint.
const DefaultAnswerWait = 10 * time.Second

// minAnswerWait is the shortest a relay is given to answer.
const minAnswerWait = time.Second

// nwcSub is one in-flight call's response demultiplexing state: a buffered
// channel of matching response events, plus a closed signal for the relay
// telling us — via a CLOSED message — that this subscription is dead and no
// response will ever arrive on it (e.g. the relay rejected it outright, or
// revoked it mid-flight). reason is only valid to read once closed is
// closed; both fields are written exactly once, only by dispatch(), so
// readers that only look at reason after observing closed's close are safe
// under Go's memory model without their own lock (same pattern as sync.Once).
type nwcSub struct {
	ch     chan *nip47.ResponseEvent
	closed chan struct{}
	reason string
	// conns are the extra connections the call also went to, for unregister.
	conns []*Connection
}

// SubscriptionClosedError is returned when the relay sends a CLOSED message
// for an in-flight call's response subscription before any response event
// arrived on it — most commonly the relay rejecting the subscription
// outright (e.g. a "too many concurrent subscriptions" NOTICE is typically
// immediately followed by CLOSED), or revoking it mid-flight. Distinguishing
// this from ctx.Err() matters: without it, a caller whose subscription the
// relay already told us is dead has no way to know that, and just waits out
// its full timeout for a response that was never coming.
type SubscriptionClosedError struct {
	Reason string
}

func (e *SubscriptionClosedError) Error() string {
	if e.Reason == "" {
		return "nwc: relay closed the response subscription"
	}
	return fmt.Sprintf("nwc: relay closed the response subscription: %s", e.Reason)
}

// NewNWCClient parses pairing.RelayURLs[0] (only the first relay is used)
// and dials it, then starts a background dispatcher that owns the
// connection's incoming messages for the client's entire lifetime.
// encryption selects the request/response scheme (nip47.EncryptionNIP04 or
// nip47.EncryptionNIP44V2); "" defaults to nip47.EncryptionNIP44V2.
//
// ctx is only used for an up-front cancellation check — it is deliberately
// not threaded into the dial as the connection's lifetime context, since
// Connect's ctx parameter tears the connection down on cancellation, which
// would be a footgun for a client meant to be held and reused long-term.
// Close is the only way to end the connection's life.
func NewNWCClient(ctx context.Context, pairing *nip47.PairingInfo, encryption string, opts ...NWCOption) (*NWCClient, error) {
	if pairing == nil || len(pairing.RelayURLs) == 0 {
		return nil, fmt.Errorf("pairing info has no relay urls")
	}

	if encryption == "" {
		encryption = nip47.EncryptionNIP44V2
	}
	if encryption != nip47.EncryptionNIP04 && encryption != nip47.EncryptionNIP44V2 {
		return nil, fmt.Errorf("unsupported encryption %q, must be %q or %q", encryption, nip47.EncryptionNIP04, nip47.EncryptionNIP44V2)
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	c := &NWCClient{
		walletPubkey: pairing.WalletPubkey,
		encryption:   encryption,
		subs:         make(map[string]*nwcSub),
		notifs:       make(map[string]chan *nip47.Notification),
		extra:        make(map[int]*Connection),
		doneCh:       make(chan struct{}),
	}
	for _, o := range opts {
		if o != nil {
			o(c)
		}
	}
	if c.key == nil {
		k, err := pairing.Key()
		if err != nil {
			return nil, err
		}
		c.key = k
	}

	// Try each hint in order until one connects, rather than only the first.
	//
	// This is what makes listing several relays mean failover. It used to dial
	// RelayURLs[0] and stop, so a credential naming three relays was a single
	// point of failure with two decoys: if the first was down, every holder was
	// stuck while two healthy relays sat unused in the very same string. That is
	// the opposite of what an operator listing three relays intends, and nothing
	// in the credential hinted that only entry zero was live.
	//
	// It matters more here than for an ordinary Nostr client because a cash bill
	// is a bearer instrument. It can outlive the software that minted it, and its
	// holder cannot be handed a corrected string without the hub's cooperation —
	// so a relay that dies takes the bill with it unless the others are tried.
	//
	// Order is preference, not priority: the first that answers wins, and the
	// rest are not contacted until it fails to answer a call (waitAnswer). Empty
	// and unparseable entries are skipped rather than fatal, so one malformed
	// hint cannot strand a credential whose other hints are fine.
	var (
		conn     *Connection
		attempts []string
		rest     []*url.URL
	)
	for _, raw := range pairing.RelayURLs {
		if conn != nil {
			if trimmed := strings.TrimSpace(raw); trimmed != "" {
				if u, err := url.Parse(trimmed); err == nil {
					rest = append(rest, u)
				}
			}
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		relayURL, err := url.Parse(trimmed)
		if err != nil {
			attempts = append(attempts, fmt.Sprintf("%q: invalid url: %v", trimmed, err))
			continue
		}
		candidate, err := c.dial(relayURL)
		if err != nil {
			attempts = append(attempts, fmt.Sprintf("%q: %v", trimmed, err))
			continue
		}
		conn = candidate
	}
	if conn == nil {
		if len(attempts) == 0 {
			return nil, fmt.Errorf("pairing info has no usable relay urls")
		}
		// Every hint is reported, not just the last: with failover the useful
		// question is why ALL of them failed.
		return nil, fmt.Errorf("connect: no relay could be reached (%s)", strings.Join(attempts, "; "))
	}

	c.conn, c.rest = conn, rest
	go c.dispatch()
	return c, nil
}

// dial connects to one hint with the client's connection config, never
// letting the connection answer AUTH on its own.
func (c *NWCClient) dial(u *url.URL) (*Connection, error) {
	var cfg *ConnectionConfig
	if c.connCfg != nil {
		cp := *c.connCfg
		cp.Signer, cp.SigningKeyHex = nil, ""
		cfg = &cp
	}
	if c.dialControl != nil {
		if cfg == nil {
			cfg = DefaultConnectionConfig()
		}
		cfg.Dial = withControl(cfg.Dial, c.dialControl)
	}
	return NewConnection(context.Background(), u, cfg)
}

// keyTimeout bounds one decryption through the key, which may be remote.
const keyTimeout = 30 * time.Second

func (c *NWCClient) keyCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), keyTimeout)
}

// Close closes the underlying connection and fails every in-flight and any
// future call with a terminal error. Blocks until the dispatcher goroutine
// has fully exited, so no goroutine is left running after Close returns.
// Safe to call more than once and safe to call concurrently with in-flight
// calls.
func (c *NWCClient) Close() {
	c.conn.Close()
	<-c.doneCh
	c.closeExtra()
}

// closeExtra closes every extra connection and waits for their readers.
func (c *NWCClient) closeExtra() {
	c.mu.Lock()
	extra := c.extra
	c.extra = map[int]*Connection{}
	c.mu.Unlock()
	for _, conn := range extra {
		conn.Close()
	}
	c.extraWG.Wait()
}

// Done is closed once the client's connection has ended — by Close, a relay
// error, or the relay going away — after which every call fails. A holder
// that keeps a client long-term watches it to know when to dial a new one.
func (c *NWCClient) Done() <-chan struct{} { return c.doneCh }

// dispatch is the sole reader of the underlying connection's incoming
// messages for the client's whole life, fanning parsed responses (and
// subscription-closed notices) out to whichever call registered the
// matching subscription ID. A single shared reader is required because
// Connection.Read()'s channel delivers each message to exactly one waiting
// goroutine — multiple calls filtering it concurrently by subscription ID
// would race and drop each other's responses.
func (c *NWCClient) dispatch() {
	defer close(c.doneCh)
	for {
		select {
		case msg := <-c.conn.Read():
			c.receive(msg)
		case err := <-c.conn.Errors():
			// An answer read before the connection failed still counts: it
			// never comes again.
			c.conn.drain(c.receive)
			c.failAll(err)
			return
		case <-c.conn.Closed():
			c.conn.drain(c.receive)
			c.failAll(ErrConnectionClosed)
			return
		}
	}
}

// receive routes one message to the call or notification channel it is for.
func (c *NWCClient) receive(msg wire.SubscriptionResponse) {
	switch m := msg.(type) {
	case *wire.EventSubscriptionResponse:
		if !c.deliverNotification(m) {
			c.deliver(m)
		}
	case *wire.ClosedSubscriptionResponse:
		c.mu.Lock()
		if ch, ok := c.notifs[m.SubscriptionID]; ok {
			delete(c.notifs, m.SubscriptionID)
			close(ch)
		}
		sub, found := c.subs[m.SubscriptionID]
		c.mu.Unlock()
		if !found {
			return
		}
		select {
		case <-sub.closed:
			// already closed; ignore a duplicate CLOSED
		default:
			sub.reason = m.Message
			close(sub.closed)
		}
	}
}

// deliver hands a response event to the call whose subscription it answers.
// Under the lock, so a failAll closing the call's channel cannot race it.
func (c *NWCClient) deliver(m *wire.EventSubscriptionResponse) {
	if !c.fromWallet(m.Event) {
		return
	}
	// Fall back to the encryption this client itself used for the request, not
	// nip47's hardcoded NIP-04 default: a wallet's response is a reply to a
	// request we ourselves just encrypted under c.encryption, so we already know
	// unambiguously what scheme to expect back even if the wallet doesn't bother
	// re-tagging its response with it (most real wallets don't — see
	// ParseResponseEventWithFallback's own doc comment).
	kctx, cancel := c.keyCtx()
	defer cancel()
	resp, err := nip47.ParseResponseEventWith(kctx, c.key, m.Event, c.encryption)
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	sub, found := c.subs[m.SubscriptionID]
	if !found {
		return
	}
	select {
	case sub.ch <- resp:
	default:
	}
}

// dispatchExtra reads one extra connection: responses go to their calls; a
// CLOSED there only means that relay will not answer, which the call's wait
// already covers.
func (c *NWCClient) dispatchExtra(i int, conn *Connection) {
	defer c.extraWG.Done()
	defer func() {
		c.mu.Lock()
		if c.extra[i] == conn {
			delete(c.extra, i)
		}
		c.mu.Unlock()
		conn.Close()
	}()
	receive := func(msg wire.SubscriptionResponse) {
		if m, isEvent := msg.(*wire.EventSubscriptionResponse); isEvent {
			c.deliver(m)
		}
	}
	for {
		select {
		case msg := <-conn.Read():
			receive(msg)
		case <-conn.Errors():
			conn.drain(receive)
			return
		case <-conn.Closed():
			conn.drain(receive)
			return
		case <-c.doneCh:
			return
		}
	}
}

// extraConn returns the connection to rest[i], dialling it on first use.
func (c *NWCClient) extraConn(i int) (*Connection, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, c.closeErr
	}
	if conn, ok := c.extra[i]; ok {
		c.mu.Unlock()
		return conn, nil
	}
	c.mu.Unlock()
	conn, err := c.dial(c.rest[i])
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		conn.Close()
		return nil, c.closeErr
	}
	if prev, ok := c.extra[i]; ok {
		conn.Close()
		return prev, nil
	}
	c.extra[i] = conn
	c.extraWG.Add(1)
	go c.dispatchExtra(i, conn)
	return conn, nil
}

func (c *NWCClient) failAll(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed, c.closeErr = true, err
	for id, sub := range c.subs {
		close(sub.ch)
		delete(c.subs, id)
	}
	for id, ch := range c.notifs {
		close(ch)
		delete(c.notifs, id)
	}
}

// Notifications subscribes to the wallet service's NIP-47 notifications
// (kind 23197, and legacy NIP-04 kind 23196) addressed to this client, from
// now on. Each one is delivered on the returned channel, which is closed when
// ctx is done, the client closes, or the relay closes the subscription.
// Notifications arriving while the channel's buffer (bufSize, at least 1) is
// full are dropped, so keep the receiver draining.
func (c *NWCClient) Notifications(ctx context.Context, bufSize int) (<-chan *nip47.Notification, error) {
	if bufSize < 1 {
		bufSize = 1
	}
	appPubkey := c.key.PubKey()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, c.closeErr
	}
	subID := uuid.NewString()
	ch := make(chan *nip47.Notification, bufSize)
	c.notifs[subID] = ch
	c.mu.Unlock()

	filters := nip01.NewSubscriptionFilterGroup(
		nip01.NewFilter().
			WithKinds(nip47.KindNWCNotification, nip47.KindNWCLegacyNotification).
			WithAuthors(c.walletPubkey).
			WithTag("p", appPubkey).
			WithSince(uint64(c.clock().Unix())),
	)
	if !c.conn.SubscribeWithID(subID, filters) {
		c.stopNotifications(subID)
		return nil, ErrConnectionClosed
	}

	go func() {
		select {
		case <-ctx.Done():
			c.stopNotifications(subID)
		case <-c.doneCh:
		}
	}()
	return ch, nil
}

// stopNotifications ends one Notifications subscription: it closes the
// channel and tells the relay. A no-op if dispatch or failAll already did.
func (c *NWCClient) stopNotifications(subID string) {
	c.mu.Lock()
	ch, ok := c.notifs[subID]
	if ok {
		delete(c.notifs, subID)
		close(ch)
	}
	c.mu.Unlock()
	if ok {
		c.conn.CloseSubscription(subID)
	}
}

// fromWallet reports whether ev is signed by the wallet itself. Anyone can
// publish an event tagged with a request id and encrypted to the app, and it
// decrypts fine, so a response or notification from any other key is dropped.
func (c *NWCClient) fromWallet(ev *nip01.Event) bool {
	return ev != nil && ev.PubKey == c.walletPubkey && ev.Verify() == nil
}

// deliverNotification routes an event on a Notifications subscription to its
// channel, reporting whether the subscription ID was one. Events not signed
// by the wallet, or that fail to decrypt, are dropped.
func (c *NWCClient) deliverNotification(m *wire.EventSubscriptionResponse) bool {
	c.mu.Lock()
	_, isNotif := c.notifs[m.SubscriptionID]
	c.mu.Unlock()
	if !isNotif {
		return false
	}
	if !c.fromWallet(m.Event) {
		return true
	}
	kctx, cancel := c.keyCtx()
	defer cancel()
	notif, err := nip47.ParseNotificationEventWith(kctx, c.key, m.Event)
	if err != nil {
		return true
	}

	// Send under the lock so stopNotifications cannot close the channel
	// mid-send; the send itself never blocks.
	c.mu.Lock()
	if ch, ok := c.notifs[m.SubscriptionID]; ok {
		select {
		case ch <- notif:
		default:
		}
	}
	c.mu.Unlock()
	return true
}

func (c *NWCClient) err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closeErr != nil {
		return c.closeErr
	}
	return ErrConnectionClosed
}

// register allocates a fresh subscription ID and its demultiplexing state,
// or fails immediately if the client is already closed.
func (c *NWCClient) register(bufSize int) (subID string, sub *nwcSub, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return "", nil, c.closeErr
	}
	subID = uuid.NewString()
	sub = &nwcSub{
		ch:     make(chan *nip47.ResponseEvent, bufSize),
		closed: make(chan struct{}),
	}
	c.subs[subID] = sub
	return subID, sub, nil
}

// unregister removes subID from the dispatch table and best-effort tells
// the relay we're done with it. Safe to call after failAll has already
// removed the entry (no-op in that case).
func (c *NWCClient) unregister(subID string) {
	c.mu.Lock()
	sub, ok := c.subs[subID]
	var extra []*Connection
	if ok {
		delete(c.subs, subID)
		extra = sub.conns
	}
	c.mu.Unlock()
	if ok {
		c.conn.CloseSubscription(subID)
		for _, conn := range extra {
			conn.CloseSubscription(subID)
		}
	}
}

// nwcCallState is one sent call: its subscription, filters and signed request,
// and the next hint in rest it has not gone to.
type nwcCallState struct {
	subID   string
	sub     *nwcSub
	filters *nip01.SubscriptionFilterGroup
	req     *nip01.Event
	next    int
}

// send builds, signs, and sends a NIP-47 request, registering a
// bufSize-buffered response channel under a fresh subscription ID before
// sending, so no response can race the registration, and keeps what a failover
// needs to resend the call. The returned cleanup func must be called exactly once.
func (c *NWCClient) send(ctx context.Context, method string, params any, bufSize int, opts ...nip47.RequestOption) (*nwcCallState, func(), error) {
	select {
	case <-ctx.Done():
		return nil, func() {}, notSent(ctx.Err())
	default:
	}

	subID, sub, err := c.register(bufSize)
	if err != nil {
		return nil, func() {}, notSent(err)
	}
	cleanup := func() { c.unregister(subID) }

	if c.now != nil {
		opts = append([]nip47.RequestOption{nip47.WithNow(c.now)}, opts...)
	}
	reqEvent, err := nip47.NewRequestEventWith(ctx, c.key, c.walletPubkey, method, params, c.encryption, opts...)
	if err != nil {
		cleanup()
		return nil, func() {}, notSent(fmt.Errorf("build request: %w", err))
	}

	filters := nip01.NewSubscriptionFilterGroup(
		nip01.NewFilter().WithKinds(nip47.KindNWCResponse).WithAuthors(c.walletPubkey).WithTag("e", reqEvent.ID),
	)
	if ok := c.conn.SubscribeWithID(subID, filters); !ok {
		cleanup()
		return nil, func() {}, notSent(ErrConnectionClosed)
	}
	call := &nwcCallState{subID: subID, sub: sub, filters: filters, req: reqEvent}
	if keep := PublishFilterFrom(ctx); keep != nil && !keep(reqEvent) {
		return call, cleanup, nil // dropped by a test hook: as if lost on the way
	}
	if !c.conn.Send(reqEvent) {
		cleanup()
		return nil, func() {}, notSent(ErrConnectionClosed)
	}
	if f := AfterPublishFrom(ctx); f != nil {
		f()
	}
	return call, cleanup, nil
}

// sendNext sends the call on the next hint it has not gone to that takes it,
// and reports whether one did.
func (c *NWCClient) sendNext(ctx context.Context, call *nwcCallState) bool {
	for call.next < len(c.rest) {
		i := call.next
		call.next++
		conn, err := c.extraConn(i)
		if err != nil || !conn.SubscribeWithID(call.subID, call.filters) {
			continue
		}
		c.mu.Lock()
		call.sub.conns = append(call.sub.conns, conn)
		c.mu.Unlock()
		if keep := PublishFilterFrom(ctx); keep != nil && !keep(call.req) {
			return true
		}
		if !conn.Send(call.req) {
			continue
		}
		if f := AfterPublishFrom(ctx); f != nil {
			f()
		}
		return true
	}
	return false
}

// answerWaitFor is how long the relays a call went to are given before it also
// goes to the next of untried hints.
func (c *NWCClient) answerWaitFor(ctx context.Context, untried int) time.Duration {
	if c.answerWait > 0 {
		return c.answerWait
	}
	if dl, ok := ctx.Deadline(); ok {
		return max(time.Until(dl)/time.Duration(untried+1), minAnswerWait)
	}
	return DefaultAnswerWait
}

// waitAnswer waits for the call's answer. While it has none, a relay that stays
// silent past its share of the wait, or closes the subscription, sends the same
// signed request on to the next hint (NIP-CASH §Multiple Relay Hints: continue on
// failure, and never give up while a listed relay is untried); the first answer
// from any of them is the call's.
//
// The request has been sent, so every error matches ErrMaybeSent.
func (c *NWCClient) waitAnswer(ctx context.Context, call *nwcCallState) (*nip47.ResponseEvent, error) {
	resp, err := c.awaitAnswer(ctx, call)
	if err != nil {
		return nil, maybeSent(err)
	}
	return resp, nil
}

func (c *NWCClient) awaitAnswer(ctx context.Context, call *nwcCallState) (*nip47.ResponseEvent, error) {
	closed := call.sub.closed
	var closedErr error
	sent := false // the call also went to an extra hint
	for {
		var timer *time.Timer
		var silent <-chan time.Time
		if call.next < len(c.rest) {
			timer = time.NewTimer(c.answerWaitFor(ctx, len(c.rest)-call.next))
			silent = timer.C
		}
		stop := func() {
			if timer != nil {
				timer.Stop()
			}
		}
		select {
		case resp, ok := <-call.sub.ch:
			stop()
			if !ok {
				return nil, c.err()
			}
			return resp, nil
		case <-closed:
			stop()
			closed = nil
			resp, err := c.drainOrClosedErr(call.sub)
			if err == nil {
				return resp, nil
			}
			closedErr = err
			if c.sendNext(ctx, call) {
				sent = true
			} else if !sent {
				return nil, closedErr
			}
		case <-silent:
			if c.sendNext(ctx, call) {
				sent = true
			}
		case <-ctx.Done():
			stop()
			return nil, ctx.Err()
		}
	}
}

// drainOrClosedErr is called once sub.closed has fired. dispatch() is
// single-threaded, so a response event and a CLOSED for the same
// subscription can only ever be processed in one order — but if the relay
// sent both (e.g. an EVENT immediately followed by a CLOSED, both already
// waiting to be read), a real answer that made it into sub.ch always takes
// priority over reporting the closure.
func (c *NWCClient) drainOrClosedErr(sub *nwcSub) (*nip47.ResponseEvent, error) {
	select {
	case resp, ok := <-sub.ch:
		if !ok {
			return nil, c.err()
		}
		return resp, nil
	default:
		return nil, &SubscriptionClosedError{Reason: sub.reason}
	}
}

// waitAll collects one response per id in ids (matched via
// ResponseEvent.SubPaymentID), ignoring stray or duplicate responses, until
// every id has answered, the relays close the subscription, or ctx is done.
// It fails over as waitAnswer does: while some id is unanswered, relays silent
// past their share of the wait since the last new answer, or a CLOSED, send the
// same signed request on to the next hint, so the wallet sees one event id and
// pays each item once; the first answer per id wins. Returns whatever was
// collected so far alongside a non-nil error on partial completion.
// That error matches ErrMaybeSent: an item without a response may be paid.
func (c *NWCClient) waitAll(ctx context.Context, call *nwcCallState, ids []string) (map[string]*nip47.ResponseEvent, error) {
	got, err := c.awaitAll(ctx, call, ids)
	if err != nil {
		err = maybeSent(err)
	}
	return got, err
}

func (c *NWCClient) awaitAll(ctx context.Context, call *nwcCallState, ids []string) (map[string]*nip47.ResponseEvent, error) {
	want := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		want[id] = struct{}{}
	}
	got := make(map[string]*nip47.ResponseEvent, len(ids))
	take := func(resp *nip47.ResponseEvent) {
		if _, expected := want[resp.SubPaymentID]; !expected {
			return
		}
		if _, dup := got[resp.SubPaymentID]; !dup {
			got[resp.SubPaymentID] = resp
		}
	}
	closed := call.sub.closed
	sent := false // the call also went to an extra hint
	for len(got) < len(want) {
		var timer *time.Timer
		var silent <-chan time.Time
		if call.next < len(c.rest) {
			timer = time.NewTimer(c.answerWaitFor(ctx, len(c.rest)-call.next))
			silent = timer.C
		}
		stop := func() {
			if timer != nil {
				timer.Stop()
			}
		}
		select {
		case resp, ok := <-call.sub.ch:
			stop()
			if !ok {
				return got, c.err()
			}
			take(resp)
		case <-closed:
			stop()
			closed = nil
			// Responses already buffered take priority over the closure.
			for drained := false; !drained; {
				select {
				case resp, ok := <-call.sub.ch:
					if !ok {
						return got, c.err()
					}
					take(resp)
				default:
					drained = true
				}
			}
			if len(got) >= len(want) {
				return got, nil
			}
			if c.sendNext(ctx, call) {
				sent = true
			} else if !sent {
				return got, &SubscriptionClosedError{Reason: call.sub.reason}
			}
		case <-silent:
			if c.sendNext(ctx, call) {
				sent = true
			}
		case <-ctx.Done():
			stop()
			return got, ctx.Err()
		}
	}
	return got, nil
}

// nwcCall performs the subscribe -> send -> wait-for-one-response ->
// error-or-unmarshal round trip shared by every single-response NWC
// method. This is the only generic in the package; it's unexported, so
// callers of PayInvoice/GetBalance/etc. never see a type parameter.
func nwcCall[TResult any](ctx context.Context, c *NWCClient, method string, params any) (*TResult, error) {
	call, cleanup, err := c.send(ctx, method, params, 1)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	resp, err := c.waitAnswer(ctx, call)
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, &WalletError{Method: method, Code: resp.Error.Code, Message: resp.Error.Message}
	}
	var result TResult
	if len(resp.Result) > 0 {
		if err := json.Unmarshal(resp.Result, &result); err != nil {
			return nil, maybeSent(fmt.Errorf("unmarshal %s result: %w", method, err))
		}
	}
	return &result, nil
}

// PayInvoice pays a BOLT11 invoice.
func (c *NWCClient) PayInvoice(ctx context.Context, params nip47.PayInvoiceParams) (*nip47.PayInvoiceResult, error) {
	return nwcCall[nip47.PayInvoiceResult](ctx, c, nip47.MethodPayInvoice, params)
}

// PayKeysend pays a keysend payment.
func (c *NWCClient) PayKeysend(ctx context.Context, params nip47.PayKeysendParams) (*nip47.PayKeysendResult, error) {
	return nwcCall[nip47.PayKeysendResult](ctx, c, nip47.MethodPayKeysend, params)
}

// MakeInvoice creates a new BOLT11 invoice.
func (c *NWCClient) MakeInvoice(ctx context.Context, params nip47.MakeInvoiceParams) (*nip47.Transaction, error) {
	return nwcCall[nip47.Transaction](ctx, c, nip47.MethodMakeInvoice, params)
}

// MakeHoldInvoice creates a new hold invoice.
func (c *NWCClient) MakeHoldInvoice(ctx context.Context, params nip47.MakeHoldInvoiceParams) (*nip47.Transaction, error) {
	return nwcCall[nip47.Transaction](ctx, c, nip47.MethodMakeHoldInvoice, params)
}

// CancelHoldInvoice cancels a hold invoice.
func (c *NWCClient) CancelHoldInvoice(ctx context.Context, params nip47.CancelHoldInvoiceParams) error {
	_, err := nwcCall[struct{}](ctx, c, nip47.MethodCancelHoldInvoice, params)
	return err
}

// SettleHoldInvoice settles a hold invoice.
func (c *NWCClient) SettleHoldInvoice(ctx context.Context, params nip47.SettleHoldInvoiceParams) error {
	_, err := nwcCall[struct{}](ctx, c, nip47.MethodSettleHoldInvoice, params)
	return err
}

// LookupInvoice looks up an invoice by payment hash or invoice string.
func (c *NWCClient) LookupInvoice(ctx context.Context, params nip47.LookupInvoiceParams) (*nip47.Transaction, error) {
	return nwcCall[nip47.Transaction](ctx, c, nip47.MethodLookupInvoice, params)
}

// ListTransactions lists past transactions.
func (c *NWCClient) ListTransactions(ctx context.Context, params nip47.ListTransactionsParams) (*nip47.ListTransactionsResult, error) {
	return nwcCall[nip47.ListTransactionsResult](ctx, c, nip47.MethodListTransactions, params)
}

// GetBalance returns the wallet's current balance.
func (c *NWCClient) GetBalance(ctx context.Context) (*nip47.GetBalanceResult, error) {
	return nwcCall[nip47.GetBalanceResult](ctx, c, nip47.MethodGetBalance, nil)
}

// GetInfo returns the wallet's capabilities and node info.
func (c *NWCClient) GetInfo(ctx context.Context) (*nip47.GetInfoResult, error) {
	return nwcCall[nip47.GetInfoResult](ctx, c, nip47.MethodGetInfo, nil)
}

// GetBudget returns the connection's budget status.
func (c *NWCClient) GetBudget(ctx context.Context) (*nip47.GetBudgetResult, error) {
	return nwcCall[nip47.GetBudgetResult](ctx, c, nip47.MethodGetBudget, nil)
}

// SignMessage asks the wallet to sign an arbitrary message.
func (c *NWCClient) SignMessage(ctx context.Context, params nip47.SignMessageParams) (*nip47.SignMessageResult, error) {
	return nwcCall[nip47.SignMessageResult](ctx, c, nip47.MethodSignMessage, params)
}

// MultiPayInvoiceResult is one sub-payment's outcome from MultiPayInvoice:
// exactly one of Result or Error is set, correlated back to the request
// item via its Id (MultiPayInvoiceItem.Id).
type MultiPayInvoiceResult struct {
	Id     string
	Result *nip47.PayInvoiceResult
	Error  *nip47.Error
}

// MultiPayKeysendResult is one sub-payment's outcome from MultiPayKeysend:
// exactly one of Result or Error is set, correlated back to the request
// item via its Id (MultiPayKeysendItem.Id).
type MultiPayKeysendResult struct {
	Id     string
	Result *nip47.PayKeysendResult
	Error  *nip47.Error
}

// validateSubPaymentIDs rejects empty or duplicate Ids up front: the wallet
// correlates each fan-out response back to its request item solely via the
// "d" tag mirroring Id, so an empty or repeated Id makes correct
// demultiplexing impossible.
func validateSubPaymentIDs(ids []string) error {
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if id == "" {
			return fmt.Errorf("sub-payment id must not be empty")
		}
		if _, dup := seen[id]; dup {
			return fmt.Errorf("duplicate sub-payment id %q", id)
		}
		seen[id] = struct{}{}
	}
	return nil
}

// MultiPayInvoice pays multiple BOLT11 invoices in one request, waiting for
// every sub-payment's response event, from any relay hint (failing over as a
// single call does), or ctx.Done(), whichever first. On
// full success every params.Invoices item has a corresponding entry (in
// request order) with either Result or Error set — a per-item wallet
// decline does not fail the overall call. On partial completion (ctx
// expires or the connection dies before every sub-payment answered) it
// returns whatever was collected so far, in request order, together with a
// non-nil error.
func (c *NWCClient) MultiPayInvoice(ctx context.Context, params nip47.MultiPayInvoiceParams) ([]MultiPayInvoiceResult, error) {
	ids := make([]string, len(params.Invoices))
	for i, item := range params.Invoices {
		ids[i] = item.Id
	}
	if err := validateSubPaymentIDs(ids); err != nil {
		return nil, err
	}

	// Room for every hint's answers, so another relay's duplicates never crowd out a missing one.
	call, cleanup, err := c.send(ctx, nip47.MethodMultiPayInvoice, params, len(ids)*(len(c.rest)+1))
	if err != nil {
		return nil, err
	}
	defer cleanup()

	got, waitErr := c.waitAll(ctx, call, ids)

	results := make([]MultiPayInvoiceResult, 0, len(got))
	for _, id := range ids {
		resp, ok := got[id]
		if !ok {
			continue
		}
		item := MultiPayInvoiceResult{Id: id, Error: resp.Error}
		if resp.Error == nil {
			var pr nip47.PayInvoiceResult
			if err := json.Unmarshal(resp.Result, &pr); err != nil {
				item.Error = &nip47.Error{Code: nip47.ErrInternal, Message: fmt.Sprintf("unmarshal result: %v", err)}
			} else {
				item.Result = &pr
			}
		}
		results = append(results, item)
	}
	return results, waitErr
}

// MultiPayKeysend pays multiple keysend payments in one request. See
// MultiPayInvoice for collection semantics.
func (c *NWCClient) MultiPayKeysend(ctx context.Context, params nip47.MultiPayKeysendParams) ([]MultiPayKeysendResult, error) {
	ids := make([]string, len(params.Keysends))
	for i, item := range params.Keysends {
		ids[i] = item.Id
	}
	if err := validateSubPaymentIDs(ids); err != nil {
		return nil, err
	}

	// Room for every hint's answers, so another relay's duplicates never crowd out a missing one.
	call, cleanup, err := c.send(ctx, nip47.MethodMultiPayKeysend, params, len(ids)*(len(c.rest)+1))
	if err != nil {
		return nil, err
	}
	defer cleanup()

	got, waitErr := c.waitAll(ctx, call, ids)

	results := make([]MultiPayKeysendResult, 0, len(got))
	for _, id := range ids {
		resp, ok := got[id]
		if !ok {
			continue
		}
		item := MultiPayKeysendResult{Id: id, Error: resp.Error}
		if resp.Error == nil {
			var pr nip47.PayKeysendResult
			if err := json.Unmarshal(resp.Result, &pr); err != nil {
				item.Error = &nip47.Error{Code: nip47.ErrInternal, Message: fmt.Sprintf("unmarshal result: %v", err)}
			} else {
				item.Result = &pr
			}
		}
		results = append(results, item)
	}
	return results, waitErr
}

// Call sends method with params and returns the raw parsed response
// envelope — SubPaymentID, RequestEventID, and Response.Error verbatim,
// without converting a wallet decline into a Go error — the caller
// inspects resp.Error themselves. Use this for wallet-specific/nonstandard
// methods not covered by the typed methods above. It waits for exactly one
// response event; it is not suitable for fan-out under a non-standard
// method name.
func (c *NWCClient) Call(ctx context.Context, method string, params any) (*nip47.ResponseEvent, error) {
	return c.CallWithOptions(ctx, method, params)
}

// CallWithOptions is Call with request options, such as nip47.WithExpiration.
func (c *NWCClient) CallWithOptions(ctx context.Context, method string, params any, opts ...nip47.RequestOption) (*nip47.ResponseEvent, error) {
	call, cleanup, err := c.send(ctx, method, params, 1, opts...)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	return c.waitAnswer(ctx, call)
}
