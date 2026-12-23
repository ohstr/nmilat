// Package client is a Nostr relay WebSocket client: dial a relay
// (Connection), publish and subscribe, and round-trip higher-level
// protocols built on top of the wire format (e.g. NWCClient for NIP-47).
// It wraps the wire and nip01 packages so callers don't need to handle raw
// relay packets directly.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/ohstr/nmilat/internal/jsontext"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip42"
	"github.com/ohstr/nmilat/wire"
)

const (
	wsReadBuffer       = 1024
	wsWriteBuffer      = 1024
	wsHandshakeTimeout = 5 * time.Second

	wsPingInterval     = 30 * time.Second
	wsPingWriteTimeout = 15 * time.Second
	wsPongTimeout      = 60 * time.Second
	wsDataWriteTimeout = 60 * time.Second

	incomingEventBufferSize = 10240

	// DefaultMaxMessageBytes is the largest message a connection reads
	// from a relay unless ConnectionConfig.MaxMessageBytes says otherwise.
	// It has to fit what a relay serves, not only what it accepts: this
	// repository's relay accepts messages of up to 1,101,005 bytes (1 MiB
	// and 5%), and serves them back inside an EVENT envelope, re-encoded.
	// 2 MiB leaves room for both, so an event that relay holds is never
	// lost, and it is far above the 128-512 KiB that relays commonly
	// advertise as max_message_length. It still bounds what one hostile
	// relay can make the process hold per connection.
	DefaultMaxMessageBytes = 2 << 20

	// relayEnvelopeBytes is added to a relay's own max_message_length
	// when that bounds the read limit: the relay serves an accepted event
	// inside ["EVENT","<subscription id>",...], which a client's message
	// did not carry. A NIP-01 subscription id is at most 64 characters.
	relayEnvelopeBytes = 1024
)

var (
	wsBufferPool        = new(sync.Pool)
	ErrConnectionClosed = errors.New("connection closed")

	// ErrMessageTooLarge ends a connection whose relay sent a message over
	// its read limit (ConnectionConfig.MaxMessageBytes), counted after
	// decompression when compression is on.
	ErrMessageTooLarge = errors.New("client: relay message over the read limit")
)

type ConnectionError struct {
	Relay   *url.URL
	Message string
	Origin  error
}

func (ce *ConnectionError) Error() string {
	if ce.Origin != nil {
		return fmt.Sprintf("%s: %s: %v", ce.Relay, ce.Message, ce.Origin)
	} else {
		return fmt.Sprintf("%s: %s", ce.Relay, ce.Message)
	}
}

func (ce *ConnectionError) Unwrap() error {
	return ce.Origin
}

func NewConnectionError(relay *url.URL, message string, err error) error {
	return &ConnectionError{relay, message, err}
}

type ConnectionConfig struct {
	HandshakeTimeout time.Duration
	PingInterval     time.Duration
	PongTimeout      time.Duration
	WriteTimeout     time.Duration

	// SigningKeyHex, if set, answers the relay's NIP-42 AUTH challenge with
	// a signed kind:22242 event (see nip42.NewAuthEvent) -- the same
	// handshake huddleclient.go already does over its own protocol. Left
	// empty (the default), the connection never responds to AUTH and stays
	// anonymous/public-only, exactly as before this field existed.
	SigningKeyHex string

	// Signer, if set, answers AUTH instead of SigningKeyHex -- for a key held
	// elsewhere, such as behind a NIP-46 remote signer. Signing gets
	// authSignTimeout.
	Signer Signer

	// TLSClientConfig configures a wss:// connection: the roots a relay's
	// certificate is checked against, a client certificate. Nil uses the
	// system roots. It is not modified.
	TLSClientConfig *tls.Config

	// Dial, if set, adds handshake headers and a custom dialer. It is a
	// pointer so that ConnectionConfig stays comparable with ==.
	Dial *DialOptions

	// MaxMessageBytes is the largest message read from the relay; zero or
	// less is DefaultMaxMessageBytes. A larger message ends the connection
	// with ErrMessageTooLarge (and a 1009 close frame), as any other read
	// failure does, so a pool reconnects after its backoff.
	MaxMessageBytes int64

	// RelayMaxMessageLength is the relay's NIP-11 limitation
	// max_message_length, when the caller knows it; zero is unknown. The
	// read limit is then the smaller of MaxMessageBytes and that length
	// plus room for the EVENT envelope.
	RelayMaxMessageLength int64

	// EnableCompression offers permessage-deflate (RFC 7692). It is off by
	// default: a compressed message costs the relay little to send and
	// the client much to inflate. When on, MaxMessageBytes bounds the
	// inflated message as well as the compressed frames, so a deflate bomb
	// ends the connection like any oversized message.
	EnableCompression bool

	// skipLargeEvents reads past an EVENT over the read limit, up to
	// skipFactor times it, and hands on a *skippedEvent in its place, where
	// the connection would end: SharedPool sets it, since a stored event it
	// cannot read would otherwise end every connection that asks for it.
	// Any other message over the limit still ends the connection.
	skipLargeEvents bool
}

// skipFactor bounds, in read limits, an event read past.
const skipFactor = 16

// skippedEvent stands for an event over the read limit, on a connection
// with skipLargeEvents.
type skippedEvent struct{ subID string }

// ReadLimit is the largest message a connection made with cfg reads: see
// MaxMessageBytes and RelayMaxMessageLength.
func (cfg *ConnectionConfig) ReadLimit() int64 {
	limit := int64(DefaultMaxMessageBytes)
	if cfg != nil && cfg.MaxMessageBytes > 0 {
		limit = cfg.MaxMessageBytes
	}
	if cfg != nil && cfg.RelayMaxMessageLength > 0 && cfg.RelayMaxMessageLength < limit-relayEnvelopeBytes {
		limit = cfg.RelayMaxMessageLength + relayEnvelopeBytes
	}
	return limit
}

// DialOptions are the less common parts of dialing a relay.
type DialOptions struct {
	// Header is sent with the WebSocket handshake (an Origin, a
	// User-Agent, an Authorization for a gated relay).
	Header http.Header

	// NetDialContext, if set, opens the TCP connection in place of the
	// default dialer: a proxy, Tor, or a test's in-memory listener.
	NetDialContext func(ctx context.Context, network, addr string) (net.Conn, error)

	// Control, if set, approves each address the default dialer is about
	// to connect to, after name resolution: address is "ip:port", so a
	// public name that resolves to an internal address can be refused. An
	// error stops that attempt (net.Dialer.Control). It needs the default
	// dialer: setting it with NetDialContext fails the connection
	// (ErrDialControlWithDialer), since a custom dialer checks what it
	// connects to itself.
	Control func(network, address string, c syscall.RawConn) error
}

// withControl returns a copy of o (nil is none) whose Control also runs
// control, after o's own.
func withControl(o *DialOptions, control func(network, address string, c syscall.RawConn) error) *DialOptions {
	var cp DialOptions
	if o != nil {
		cp = *o
	}
	if prev := cp.Control; prev != nil {
		cp.Control = func(network, address string, c syscall.RawConn) error {
			if err := prev(network, address, c); err != nil {
				return err
			}
			return control(network, address, c)
		}
	} else {
		cp.Control = control
	}
	return &cp
}

// ErrDialControlWithDialer fails a connection whose DialOptions set both
// Control and NetDialContext.
var ErrDialControlWithDialer = errors.New("client: DialOptions.Control needs the default dialer, not NetDialContext")

// AuthState reports the outcome of this connection's NIP-42 handshake, as
// last observed by Connection.AuthState(). It only ever advances forward
// (None -> Succeeded/Failed); a relay that challenges again mid-connection
// (not something this relay does today) would restart it from None.
type AuthState int

const (
	// AuthStateNone means SigningKeyHex was never set, the relay hasn't
	// sent a challenge yet, or a challenge arrived but signing/sending the
	// response hasn't resolved yet.
	AuthStateNone AuthState = iota
	AuthStateSucceeded
	AuthStateFailed
)

func DefaultConnectionConfig() *ConnectionConfig {
	return &ConnectionConfig{
		HandshakeTimeout: wsHandshakeTimeout,
		PingInterval:     wsPingInterval,
		PongTimeout:      wsPongTimeout,
		WriteTimeout:     wsDataWriteTimeout,
	}
}

// subDispatch is the per-subscription fan-out target registered by
// Subscribe. The read loop in handle() forwards every EVENT/EOSE/CLOSED
// message to both the shared incoming channel (for Read()/Events()) and,
// if its SubscriptionID matches an entry here, to that subscription's own
// typed channel — this is a broadcast, not a competing consumer, so
// registering a subscription never steals messages away from Read().
type subDispatch struct {
	mu     sync.Mutex // held to send on events and to close it
	closed bool
	events chan *wire.EventSubscriptionResponse
	done   chan struct{}
}

// send hands m over, waiting for room until stop closes.
func (sd *subDispatch) send(m *wire.EventSubscriptionResponse, stop <-chan interface{}) {
	sd.mu.Lock()
	defer sd.mu.Unlock()
	if sd.closed {
		return
	}
	select {
	case sd.events <- m: // even when stop closed: the event was read before
		return
	default:
	}
	select {
	case sd.events <- m:
	case <-stop:
	}
}

func (sd *subDispatch) close() {
	sd.mu.Lock()
	defer sd.mu.Unlock()
	if !sd.closed {
		sd.closed = true
		close(sd.events)
		close(sd.done)
	}
}

type Connection struct {
	relay    *url.URL
	outgoing chan interface{}
	incoming chan wire.SubscriptionResponse
	errors   chan error

	closeCh chan interface{}
	closer  sync.Once
	// readDone closes when the read loop has ended: nothing more comes on
	// incoming.
	readDone chan struct{}

	conn      *websocket.Conn
	writeMu   sync.Mutex
	readLimit int64

	config *ConnectionConfig

	signer Signer

	subsMu sync.Mutex
	subs   map[string]*subDispatch

	authMu        sync.Mutex
	authState     AuthState
	authEventID   string
	authMessage   string
	authSettled   chan struct{}
	authSettledOk sync.Once
	// challenged closes when the relay first sends AUTH and a signer is
	// set to answer it.
	challenged   chan struct{}
	challengedOk sync.Once
}

// Connect dials relayURL with default timeouts and intervals. This is the
// common path — for custom handshake/ping/write timeouts, use NewConnection
// with an explicit *ConnectionConfig instead.
func Connect(ctx context.Context, relayURL *url.URL) (*Connection, error) {
	return NewConnection(ctx, relayURL, nil)
}

func NewConnection(ctx context.Context, relayURL *url.URL, cfg *ConnectionConfig) (*Connection, error) {
	if cfg == nil {
		cfg = DefaultConnectionConfig()
	}
	// fill missing defaults if partial config provided
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = wsHandshakeTimeout
	}
	if cfg.PingInterval == 0 {
		cfg.PingInterval = wsPingInterval
	}
	if cfg.PongTimeout == 0 {
		cfg.PongTimeout = wsPongTimeout
	}
	if cfg.WriteTimeout == 0 {
		cfg.WriteTimeout = wsDataWriteTimeout
	}

	c := &Connection{
		relay:       relayURL,
		outgoing:    make(chan interface{}),
		incoming:    make(chan wire.SubscriptionResponse, incomingEventBufferSize),
		errors:      make(chan error),
		closeCh:     make(chan interface{}),
		readDone:    make(chan struct{}),
		config:      cfg,
		signer:      configSigner(cfg),
		subs:        make(map[string]*subDispatch),
		authSettled: make(chan struct{}),
		challenged:  make(chan struct{}),
		readLimit:   cfg.ReadLimit(),
	}

	d := websocket.Dialer{
		ReadBufferSize:    wsReadBuffer,
		WriteBufferSize:   wsWriteBuffer,
		WriteBufferPool:   wsBufferPool,
		HandshakeTimeout:  cfg.HandshakeTimeout,
		EnableCompression: cfg.EnableCompression,
		TLSClientConfig:   cfg.TLSClientConfig,
	}
	var header http.Header
	if cfg.Dial != nil {
		switch {
		case cfg.Dial.Control != nil && cfg.Dial.NetDialContext != nil:
			return nil, NewConnectionError(relayURL, "failed to connect", ErrDialControlWithDialer)
		case cfg.Dial.Control != nil:
			nd := &net.Dialer{Control: cfg.Dial.Control}
			d.NetDialContext = nd.DialContext
		default:
			d.NetDialContext = cfg.Dial.NetDialContext
		}
		header = cfg.Dial.Header
	}

	// DialContext, not Dial: the caller's deadline/cancel must bound the
	// handshake too, or a relay that accepts and then stays silent holds
	// the caller for the full HandshakeTimeout regardless.
	var err error
	c.conn, _, err = d.DialContext(ctx, relayURL.String(), header)
	if err != nil {
		return nil, NewConnectionError(relayURL, "failed to connect", err)
	}

	// The frames' own bound. With compression on, readMessage bounds the
	// inflated message too.
	frames := c.readLimit
	if cfg.skipLargeEvents {
		frames *= skipFactor // read past, not kept
	}
	c.conn.SetReadLimit(frames)
	_ = c.conn.SetReadDeadline(time.Now().Add(cfg.PongTimeout))
	c.conn.SetPongHandler(func(string) error {
		_ = c.conn.SetReadDeadline(time.Now().Add(cfg.PongTimeout))
		return nil
	})

	go c.handle(ctx)
	go c.pingLoop()

	return c, nil
}

func (c *Connection) handle(parent context.Context) {

	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer close(c.readDone)
	// The read loop ends only on a dead connection, once it has reported
	// why.
	defer c.Close()

	go func() {
		defer c.Close()

		for {
			select {
			case p := <-c.outgoing:
				c.writeMu.Lock()
				_ = c.conn.SetWriteDeadline(time.Now().Add(c.config.WriteTimeout))

				if err := c.writePacket(p); err != nil {
					c.writeMu.Unlock()
					if errors.Is(err, websocket.ErrCloseSent) {
						// The read side sent the close (a message over
						// the limit, the relay's own close): it reports
						// why and closes the connection.
						select {
						case <-c.closeCh:
						case <-ctx.Done():
						}
						return
					}
					select {
					case c.errors <- fmt.Errorf("write: %w", err):
					case <-c.closeCh:
					case <-ctx.Done():
					}
					return
				}
				c.writeMu.Unlock()

			case <-c.closeCh:
				return

			case <-ctx.Done():
				return
			}
		}
	}()

	for {
		var p wire.ClientPayload
		if err := c.readMessage(&p); err != nil {
			isPacketErr := wire.IsPacketError(err)
			switch {
			case errors.Is(err, ErrMessageTooLarge):
				select {
				case c.errors <- fmt.Errorf("read: %w (%d bytes)", err, c.readLimit):
				case <-c.closeCh:
				case <-ctx.Done():
				}
				return
			case isPacketErr:
				select {
				case c.errors <- err:
				case <-c.closeCh:
				case <-ctx.Done():
				}
			case websocket.IsCloseError(err,
				websocket.CloseAbnormalClosure,
				websocket.CloseNormalClosure,
				websocket.CloseGoingAway,
				websocket.CloseNoStatusReceived):
				select {
				case c.errors <- ErrConnectionClosed:
				case <-c.closeCh:
				case <-ctx.Done():
				}
				return
			default:
				select {
				case c.errors <- fmt.Errorf("read: %w", err):
				case <-c.closeCh:
				case <-ctx.Done():
				}
				return
			}
		} else {
			c.dispatch(p.SubscriptionResponse)
			select {
			case c.incoming <- p.SubscriptionResponse: // even once closed: it was read before
			default:
				select {
				case c.incoming <- p.SubscriptionResponse:
				case <-c.closeCh:
				case <-ctx.Done():
				}
			}
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(c.config.PongTimeout))
	}

}

// readMessage decodes the next message into p, as ReadJSON does, reading
// at most the connection's read limit of it after decompression. Over the
// limit it returns ErrMessageTooLarge, and the connection is no longer
// usable.
func (c *Connection) readMessage(p *wire.ClientPayload) error {
	_, r, err := c.conn.NextReader()
	if err != nil {
		if errors.Is(err, websocket.ErrReadLimit) {
			return ErrMessageTooLarge
		}
		return err
	}
	lr := &limitedReader{r: r, left: c.readLimit}
	var body io.Reader = lr
	head := &headWriter{}
	if c.config.skipLargeEvents {
		body = io.TeeReader(lr, head)
	}
	err = json.NewDecoder(body).Decode(p)
	if lr.over && c.config.skipLargeEvents {
		if subID, ok := head.event(); ok {
			rest := (skipFactor - 1) * c.readLimit
			n, derr := io.Copy(io.Discard, io.LimitReader(r, rest))
			if derr != nil && !errors.Is(derr, websocket.ErrReadLimit) {
				return derr
			}
			if derr == nil && n < rest {
				p.SubscriptionResponse = &skippedEvent{subID: subID}
				return nil
			}
		}
	}
	if lr.over {
		// Gorilla sends 1009 itself only for its own frame limit.
		// WriteControl may run alongside the writer.
		_ = c.conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseMessageTooBig, ""),
			time.Now().Add(time.Second))
		return ErrMessageTooLarge
	}
	if errors.Is(err, websocket.ErrReadLimit) {
		return ErrMessageTooLarge
	}
	if err == io.EOF {
		// A message that is empty, or only whitespace, as ReadJSON reports it.
		err = io.ErrUnexpectedEOF
	}
	return err
}

// writePacket writes one packet as JSON that is not escaped for HTML: "&",
// "<" and ">" go out as they are, so an event is as long here as the relay
// counts it.
func (c *Connection) writePacket(p any) error {
	b, err := jsontext.Marshal(p)
	if err != nil {
		return err
	}
	return c.conn.WriteMessage(websocket.TextMessage, b)
}

// drain ends the connection and hands f what had been read from the relay
// before that and nobody has taken yet.
func (c *Connection) drain(f func(wire.SubscriptionResponse)) {
	c.Close()
	for {
		select {
		case m := <-c.incoming:
			f(m)
			continue
		case <-c.readDone:
		}
		for {
			select {
			case m := <-c.incoming:
				f(m)
			default:
				return
			}
		}
	}
}

// headWriter keeps the start of a message: enough for an EVENT's
// subscription id (at most 64 characters, here as long as 256 bytes).
type headWriter struct{ b []byte }

func (h *headWriter) Write(p []byte) (int, error) {
	if room := 256 - len(h.b); room > 0 {
		h.b = append(h.b, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// event returns the subscription id of an EVENT message.
func (h *headWriter) event() (string, bool) {
	d := json.NewDecoder(bytes.NewReader(h.b))
	if t, err := d.Token(); err != nil || t != json.Delim('[') {
		return "", false
	}
	if t, err := d.Token(); err != nil || t != "EVENT" {
		return "", false
	}
	t, err := d.Token()
	id, ok := t.(string)
	return id, ok && err == nil
}

// limitedReader reads at most left bytes from r and then fails, recording
// that the message went over.
type limitedReader struct {
	r    io.Reader
	left int64
	over bool
}

func (l *limitedReader) Read(b []byte) (int, error) {
	if l.left <= 0 {
		// One byte more tells a message of exactly the limit from a longer one.
		var one [1]byte
		n, err := l.r.Read(one[:])
		if n > 0 {
			l.over = true
			return 0, ErrMessageTooLarge
		}
		return 0, err
	}
	if int64(len(b)) > l.left {
		b = b[:l.left]
	}
	n, err := l.r.Read(b)
	l.left -= int64(n)
	return n, err
}

func (c *Connection) pingLoop() {

	ticker := time.NewTicker(c.config.PingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.closeCh:
			return
		case <-ticker.C:
			c.writeMu.Lock()
			_ = c.conn.SetWriteDeadline(time.Now().Add(c.config.WriteTimeout))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				c.writeMu.Unlock()
				if errors.Is(err, websocket.ErrCloseSent) {
					return // as in handle: the read side reports why
				}
				select {
				case c.errors <- fmt.Errorf("ping: %w", err):
				case <-c.closeCh:
				}
				return
			}
			c.writeMu.Unlock()
		}
	}
}

// Subscribe opens a subscription and returns its ID plus a typed channel of
// just this subscription's EVENT messages, closing both the events and done
// channels at EOSE, at CLOSED, or when the connection closes. This is the
// common path for "give me the events for this filter." For a long-lived
// subscription that must keep receiving events past EOSE, or for manual
// control over the subscription ID and access to every message
// type/subscription on the connection, use SubscribeWithID + Read instead —
// don't mix the two consumption styles on the same Connection concurrently.
//
// done closes together with events, while events may still hold buffered
// EVENTs: read events until it is closed to get every one, and use done
// only to learn that the subscription ended.
func (c *Connection) Subscribe(filter *nip01.SubscriptionFilterGroup) (subID string, events <-chan *wire.EventSubscriptionResponse, done <-chan struct{}) {
	subID = uuid.NewString()
	sd := &subDispatch{
		events: make(chan *wire.EventSubscriptionResponse, incomingEventBufferSize),
		done:   make(chan struct{}),
	}

	c.subsMu.Lock()
	c.subs[subID] = sd
	c.subsMu.Unlock()

	if ok := c.SubscribeWithID(subID, filter); !ok {
		c.closeSub(subID)
	}

	return subID, sd.events, sd.done
}

func (c *Connection) SubscribeWithID(subID string, filter *nip01.SubscriptionFilterGroup) bool {

	select {
	case c.outgoing <- wire.NewRequestPacket(subID, filter):
		return true
	case <-c.closeCh:
		return false
	}
}

// dispatch fans a subscription-scoped message out to its registered
// subDispatch, if any, in addition to (not instead of) it being forwarded
// onto the shared incoming channel by the caller.
func (c *Connection) dispatch(res wire.SubscriptionResponse) {
	switch m := res.(type) {
	case *wire.EventSubscriptionResponse:
		c.subsMu.Lock()
		sd, ok := c.subs[m.SubscriptionID]
		c.subsMu.Unlock()
		if !ok {
			return
		}
		sd.send(m, c.closeCh)
	case *wire.EOSESubscriptionResponse:
		c.closeSub(m.SubscriptionID)
	case *wire.ClosedSubscriptionResponse:
		c.closeSub(m.SubscriptionID)
	case *wire.AuthChallengeResponse:
		c.handleAuthChallenge(m)
	case *wire.OkSubscriptionResponse:
		c.handleAuthResult(m)
	}
}

// handleAuthChallenge answers a relay's NIP-42 AUTH challenge if this
// Connection was constructed with a signer (ConnectionConfig's Signer or
// SigningKeyHex), mirroring the handshake huddleclient.go already does over
// its own protocol: build the kind:22242 event, sign it, send it back as an
// AUTH packet. Signing and sending happen in their own goroutine so a slow
// write never blocks the read loop that drives dispatch. With no signing
// key configured, this is a no-op -- the same anonymous behavior as today.
// Records the event's ID (authEventID) so handleAuthResult can recognize
// the relay's OK for it, and settles AuthState to Failed if signing itself
// errors, since no AUTH packet will ever go out to get an OK at all.
func (c *Connection) handleAuthChallenge(m *wire.AuthChallengeResponse) {
	if c.signer == nil {
		return
	}
	c.challengedOk.Do(func() { close(c.challenged) })
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), authSignTimeout)
		defer cancel()
		go func() {
			select {
			case <-c.closeCh:
				cancel()
			case <-ctx.Done():
			}
		}()
		event := nip42.NewAuthEvent(m.Challenge, c.relay.String())
		if err := c.signer.Sign(ctx, event); err != nil {
			c.authMu.Lock()
			c.authState = AuthStateFailed
			c.authMessage = fmt.Sprintf("signing auth event: %v", err)
			c.authMu.Unlock()
			c.authSettledOk.Do(func() { close(c.authSettled) })
			return
		}

		c.authMu.Lock()
		c.authEventID = event.ID
		c.authMu.Unlock()

		select {
		case c.outgoing <- &wire.AuthPacket{Event: event}:
		case <-c.closeCh:
		}
	}()
}

// handleAuthResult records the relay's OK for the one event this
// connection itself sent to answer an AUTH challenge (if any) -- it never
// touches the result of a caller's own Send/Publish, which that caller
// observes on Read()/Publish's own return value instead, same as before
// this existed.
func (c *Connection) handleAuthResult(ok *wire.OkSubscriptionResponse) {
	c.authMu.Lock()
	if c.authEventID == "" || ok.EventID != c.authEventID {
		c.authMu.Unlock()
		return
	}
	if ok.Accepted {
		c.authState = AuthStateSucceeded
	} else {
		c.authState = AuthStateFailed
	}
	c.authMessage = ok.Message
	c.authMu.Unlock()
	c.authSettledOk.Do(func() { close(c.authSettled) })
}

// AuthState reports this connection's current NIP-42 handshake state: see
// AuthState's own doc for what each value means. AuthMessage returns the
// relay's OK message once the state is Succeeded or Failed (the relay's
// own "auth-success" text, or its rejection reason); it is empty while the
// state is None.
func (c *Connection) AuthState() AuthState {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	return c.authState
}

func (c *Connection) AuthMessage() string {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	return c.authMessage
}

// AuthSettled closes once this connection's NIP-42 handshake resolves one
// way or the other (AuthState() becomes Succeeded or Failed) -- never, if
// SigningKeyHex was never set or the relay never challenges. A caller that
// wants to wait for the outcome should select on this alongside its own
// timeout/context, rather than poll AuthState().
func (c *Connection) AuthSettled() <-chan struct{} {
	return c.authSettled
}

// closeSub removes and closes a subscription's channels exactly once. Safe
// to call from both the normal EOSE/CLOSED dispatch path and Close()'s
// cleanup sweep, since both go through the same subsMu-guarded map.
func (c *Connection) closeSub(subID string) {
	c.subsMu.Lock()
	sd, ok := c.subs[subID]
	if ok {
		delete(c.subs, subID)
	}
	c.subsMu.Unlock()
	if ok {
		sd.close()
	}
}

// Read returns the shared channel of every incoming message type for every
// subscription on this connection — the advanced, un-demultiplexed view.
// For the common case of "just the events for one subscription," use
// Subscribe or Events instead.
func (c *Connection) Read() <-chan wire.SubscriptionResponse {
	return c.incoming
}

// Events filters Read()'s shared channel down to EVENT messages for one
// subscription ID (or all, if subID is ""). Advanced: pairs with
// SubscribeWithID when you need to retain manual control of the
// subscription ID; for the common case, use Subscribe instead, which
// doesn't require also consuming Read() yourself.
func (c *Connection) Events(subID string) <-chan *wire.EventSubscriptionResponse {
	out := make(chan *wire.EventSubscriptionResponse, incomingEventBufferSize)
	go func() {
		defer close(out)
		for {
			select {
			case res, ok := <-c.incoming:
				if !ok {
					return
				}
				ev, isEvent := res.(*wire.EventSubscriptionResponse)
				if !isEvent || (subID != "" && ev.SubscriptionID != subID) {
					continue
				}
				select {
				case out <- ev:
				case <-c.closeCh:
					return
				}
			case <-c.closeCh:
				return
			}
		}
	}()
	return out
}

// Relay reports the URL this connection was dialed against.
func (c *Connection) Relay() *url.URL {
	return c.relay
}

func (c *Connection) Send(ev *nip01.Event) bool {
	select {
	case c.outgoing <- wire.NewEventPacket(ev):
		return true
	case <-c.closeCh:
		return false
	}
}

// Publish sends ev and blocks until the relay responds OK for this event's
// ID, ctx is cancelled, or the connection errors/closes. This is the common
// path for "did my event make it." For fire-and-forget with no acceptance
// confirmation, use Send. Publish consumes from the same shared channel as
// Read(), so don't run it concurrently with your own Read() loop on the
// same Connection.
func (c *Connection) Publish(ctx context.Context, ev *nip01.Event) (*wire.OkSubscriptionResponse, error) {
	if !c.Send(ev) {
		return nil, ErrConnectionClosed
	}
	// The relay's answer may have been read just before the connection
	// ended.
	ended := func(err error) (*wire.OkSubscriptionResponse, error) {
		var found *wire.OkSubscriptionResponse
		c.drain(func(res wire.SubscriptionResponse) {
			if ok, match := res.(*wire.OkSubscriptionResponse); match && ok.EventID == ev.ID && found == nil {
				found = ok
			}
		})
		if found != nil {
			return found, nil
		}
		return nil, err
	}
	for {
		select {
		case res, ok := <-c.incoming:
			if !ok {
				return nil, ErrConnectionClosed
			}
			if okResp, match := res.(*wire.OkSubscriptionResponse); match && okResp.EventID == ev.ID {
				return okResp, nil
			}
			// Not the response we're waiting for (a NOTICE, an unrelated
			// OK, another subscription's EVENT, etc.) — keep waiting.
		case err := <-c.errors:
			if wire.IsPacketError(err) {
				return nil, err // the connection goes on
			}
			return ended(err)
		case <-c.closeCh:
			return ended(ErrConnectionClosed)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (c *Connection) CloseSubscription(subID string) bool {
	select {
	case c.outgoing <- wire.NewClosePacket(subID):
		return true
	case <-c.closeCh:
		return false
	}
}

// Outgoing exposes the raw outgoing packet channel for packet types (e.g. NIP-77
// negentropy packets) that don't have a dedicated semantic method above.
func (c *Connection) Outgoing() chan<- interface{} {
	return c.outgoing
}

func (c *Connection) Close() {

	c.closer.Do(func() {
		close(c.closeCh)
		if c.conn != nil {
			_ = c.conn.Close()
		}

		c.subsMu.Lock()
		subs := c.subs
		c.subs = make(map[string]*subDispatch)
		c.subsMu.Unlock()
		for _, sd := range subs {
			sd.close()
		}
	})

}

func (c *Connection) Errors() <-chan error {
	return c.errors
}

func (c *Connection) Closed() <-chan interface{} {
	return c.closeCh
}
