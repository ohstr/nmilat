package bunker

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"time"

	btcec "github.com/flokiorg/go-flokicoin/crypto"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip44"
	"github.com/ohstr/nmilat/nip46"
	relayclient "github.com/ohstr/nmilat/relay/client"
	"github.com/ohstr/nmilat/utils"
)

var _ nip46.Key = (*Client)(nil)

// decryptTimeout bounds decrypting one answer, which may wait on a remote
// key.
const decryptTimeout = 30 * time.Second

// ErrClosed means the Client was closed.
var ErrClosed = errors.New("bunker: client closed")

// ErrUserMismatch is a signer that signs as another user than the session
// it was resumed for.
var ErrUserMismatch = errors.New("bunker: the signer signs as another user than the session")

// ClientOptions configure Dial, Resume and NewPairing.
type ClientOptions struct {
	// Key is the app's own key for the conversation, as a key object: a
	// keys.Secret held as bytes, or a key in the caller's keyring. It
	// encrypts, decrypts and signs every request, and answers the relays'
	// NIP-42 AUTH on a pool of the client's own. Session then carries no
	// ClientKey, and Resume needs the same Key again. Set Key or ClientKey,
	// not both.
	Key nip46.Key
	// ClientKey is the app's own key for the conversation, hex or nsec.
	// Empty (and no Key) generates a fresh one; Client.Session keeps it for
	// Resume.
	ClientKey string
	// Pool, when set, carries the conversation over the caller's relay
	// pool (its TLS, dialer, AUTH signer and health) instead of
	// connections of the client's own; Close leaves it open.
	Pool *relayclient.SharedPool
	// Perms is the permission list to ask for, e.g. "sign_event:1,nip44_encrypt".
	Perms string
	// Metadata describes the app to the signer.
	Metadata *nip46.Metadata
	// Encryption is the request scheme; empty means nip46.EncryptionNIP44V2.
	Encryption string
	// OnAuthURL is called when the signer asks the user to open a URL
	// before it answers (NIP-46 auth challenge). The call keeps waiting.
	// OnAuthChallenge also says which request it is for.
	OnAuthURL func(url string)
	// OnAuthChallenge is called for an auth challenge to a request in
	// flight, with its id and method; WithAuthHandler sets a handler for
	// one call's challenges instead. The URL is as the signer sent it:
	// check it with nip46.ParseAuthURL before showing it.
	OnAuthChallenge func(AuthChallenge)
	// Logf receives relay connection messages.
	Logf func(format string, args ...any)
	// MaxMessageBytes is the largest message read from a relay on the
	// client's own pool; zero is relayclient.DefaultMaxMessageBytes. A
	// caller's Pool keeps its own.
	MaxMessageBytes int64
	// Dial, if set, is how the client's own pool dials its relays:
	// handshake headers, a custom dialer, or a Control that approves each
	// resolved address (relayclient.DialOptions). A caller's Pool keeps
	// its own.
	Dial *relayclient.DialOptions
}

// AuthChallenge is a signer asking the user to open URL before it answers
// the request RequestID, a call of Method. The call keeps waiting for the
// real answer, which comes under the same id.
type AuthChallenge struct {
	RequestID string
	Method    string
	URL       string
}

type authHandlerKey struct{}

// WithAuthHandler returns a context whose calls report their auth
// challenges to f, in place of ClientOptions.OnAuthChallenge: a caller
// waiting on one request learns of that request's approval URL only.
func WithAuthHandler(ctx context.Context, f func(AuthChallenge)) context.Context {
	return context.WithValue(ctx, authHandlerKey{}, f)
}

// pendingCall is a request in flight.
type pendingCall struct {
	method string
	answer chan *nip46.ResponseEvent
	onAuth func(AuthChallenge) // nil: ClientOptions.OnAuthChallenge
}

// Session is what Resume needs to reconnect to a paired signer without a
// new pairing secret. ClientKey is a private key: store it as one. It is
// empty when the client key was given as ClientOptions.Key.
type Session struct {
	SignerPubKey string   `json:"signer_pubkey"`
	UserPubKey   string   `json:"user_pubkey"`
	Relays       []string `json:"relays"`
	ClientKey    string   `json:"client_key"`
}

// Client signs through a remote signer over relays. It is safe for
// concurrent use. Requests go to every connected relay; the first
// response wins.
type Client struct {
	opts       ClientOptions
	key        nip46.Key
	clientPriv string // the hex form, only when the key was given or generated as one
	clientPub  string
	relays     []string
	pool       *relayclient.SharedPool
	ownPool    bool
	sub        *relayclient.Subscription
	life       context.Context
	stop       context.CancelFunc
	done       chan struct{}

	mu        sync.Mutex
	signerPub string
	userPub   string
	pending   map[string]*pendingCall
	closed    bool
	// unverified: userPub comes from a saved session (ResumeOffline) and
	// the signer has not confirmed it yet.
	unverified bool
	verifying  chan struct{} // holds a value while a Verify runs: one at a time

	// nostrconnect:// pairing state
	pairSecret string
	paired     chan struct{}
}

func newClient(signerPub string, relays []string, opts ClientOptions) (*Client, error) {
	if opts.Encryption == "" {
		opts.Encryption = nip46.EncryptionNIP44V2
	}
	if opts.Encryption != nip46.EncryptionNIP04 && opts.Encryption != nip46.EncryptionNIP44V2 {
		return nil, fmt.Errorf("%w: %q", nip46.ErrUnsupportedEncryption, opts.Encryption)
	}
	var key nip46.Key
	var clientPriv string
	switch {
	case opts.Key != nil && opts.ClientKey != "":
		return nil, errors.New("bunker: set ClientOptions.Key or ClientKey, not both")
	case opts.Key != nil:
		if err := utils.Validate32Key(opts.Key.PubKey()); err != nil {
			return nil, fmt.Errorf("bunker: invalid Key pubkey: %w", err)
		}
		key = opts.Key
	default:
		clientKey := opts.ClientKey
		if clientKey == "" {
			k, err := btcec.NewPrivateKey()
			if err != nil {
				return nil, fmt.Errorf("bunker: generate client key: %w", err)
			}
			clientKey = hex.EncodeToString(k.Serialize())
			k.Zero()
		}
		lk, err := nip46.NewLocalKey(clientKey)
		if err != nil {
			return nil, fmt.Errorf("bunker: invalid ClientKey: %w", err)
		}
		key, clientPriv = lk, lk.PrivKeyHex()
	}
	var norm []string
	for _, r := range relays {
		n, err := normalizeRelay(r)
		if err != nil {
			continue
		}
		norm = append(norm, n)
	}
	if len(norm) == 0 {
		return nil, errors.New("bunker: no usable relay")
	}
	c := &Client{
		opts:       opts,
		key:        key,
		clientPriv: clientPriv,
		clientPub:  strings.ToLower(key.PubKey()),
		relays:     norm,
		signerPub:  signerPub,
		pending:    map[string]*pendingCall{},
		done:       make(chan struct{}),
		verifying:  make(chan struct{}, 1),
		pool:       opts.Pool,
	}
	if c.pool == nil {
		logf := opts.Logf
		if logf == nil {
			logf = func(string, ...any) {}
		}
		c.pool = relayclient.NewSharedPool(relayclient.SharedPoolConfig{
			Auth: key, AuthOnChallenge: true, Logf: logf,
			Connection: &relayclient.ConnectionConfig{MaxMessageBytes: opts.MaxMessageBytes, Dial: opts.Dial},
		})
		c.ownPool = true
	}
	return c, nil
}

// start subscribes to the signer's answers until Close.
func (c *Client) start() error {
	c.life, c.stop = context.WithCancel(context.Background())
	filter := nip01.SubscriptionFilter{
		Kinds: []int{nip46.KindRequest},
		Tags:  map[string][]string{"p": {c.clientPub}},
		Since: uint64(time.Now().Add(-requestLookback).Unix()),
	}
	if c.signerPub != "" {
		filter.Authors = []string{c.signerPub}
	}
	sub, err := c.pool.Subscribe(c.life, relayclient.SubscribeRequest{
		Relays: c.relays, Filters: []nip01.SubscriptionFilter{filter},
	})
	if err != nil {
		c.stop()
		if c.ownPool {
			c.pool.Close()
		}
		close(c.done)
		return fmt.Errorf("%w: %v", ErrNoRelay, err)
	}
	c.sub = sub
	go func() {
		defer close(c.done)
		for re := range sub.Events() {
			c.onEvent(re.Event)
		}
	}()
	return nil
}

// requestLookback is how far back the answer subscription starts: answers
// are ephemeral, so only clock skew between the signer and here matters.
const requestLookback = 5 * time.Minute

// Dial pairs with the signer a bunker:// URI names: it connects, sends
// connect with the URI's secret, and fetches the user pubkey. ctx bounds
// this setup only; the Client lives until Close.
func Dial(ctx context.Context, uri string, opts ClientOptions) (*Client, error) {
	u, err := ParseURI(uri)
	if err != nil {
		return nil, err
	}
	c, err := newClient(u.SignerPubKey, u.Relays, opts)
	if err != nil {
		return nil, err
	}
	if err := c.start(); err != nil {
		return nil, err
	}
	params := []string{u.SignerPubKey, u.Secret, opts.Perms}
	if opts.Metadata != nil {
		meta, err := json.Marshal(opts.Metadata)
		if err == nil {
			params = append(params, string(meta))
		}
	}
	for len(params) > 1 && params[len(params)-1] == "" {
		params = params[:len(params)-1]
	}
	res, err := c.Call(ctx, nip46.MethodConnect, params...)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	if res != "ack" && (u.Secret == "" || res != u.Secret) {
		_ = c.Close()
		return nil, fmt.Errorf("bunker: unexpected connect result %q", res)
	}
	if err := c.fetchUserPub(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// Resume reconnects to a signer paired earlier, using the saved Session's
// client key; no connect or secret is sent.
func Resume(ctx context.Context, s Session, opts ClientOptions) (*Client, error) {
	signer, err := nip46.ParsePubKey(s.SignerPubKey)
	if err != nil {
		return nil, fmt.Errorf("bunker: invalid session signer: %w", err)
	}
	if opts.Key == nil {
		opts.ClientKey = s.ClientKey
	} else if s.ClientKey != "" {
		return nil, errors.New("bunker: the session has a ClientKey and ClientOptions a Key")
	}
	c, err := newClient(signer, s.Relays, opts)
	if err != nil {
		return nil, err
	}
	if err := c.start(); err != nil {
		return nil, err
	}
	if err := c.fetchUserPub(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	if s.UserPubKey != "" && !strings.EqualFold(s.UserPubKey, c.userPub) {
		_ = c.Close()
		return nil, fmt.Errorf("%w: it signs as %s, the session says %s", ErrUserMismatch, c.userPub, s.UserPubKey)
	}
	return c, nil
}

// ResumeOffline is Resume without asking the signer anything: it starts
// listening on the session's relays and returns at once, so an app starts
// while the signer or its relays are down. The session's UserPubKey, which
// must be set, is PubKey until the signer confirms it: the first call that
// uses the user's key (anything but ping, logout, get_public_key,
// get_relays and switch_relays) asks get_public_key first and fails with
// ErrUserMismatch for another user. Verify confirms it at once.
func ResumeOffline(s Session, opts ClientOptions) (*Client, error) {
	signer, err := nip46.ParsePubKey(s.SignerPubKey)
	if err != nil {
		return nil, fmt.Errorf("bunker: invalid session signer: %w", err)
	}
	user, err := nip46.ParsePubKey(s.UserPubKey)
	if err != nil {
		return nil, fmt.Errorf("bunker: invalid session user: %w", err)
	}
	if opts.Key == nil {
		opts.ClientKey = s.ClientKey
	} else if s.ClientKey != "" {
		return nil, errors.New("bunker: the session has a ClientKey and ClientOptions a Key")
	}
	c, err := newClient(signer, s.Relays, opts)
	if err != nil {
		return nil, err
	}
	c.userPub, c.unverified = user, true
	if err := c.start(); err != nil {
		return nil, err
	}
	return c, nil
}

// Verify asks the signer which user it signs as (get_public_key) and
// checks it is PubKey, ErrUserMismatch otherwise. A client from Dial,
// Resume or a pairing is verified already; one from ResumeOffline verifies
// on its first call that needs it, or here.
func (c *Client) Verify(ctx context.Context) error {
	if err := c.lockVerify(ctx); err != nil {
		return err
	}
	defer c.unlockVerify()
	return c.verify(ctx)
}

// lockVerify waits for a Verify that is running, until ctx ends.
func (c *Client) lockVerify(ctx context.Context) error {
	select {
	case c.verifying <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("%w (%w)", ctx.Err(), relayclient.ErrNotSent)
	case <-c.done:
		return ErrClosed
	}
}

func (c *Client) unlockVerify() { <-c.verifying }

func (c *Client) verify(ctx context.Context) error {
	res, err := c.Call(ctx, nip46.MethodGetPublicKey)
	if err != nil {
		return err
	}
	pub, err := nip46.ParsePubKey(res)
	if err != nil {
		return fmt.Errorf("bunker: signer sent an invalid pubkey: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.userPub != "" && c.userPub != pub {
		return fmt.Errorf("%w: it signs as %s, the session says %s", ErrUserMismatch, pub, c.userPub)
	}
	c.userPub, c.unverified = pub, false
	return nil
}

// needsUser reports a method whose answer depends on the user's key, which
// an unverified client confirms first.
func needsUser(method string) bool {
	switch method {
	case nip46.MethodPing, nip46.MethodLogout, nip46.MethodGetPublicKey, nip46.MethodGetRelays,
		nip46.MethodSwitchRelays, nip46.MethodConnect:
		return false
	}
	return true
}

func (c *Client) fetchUserPub(ctx context.Context) error {
	res, err := c.Call(ctx, nip46.MethodGetPublicKey)
	if err != nil {
		return err
	}
	pub, err := nip46.ParsePubKey(res)
	if err != nil {
		return fmt.Errorf("bunker: signer sent an invalid pubkey: %w", err)
	}
	c.mu.Lock()
	c.userPub = pub
	c.mu.Unlock()
	return nil
}

// Pairing waits for a signer to answer a nostrconnect:// URI.
type Pairing struct {
	c   *Client
	uri string
}

// NewPairing starts listening on relays and returns the nostrconnect://
// URI to show the user. Call Wait for the signer, or Close to give up.
func NewPairing(relays []string, opts ClientOptions) (*Pairing, error) {
	c, err := newClient("", relays, opts)
	if err != nil {
		return nil, err
	}
	if c.pairSecret, err = NewSecret(); err != nil {
		return nil, err
	}
	c.paired = make(chan struct{})

	q := url.Values{}
	for _, r := range c.relays {
		q.Add("relay", r)
	}
	q.Set("secret", c.pairSecret)
	if opts.Perms != "" {
		q.Set("perms", opts.Perms)
	}
	if m := opts.Metadata; m != nil {
		if m.Name != "" {
			q.Set("name", m.Name)
		}
		if m.Url != "" {
			q.Set("url", m.Url)
		}
		if m.Image != "" {
			q.Set("image", m.Image)
		}
	}
	uri := (&url.URL{Scheme: "nostrconnect", Host: c.clientPub, RawQuery: q.Encode()}).String()
	if err := c.start(); err != nil {
		return nil, err
	}
	// The signer's answer is ephemeral: show the URI once the relays
	// registered the subscription that catches it, or after pairingReadyWait.
	ctx, cancel := context.WithTimeout(c.life, pairingReadyWait)
	defer cancel()
	_ = c.sub.WaitAnyReady(ctx)
	return &Pairing{c: c, uri: uri}, nil
}

// pairingReadyWait bounds how long NewPairing waits for its relays to
// register the answer subscription.
const pairingReadyWait = 5 * time.Second

// Ready is closed once the pairing's relays registered the subscription
// that catches the signer's answer (or are down): NewPairing waits for it
// up to 5s, less when only some of them are late, and the URI is best shown
// after it.
func (p *Pairing) Ready() <-chan struct{} { return p.c.sub.Ready() }

// URI is the nostrconnect:// string to show.
func (p *Pairing) URI() string { return p.uri }

// Wait blocks until a signer answers the URI, then returns the Client.
// On error the pairing is closed.
func (p *Pairing) Wait(ctx context.Context) (*Client, error) {
	select {
	case <-p.c.paired:
	case <-ctx.Done():
		_ = p.c.Close()
		return nil, ctx.Err()
	case <-p.c.done:
		return nil, ErrClosed
	}
	if err := p.c.fetchUserPub(ctx); err != nil {
		_ = p.c.Close()
		return nil, err
	}
	return p.c, nil
}

// Close stops waiting.
func (p *Pairing) Close() error { return p.c.Close() }

// onEvent routes one response to its waiting call.
func (c *Client) onEvent(ev *nip01.Event) {
	// Anybody can address the client: only the signer's events are worth a
	// signature check and a decryption, which may be a remote key's.
	if signer := c.SignerPubKey(); signer != "" && !strings.EqualFold(ev.PubKey, signer) {
		return
	}
	// A caller's pool may admit unsigned events of its own: check here too.
	// A kind 24133 answer has no proof-of-work meaning, so a nonce tag on
	// it is not checked.
	if err := ev.Verify(nip01.WithoutPowCheck()); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(c.life, decryptTimeout)
	defer cancel()
	scheme := nip46.TaggedEncryption(ev)
	resp, err := nip46.ParseResponseEventWith(ctx, c.key, ev, scheme)
	if err != nil {
		if resp, err = nip46.ParseResponseEventWith(ctx, c.key, ev, nip46.OtherEncryption(scheme)); err != nil {
			return
		}
	}

	c.mu.Lock()
	if c.signerPub == "" {
		// Awaiting a nostrconnect:// answer: the signer echoes our secret.
		if c.pairSecret != "" && subtle.ConstantTimeCompare([]byte(resp.Result), []byte(c.pairSecret)) == 1 {
			c.signerPub = strings.ToLower(ev.PubKey)
			close(c.paired)
		}
		c.mu.Unlock()
		return
	}
	if !strings.EqualFold(ev.PubKey, c.signerPub) {
		c.mu.Unlock()
		return
	}
	p := c.pending[resp.RequestID]
	c.mu.Unlock()

	if u, ok := resp.AuthURL(); ok {
		if c.opts.OnAuthURL != nil {
			c.opts.OnAuthURL(u)
		}
		if p != nil {
			onAuth := p.onAuth
			if onAuth == nil {
				onAuth = c.opts.OnAuthChallenge
			}
			if onAuth != nil {
				onAuth(AuthChallenge{RequestID: resp.RequestID, Method: p.method, URL: u})
			}
		}
		return
	}
	if p != nil {
		select {
		case p.answer <- resp:
		default:
		}
	}
}

// Call sends one request and waits for its response. An error response
// comes back as a *nip46.Error. The request goes to each relay once that
// relay has registered the client's subscription, so one that is slow does
// not hold the others.
//
// Any other error matches relayclient.ErrNotSent when no relay took the
// request (with ErrNoRelay, if ctx had not ended) and
// relayclient.ErrMaybeSent when the signer may have received it, and may
// have signed or shown the user a prompt.
func (c *Client) Call(ctx context.Context, method string, params ...string) (string, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return "", ErrClosed
	}
	signer, unverified := c.signerPub, c.unverified
	c.mu.Unlock()
	if signer == "" {
		return "", errors.New("bunker: not paired yet")
	}
	if unverified && needsUser(method) {
		if err := c.verifyOnce(ctx); err != nil {
			return "", err
		}
	}

	ev, id, err := nip46.NewRequestEventWith(ctx, c.key, signer, method, params, c.opts.Encryption)
	if err != nil {
		return "", err
	}
	ch := make(chan *nip46.ResponseEvent, 1)
	onAuth, _ := ctx.Value(authHandlerKey{}).(func(AuthChallenge))
	c.mu.Lock()
	c.pending[id] = &pendingCall{method: method, answer: ch, onAuth: onAuth}
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()

	published := make(chan []relayclient.PublishResult, 1)
	go func() {
		pctx, cancel := context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(c.life, cancel)() // Close ends it
		published <- c.sub.Publish(pctx, ev)
	}()
	settled := published // nil once the results are in
	var results []relayclient.PublishResult
	// ended is cause with what is known of the publication by then.
	ended := func(cause error) error {
		if settled != nil {
			t := time.NewTimer(publishSettle)
			defer t.Stop()
			select {
			case results = <-settled:
			case <-t.C:
				return fmt.Errorf("%w (%w)", cause, relayclient.ErrMaybeSent)
			}
		}
		if relayclient.MaybeSent(results) {
			return fmt.Errorf("%w (%w)", cause, relayclient.ErrMaybeSent)
		}
		return fmt.Errorf("%w (%w)", cause, relayclient.ErrNotSent)
	}

	for {
		select {
		case results = <-settled:
			settled = nil
			if relayclient.MaybeSent(results) {
				continue // the answer may come yet
			}
			if err := ctx.Err(); err != nil {
				return "", ended(err)
			}
			var why []string
			for _, r := range results {
				why = append(why, r.Relay+": "+r.Reason)
			}
			return "", ended(fmt.Errorf("%w: %s", ErrNoRelay, strings.Join(why, "; ")))
		case resp := <-ch:
			if resp.Error != "" {
				return "", nip46.ParseError(resp.Error)
			}
			return resp.Result, nil
		case <-ctx.Done():
			return "", ended(ctx.Err())
		case <-c.done:
			return "", ended(ErrClosed)
		}
	}
}

// publishSettle is how long a call that ended waits to learn whether its
// request had gone out.
const publishSettle = time.Second

// verifyOnce runs Verify unless a concurrent call already did.
func (c *Client) verifyOnce(ctx context.Context) error {
	if err := c.lockVerify(ctx); err != nil {
		return err
	}
	defer c.unlockVerify()
	c.mu.Lock()
	unverified := c.unverified
	c.mu.Unlock()
	if !unverified {
		return nil
	}
	return c.verify(ctx)
}

// PubKey is the user pubkey the signer signs as.
func (c *Client) PubKey() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.userPub
}

// SignerPubKey is the pubkey the signer talks on.
func (c *Client) SignerPubKey() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.signerPub
}

// Session is what Resume needs to reconnect later.
func (c *Client) Session() Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Session{SignerPubKey: c.signerPub, UserPubKey: c.userPub, Relays: append([]string(nil), c.relays...), ClientKey: c.clientPriv}
}

// RelayStatuses reports each of the client's relays' connection state, in
// the order of its relays.
func (c *Client) RelayStatuses() []RelayStatus {
	health := map[string]relayclient.RelayHealth{}
	for _, h := range c.pool.Health() {
		health[h.URL] = h
	}
	out := make([]RelayStatus, 0, len(c.relays))
	for _, r := range c.relays {
		st := RelayStatus{URL: r, Connecting: true}
		if n, err := utils.NormalizeRelayURL(r); err == nil {
			if h, ok := health[n]; ok {
				st.Connected, st.Connecting = h.Connected, !h.Connected && h.Since.IsZero()
			}
		}
		out = append(out, st)
	}
	return out
}

// Ping checks the signer answers.
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.Call(ctx, nip46.MethodPing)
	return err
}

// Logout ends the session on the signer's side.
func (c *Client) Logout(ctx context.Context) error {
	_, err := c.Call(ctx, nip46.MethodLogout)
	return err
}

// Sign signs ev in place. The signed event is verified and must match
// what was sent.
func (c *Client) Sign(ctx context.Context, ev *nip01.Event) error {
	draft := *ev
	draft.ID, draft.Sig = "", ""
	draft.PubKey = c.PubKey()
	if draft.Tags == nil {
		draft.Tags = [][]string{}
	}
	evJSON, err := json.Marshal(&draft)
	if err != nil {
		return err
	}
	result, err := c.Call(ctx, nip46.MethodSignEvent, string(evJSON))
	if err != nil {
		return err
	}
	var signed nip01.Event
	if err := json.Unmarshal([]byte(result), &signed); err != nil {
		return fmt.Errorf("bunker: malformed signed event: %w", err)
	}
	// The signature is checked, not a nonce tag's target: proof of work is
	// the caller's to mine and check, not the signer's.
	if err := signed.Verify(nip01.WithoutPowCheck()); err != nil {
		return fmt.Errorf("bunker: signer returned an invalid event: %w", err)
	}
	if signed.Kind != draft.Kind || signed.Content != draft.Content || signed.CreatedAt != draft.CreatedAt ||
		!reflect.DeepEqual(signed.Tags, draft.Tags) || !strings.EqualFold(signed.PubKey, draft.PubKey) {
		return errors.New("bunker: signer returned a different event than requested")
	}
	*ev = signed
	return nil
}

// Encrypt asks the signer to encrypt plaintext to peerPubKey.
func (c *Client) Encrypt(ctx context.Context, scheme, peerPubKey, plaintext string) (string, error) {
	method, err := nip46.MethodFor(scheme, true)
	if err != nil {
		return "", err
	}
	return c.Call(ctx, method, peerPubKey, plaintext)
}

// Decrypt asks the signer to decrypt ciphertext from peerPubKey.
func (c *Client) Decrypt(ctx context.Context, scheme, peerPubKey, ciphertext string) (string, error) {
	method, err := nip46.MethodFor(scheme, false)
	if err != nil {
		return "", err
	}
	return c.Call(ctx, method, peerPubKey, ciphertext)
}

// MessageKeys asks the signer for the keys that open one NIP-44 payload
// exchanged with peerPubKey. Most remote signers don't offer it.
func (c *Client) MessageKeys(ctx context.Context, peerPubKey, payload string) (nip44.Keys, error) {
	res, err := c.Call(ctx, nip46.MethodNIP44MessageKeys, peerPubKey, payload)
	if err != nil {
		return nip44.Keys{}, err
	}
	var keys nip44.Keys
	if err := json.Unmarshal([]byte(res), &keys); err != nil {
		return nip44.Keys{}, fmt.Errorf("bunker: malformed nip44_message_keys result: %w", err)
	}
	return keys, nil
}

// Close disconnects. Pending calls fail with ErrClosed.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	if c.sub != nil {
		c.stop()
		c.sub.Close()
		<-c.done
	}
	if c.ownPool {
		c.pool.Close()
	}
	return nil
}
