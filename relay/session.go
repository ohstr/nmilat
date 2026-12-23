package relay

import (
	"compress/flate"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"github.com/ohstr/nmilat/internal/jsontext"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip11"
	"github.com/ohstr/nmilat/nip42"
	"github.com/ohstr/nmilat/nip43"
	"github.com/ohstr/nmilat/nip77"
	"github.com/ohstr/nmilat/nipOA"
	"github.com/ohstr/nmilat/relay/ratelimit"
	"github.com/ohstr/nmilat/search"
	"github.com/ohstr/nmilat/utils"
	"github.com/ohstr/nmilat/wire"
	"github.com/rs/zerolog"
)

const (
	wsReadBuffer       = 1024
	wsWriteBuffer      = 1024
	wsDefaultReadLimit = 1_101_005

	// slowSendWarnThreshold is how long a single sendPacket call may take
	// before it's logged as a warning -- surfaces a backed-up outgoing
	// pipe (see PR #19), which previously had no observable signal at
	// all. Several multiples of the poll interval, to avoid firing on
	// ordinary jitter.
	slowSendWarnThreshold = 250 * time.Millisecond
)

var (
	wsDefaultAllowedOrigins = []string{"*"}
	wsBufferPool            = new(sync.Pool)
	ErrSessionClosed        = errors.New("session closed")
	ErrRateLimited          = errors.New("rate-limited: too many concurrent tasks")

	// writeWarnSampler caps slow/failed write warnings relay-wide, so one
	// stuck peer can't flood the log; metrics still count every occurrence.
	writeWarnSampler = &zerolog.BurstSampler{Burst: 10, Period: time.Minute}
)

type sessionContextKey struct{}

// MembershipStatus records a single authenticated identity's NIP-43
// standing on a connection.
type MembershipStatus uint8

const (
	// MembershipNone means the pubkey authenticated (NIP-42) but holds no
	// NIP-43 membership -- the common case on a relay that hasn't enabled
	// membership enforcement, or for a non-member on one that has.
	MembershipNone MembershipStatus = iota
	// MembershipActive means the pubkey is a direct, explicitly-enrolled
	// NIP-43 member.
	MembershipActive
	// MembershipVirtual means access was derived from an owner's active
	// membership (NIP-AA), not from the pubkey's own enrollment.
	MembershipVirtual
)

func (m MembershipStatus) String() string {
	switch m {
	case MembershipActive:
		return "active"
	case MembershipVirtual:
		return "virtual"
	default:
		return "none"
	}
}

// AuthedIdentity records one pubkey authenticated on this connection via
// NIP-42, plus the membership status resolved for it at AUTH time.
//
// Membership status is resolved once, when the identity is added, and
// never re-checked for the rest of the connection's life -- this follows
// NIP-AA's own revocation wording ("virtual membership is checked on each
// new connection, not cached across reconnects... the relay does not
// proactively expire mid-session"), and is also this design's main
// performance property: every REQ/EVENT membership check thereafter is a
// read of this connection's own (at most a handful of entries) identity
// list, never a lookup against the shared, cross-connection membership
// cache.
type AuthedIdentity struct {
	Pubkey     string
	Membership MembershipStatus

	// Owner and Conditions are populated only when Membership ==
	// MembershipVirtual. Owner is the NIP-43-member pubkey this virtual
	// membership was derived from. Conditions is the already-verified
	// NIP-OA credential's parsed conditions, retained so optional per-event
	// kind enforcement (a later phase) never has to re-verify a signature
	// -- it's a nil pointer, not a zero-value struct, so plain NIP-43
	// active members and non-AA connections carry no incremental memory
	// for this field at all.
	Owner      string
	Conditions *nipOA.Conditions
}

type Session struct {
	id   int64
	conn *websocket.Conn

	wg sync.WaitGroup

	writeMu sync.Mutex

	negMu              sync.Mutex
	negentropySessions map[string]*nip77.Negentropy

	challenge string

	// identityMu protects primary/extra. A connection's own packet
	// processing is single-goroutine (see receiveMessages), so nothing
	// internal to normal packet handling actually contends on this lock;
	// it exists for cross-goroutine readers added by a later phase (e.g.
	// owner-scoped session enumeration/termination, which reads another
	// connection's Session from outside that connection's own goroutine).
	identityMu sync.RWMutex

	// primary is the first pubkey authenticated on this connection, stored
	// by value so the overwhelmingly common case -- zero or one identity,
	// no NIP-AA -- costs no heap allocation beyond Session's own. extra
	// holds any additional identities (a second, third, ... AUTH on the
	// same connection, e.g. a human's own key plus one or more agent keys)
	// and stays nil until that actually happens.
	primary AuthedIdentity
	extra   []AuthedIdentity

	*SessionContext
}

type SessionContext struct {
	subscriptions      *SubscriptionsMap
	store              *EventStore
	info               *ClientInfo
	config             *SessionConfig
	limitation         *nip11.Limitation
	relayURL           string
	selfPubkey         string
	storeLimiter       chan struct{}
	SearchService      search.Searcher
	VerificationWorker *ProfileVerificationWorker

	// membership resolves NIP-43 active-member status. nil means NIP-43 is
	// not configured on this relay -- every method on *MembershipService is
	// nil-safe and reports "not a member" unconditionally, so call sites
	// never need their own nil check before calling it. Populated for real
	// by a later phase.
	membership *MembershipService

	// groups resolves NIP-29 group existence/admin/membership/visibility
	// status, the same nil-safe way membership resolves NIP-43 status.
	// Always non-nil in practice (see SessionHandler.groups); nil only in a
	// test that constructs a SessionContext directly without wiring one in.
	groups *GroupsService

	// presence holds the KindPresence statuses its handler's connections
	// published; nil outside a SessionHandler.
	presence *presenceStatuses

	*replyer
}

func NewSessionContext(store *EventStore, info *ClientInfo, cfg *nip11.Metadata, searchService search.Searcher, vWorker *ProfileVerificationWorker, sessCfg *SessionConfig) *SessionContext {
	if sessCfg == nil {
		sessCfg = defaultSessionConfig()
	}
	// sessCfg is shared by every session on the handler, so fill defaults
	// on a per-session copy rather than writing into the caller's struct.
	if sessCfg.OutgoingBufferSize <= 0 || sessCfg.MaxConcurrentStoreTasks <= 0 {
		c := *sessCfg
		if c.OutgoingBufferSize <= 0 {
			c.OutgoingBufferSize = defaultOutgoingBufferSize
		}
		if c.MaxConcurrentStoreTasks <= 0 {
			c.MaxConcurrentStoreTasks = defaultMaxConcurrentStoreTasks
		}
		sessCfg = &c
	}
	subs := NewSubscriptions(&cfg.Limitation)
	subs.obs = sessCfg.Observer
	return &SessionContext{
		store:              store,
		subscriptions:      subs,
		info:               info,
		config:             sessCfg,
		limitation:         &cfg.Limitation,
		relayURL:           cfg.URL,
		selfPubkey:         cfg.Self,
		storeLimiter:       make(chan struct{}, sessCfg.MaxConcurrentStoreTasks),
		SearchService:      searchService,
		VerificationWorker: vWorker,
		replyer: &replyer{
			incoming: make(chan wire.SubscriptionResponse, sessCfg.OutgoingBufferSize),
			closeCh:  make(chan interface{}),
		},
	}
}

// clientIP is the connection's rate-limit key, "" when it has none.
func (sc *SessionContext) clientIP() string {
	if sc.info == nil {
		return ""
	}
	return sc.info.IP
}

func (sc *SessionContext) executeStoreTask(ctx context.Context, task Task) {
	select {
	case sc.storeLimiter <- struct{}{}:
		go func() {
			defer func() {
				<-sc.storeLimiter
			}()
			defer utils.RecoverPanic(sc.config.Logger)
			sc.store.Execute(ctx, task)
		}()
	case <-ctx.Done():
		task.Done(ctx.Err())
	case <-sc.closeCh:
		task.Done(ErrSessionClosed)
	default:
		task.Done(ErrRateLimited)
	}
}

func NewSession(id int64, conn *websocket.Conn, sc *SessionContext, maxMessageLength int64) *Session {

	s := &Session{
		id:                 id,
		conn:               conn,
		SessionContext:     sc,
		negentropySessions: make(map[string]*nip77.Negentropy),
	}

	// Gorilla reads without a limit at zero or less, so neither may stand.
	// The upgrader offers no compression, so this bounds the message too.
	if maxMessageLength <= 0 {
		maxMessageLength = wsDefaultReadLimit
	}
	conn.SetReadLimit(maxMessageLength)

	if sc.config.PongTimeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(sc.config.PongTimeout))
	} else {
		var zero time.Time
		_ = conn.SetReadDeadline(zero)
	}
	conn.SetPongHandler(func(string) error {
		if sc.config.PongTimeout > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(sc.config.PongTimeout))
		} else {
			var zero time.Time
			_ = conn.SetReadDeadline(zero)
		}
		return nil
	})

	if sc.config.PingInterval > 0 {
		s.wg.Add(1)
		go s.pingLoop()
	}

	return s
}

// ID returns this session's server-assigned identifier.
func (s *Session) ID() int64 {
	return s.id
}

// AuthedPubkey returns the first pubkey this session authenticated as via
// NIP-42, or "" if it has not authenticated. A connection may hold more
// than one authenticated identity (see addIdentity) -- this returns only
// the first, which is all plain NIP-42 (no NIP-43/NIP-AA) ever produces.
// Callers that need a specific pubkey's own status should use
// IdentityMembership; callers that need "does anything on this connection
// hold membership" should use HasMembership.
func (s *Session) AuthedPubkey() string {
	s.identityMu.RLock()
	defer s.identityMu.RUnlock()
	return s.primary.Pubkey
}

// addIdentity records or updates id's status on this connection. If id's
// pubkey already has an identity here (a second AUTH for the same pubkey
// on the same connection -- e.g. NIP-AA's "replace the stored credential,
// never combine" rule for an agent re-authenticating with a different
// auth tag), it is overwritten in place, never appended as a duplicate.
func (s *Session) addIdentity(id AuthedIdentity) {
	s.identityMu.Lock()
	defer s.identityMu.Unlock()

	if s.primary.Pubkey == "" || s.primary.Pubkey == id.Pubkey {
		s.primary = id
		return
	}
	for i := range s.extra {
		if s.extra[i].Pubkey == id.Pubkey {
			s.extra[i] = id
			return
		}
	}
	s.extra = append(s.extra, id)
}

// HasMembership reports whether any authenticated identity on this
// connection holds active or virtual NIP-43 membership. This is the
// REQ/COUNT gate: per NIP-AA, such requests pass "if at least one
// authenticated pubkey on the connection holds active or virtual
// membership."
func (s *Session) HasMembership() bool {
	s.identityMu.RLock()
	defer s.identityMu.RUnlock()

	if s.primary.Membership != MembershipNone {
		return true
	}
	for _, id := range s.extra {
		if id.Membership != MembershipNone {
			return true
		}
	}
	return false
}

// grantActiveMembership marks pubkey's identities on this connection as
// direct members, reporting whether any changed.
func (s *Session) grantActiveMembership(pubkey string) bool {
	s.identityMu.Lock()
	defer s.identityMu.Unlock()

	changed := false
	if s.primary.Pubkey == pubkey && s.primary.Membership == MembershipNone {
		s.primary.Membership = MembershipActive
		changed = true
	}
	for i := range s.extra {
		if s.extra[i].Pubkey == pubkey && s.extra[i].Membership == MembershipNone {
			s.extra[i].Membership = MembershipActive
			changed = true
		}
	}
	return changed
}

// revokeActiveMembership drops pubkey's direct NIP-43 membership on this
// connection, reporting whether it held one. Virtual (NIP-AA) identities
// are left alone: NIP-AA checks them per connection, not mid-session.
func (s *Session) revokeActiveMembership(pubkey string) bool {
	s.identityMu.Lock()
	defer s.identityMu.Unlock()

	changed := false
	if s.primary.Pubkey == pubkey && s.primary.Membership == MembershipActive {
		s.primary.Membership = MembershipNone
		changed = true
	}
	for i := range s.extra {
		if s.extra[i].Pubkey == pubkey && s.extra[i].Membership == MembershipActive {
			s.extra[i].Membership = MembershipNone
			changed = true
		}
	}
	return changed
}

// IdentityMembership looks up pubkey's own status among this connection's
// authenticated identities. This is the EVENT gate: per NIP-AA, the relay
// "MUST verify event.pubkey is authenticated on the connection AND holds
// active or virtual membership" -- never falling back to another
// identity's status. An event signed by a pubkey that never itself
// authenticated on this connection reports ok=false, even if some other
// pubkey on the same connection is a member.
func (s *Session) IdentityMembership(pubkey string) (AuthedIdentity, bool) {
	s.identityMu.RLock()
	defer s.identityMu.RUnlock()

	if s.primary.Pubkey == pubkey {
		return s.primary, true
	}
	for _, id := range s.extra {
		if id.Pubkey == pubkey {
			return id, true
		}
	}
	return AuthedIdentity{}, false
}

// HasOwnerIdentity reports whether any virtual identity on this connection
// was derived from owner. Used by owner-scoped session enumeration (a
// later phase), not the request/event hot path.
func (s *Session) HasOwnerIdentity(owner string) bool {
	s.identityMu.RLock()
	defer s.identityMu.RUnlock()

	if s.primary.Membership == MembershipVirtual && s.primary.Owner == owner {
		return true
	}
	for _, id := range s.extra {
		if id.Membership == MembershipVirtual && id.Owner == owner {
			return true
		}
	}
	return false
}

// Identities returns a defensive copy of every identity authenticated on
// this connection (at most a handful of entries in practice) -- for
// admin/audit use, not the hot path.
func (s *Session) Identities() []AuthedIdentity {
	s.identityMu.RLock()
	defer s.identityMu.RUnlock()

	if s.primary.Pubkey == "" {
		return nil
	}
	out := make([]AuthedIdentity, 0, 1+len(s.extra))
	out = append(out, s.primary)
	out = append(out, s.extra...)
	return out
}

// Info returns the client metadata (remote address, User-Agent, Origin,
// Host) captured when this session's connection was established.
func (s *Session) Info() *ClientInfo {
	return s.info
}

// SendEvents answers subID with events in the given order, for a
// RequestHandler that ranks its own results (NIP-50: best match first).
// It closes any open subscription with that id, since this REQ replaces
// it, and withholds events from private NIP-29 groups the session can't
// read and recipient-only kinds not addressed to it, as a store query
// would. Follow it with SendEOSE. Safe to call from another goroutine.
func (s *Session) SendEvents(subID string, events []*nip01.Event) {
	s.subscriptions.Close(subID)
	for _, ev := range events {
		if s.groups.deniedPrivateGroupEvent(s, ev) || s.config.deniedRecipientOnlyEvent(s, ev) {
			continue
		}
		s.reply(&wire.EventSubscriptionResponse{SubscriptionID: subID, Event: ev})
	}
}

// SendEOSE ends the stored events sent under subID. A handler answering
// with SendEvents opens no live tail, so nothing follows it.
func (s *Session) SendEOSE(subID string) {
	s.reply(&wire.EOSESubscriptionResponse{SubscriptionID: subID})
}

func (s *Session) Recv(ctx context.Context) error {

	var payload wire.RelayPayload
	err := s.conn.ReadJSON(&payload)

	if err != nil { // other exception
		if websocket.IsCloseError(err,
			websocket.CloseAbnormalClosure,
			websocket.CloseNormalClosure,
			websocket.CloseGoingAway,
			websocket.CloseNoStatusReceived,
		) {
			return ErrSessionClosed
		} else if websocket.IsCloseError(err, websocket.CloseMessageTooBig) {
			return fmt.Errorf("client sent an event that is too large")
		} else if ok := IsPacketError(err); ok {
			s.config.observer().Message(MsgMalformed)
			s.reply(&wire.NoticeSubscriptionResponse{
				Message: fmt.Sprintf("invalid request: %s", err.Error()),
			})
			return nil
		}
		return fmt.Errorf("unexpected error while processing payload: %w", err)
	}

	if err := s.ProcessPacket(ctx, payload.Packet); err != nil {
		return fmt.Errorf("failed to process payload: %w", err)
	}

	return nil
}

func (s *Session) Start(parent context.Context) error {
	defer s.Close()

	ctx, cancel := context.WithCancel(context.WithValue(parent, sessionContextKey{}, s))
	defer cancel()

	go func() {
		defer cancel()
		s.handleOutgoingMessages(ctx)
	}()

	// Send the NIP-42 AUTH challenge on every connection, unconditionally
	// -- not just when AuthRequired is on. AuthRequired is the only thing
	// that ever triggered a challenge before this, but it's relay-wide:
	// turning it on to make a restricted REQ authenticatable (NIP-43
	// MembershipRequired at processRequest, or NIP-29's
	// deniedPrivateGroupFilter) also gates every EVENT (processEvent),
	// blocking whatever writes are meant to stay open (e.g. kind:9007
	// group creation). With it off, neither of those REQ-time gates could
	// ever be satisfied -- nothing else ever sent a challenge for an
	// unauthenticated connection to answer. Other community relays send
	// this unconditionally on every connection for exactly this reason:
	// individual resources decide
	// afterward whether to require the result; the challenge itself is
	// never withheld. An anonymous-only relay is unaffected -- nothing
	// requires a response to a challenge nobody needs.
	s.challenge = nip42.NewChallenge()
	s.reply(&wire.AuthChallengeResponse{Challenge: s.challenge})

	return s.receiveMessages(ctx)
}

func (s *Session) handleOutgoingMessages(ctx context.Context) {
	for {
		select {
		case packet := <-s.incoming:
			if err := s.sendPacket(packet); err != nil {
				return
			}

		case <-ctx.Done():
			return

		case <-s.closed():
			return
		}
	}
}

func (s *Session) sendPacket(packet wire.SubscriptionResponse) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.config.DataWriteTimeout > 0 {
		_ = s.conn.SetWriteDeadline(time.Now().Add(s.config.DataWriteTimeout))
	} else {
		var zero time.Time
		_ = s.conn.SetWriteDeadline(zero)
	}

	start := time.Now()
	// Not WriteJSON, which escapes "&", "<" and ">" for HTML: a frame is no
	// longer than what it carries.
	b, err := jsontext.Marshal(packet)
	if err == nil {
		err = s.conn.WriteMessage(websocket.TextMessage, b)
	}
	elapsed := time.Since(start)
	s.config.observer().Sent(elapsed, err != nil)
	if elapsed > slowSendWarnThreshold && err == nil {
		// Successful but slow: no error, but something (most likely a
		// slow-reading peer) backed this up well past ordinary jitter.
		s.writeWarn().
			Int64("session", s.id).
			Str("remote", s.info.RemoteAddr).
			Str("packet_type", fmt.Sprintf("%T", packet)).
			Dur("elapsed", elapsed).
			Int("outgoing_queue_len", len(s.incoming)).
			Msg("sendPacket was slow -- possible backpressure on this connection")
	}
	if err != nil {
		if peerGone(err) {
			s.config.Logger.Debug().
				Int64("session", s.id).
				Str("remote", s.info.RemoteAddr).
				Str("packet_type", fmt.Sprintf("%T", packet)).
				Err(err).
				Msg("sendPacket: peer already gone")
		} else if shouldLogError(err) {
			s.writeWarn().
				Int64("session", s.id).
				Str("remote", s.info.RemoteAddr).
				Str("packet_type", fmt.Sprintf("%T", packet)).
				Err(err).
				Msg("sendPacket failed")
		}
		return err
	}

	return nil
}

// writeWarn starts a write-path warning, rate-limited by writeWarnSampler.
func (s *Session) writeWarn() *zerolog.Event {
	l := s.config.Logger.Sample(writeWarnSampler)
	return l.Warn()
}

func (s *Session) writeControl(messageType int, data []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	var deadline time.Time
	if s.config.ControlWriteTimeout > 0 {
		deadline = time.Now().Add(s.config.ControlWriteTimeout)
	}
	_ = s.conn.SetWriteDeadline(deadline)
	if err := s.conn.WriteControl(messageType, data, deadline); err != nil {
		// Ignore errors if connection is already closed/closing
		if errors.Is(err, websocket.ErrCloseSent) || errors.Is(err, net.ErrClosed) {
			return err
		}
		if peerGone(err) {
			s.config.Logger.Debug().
				Int64("session", s.id).
				Str("remote", s.info.RemoteAddr).
				Str("frame", controlFrameName(messageType)).
				Err(err).
				Msg("writeControl: peer already gone")
			return err
		}
		if shouldLogError(err) {
			s.writeWarn().
				Int64("session", s.id).
				Str("remote", s.info.RemoteAddr).
				Str("frame", controlFrameName(messageType)).
				Err(err).
				Msg("writeControl failed")
		}
		return err
	}
	return nil
}

func (s *Session) receiveMessages(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return nil

		case <-s.closed():
			return nil

		default:
			if err := s.Recv(ctx); err != nil {
				if errors.Is(err, ErrSessionClosed) {
					s.config.Logger.Debug().
						Int64("session", s.id).
						Str("remote", s.info.RemoteAddr).
						Msg("session closed by peer")
					return nil
				}
				return err
			}
		}
	}
}

func (s *Session) Close() {
	s.closeOnce.Do(func() {
		s.subscriptions.StopAll()
		closePayload := websocket.FormatCloseMessage(websocket.CloseNormalClosure, "")
		if err := s.writeControl(websocket.CloseMessage, closePayload); err != nil {
			// writeControl already reported it, at the level it deserves.
			if !errors.Is(err, websocket.ErrCloseSent) && !errors.Is(err, net.ErrClosed) {
				s.config.Logger.Debug().Err(err).
					Int64("session", s.id).
					Str("remote", s.info.RemoteAddr).
					Msg("failed to send close control frame")
			}
		} else if s.config.CloseGracePeriod > 0 {
			_ = s.awaitPeerClose()
		}
		close(s.closeCh)
		_ = s.conn.Close()

		s.negMu.Lock()
		s.negentropySessions = nil
		s.negMu.Unlock()
	})
	s.wg.Wait()
}

func (s *Session) closed() <-chan interface{} {
	return s.closeCh
}

func (s *Session) awaitPeerClose() error {
	deadline := time.Now().Add(s.config.CloseGracePeriod)
	if err := s.conn.SetReadDeadline(deadline); err != nil {
		return err
	}
	for {
		if _, _, err := s.conn.NextReader(); err != nil {
			var netErr net.Error
			switch {
			case errors.Is(err, net.ErrClosed):
				return nil
			case errors.As(err, &netErr) && netErr.Timeout():
				return nil
			case websocket.IsCloseError(err,
				websocket.CloseNormalClosure,
				websocket.CloseGoingAway,
				websocket.CloseNoStatusReceived,
				websocket.CloseAbnormalClosure):
				return nil
			default:
				return err
			}
		}
	}
}

type ClientInfo struct {
	RemoteAddr string
	// IP is the client's rate-limit key (ratelimit.Limiter.ClientIP), set
	// only when SessionConfig.RateLimiter is.
	IP string

	HTTP struct {
		UserAgent string
		Origin    string
		Host      string
	}
}

type SessionHandler struct {
	store         *EventStore
	sessions      sync.Map
	relayMetadata *nip11.Metadata
	config        *SessionConfig
	nextSessID    int64
	sessionCount  atomic.Int64
	searchService search.Searcher

	// VerificationWorker processes NIP-05/LUD-16 profile verification jobs.
	// NewSessionHandler constructs it but does not start it — call
	// VerificationWorker.Start(n) yourself before serving traffic, or use
	// relay.New, which starts it with a default worker count automatically.
	VerificationWorker *ProfileVerificationWorker

	// membership resolves NIP-43 membership status, shared across every
	// Session this handler serves (each Session's own SessionContext.membership
	// points at this same instance -- see ServeHTTP). Always non-nil;
	// whether NIP-43 is actually "on" is governed separately by
	// relayMetadata.Self (relay-authored-kind enforcement,
	// see capabilities.go) and relayMetadata.Limitation.MembershipRequired
	// (the REQ/EVENT access gate).
	membership *MembershipService

	// groups hosts NIP-29 groups, shared across every Session this handler
	// serves (each Session's own SessionContext.groups points at this same
	// instance -- see ServeHTTP). Always non-nil, mirroring membership
	// above; nip29/relayreg (blank-imported separately) governs NIP-11
	// declaration and structural validation of the group-related event
	// kinds, not whether group hosting itself is active.
	groups *GroupsService

	// presence is each connected pubkey's latest KindPresence status.
	presence *presenceStatuses
}

// NewSessionHandler constructs a SessionHandler ready to be used as an
// http.Handler. Note: the returned handler's VerificationWorker is
// constructed but not started — call VerificationWorker.Start(n) before
// serving traffic if profile verification should run, or use relay.New,
// which does this for you.
func NewSessionHandler(store *EventStore, relayMetadata *nip11.Metadata, searchService search.Searcher, opts ...SessionOption) *SessionHandler {
	cfg := defaultSessionConfig()
	for _, opt := range opts {
		opt(cfg)
	}

	membership := NewMembershipService(store)
	if err := membership.LoadFromStore(); err != nil {
		// Non-fatal: worst case the cache starts empty and catches up via
		// Join/Leave/ReplaceFromEvent as traffic arrives, rather than
		// failing relay startup over a membership-cache warm-up hiccup.
		cfg.Logger.Error().Err(err).Msg("failed to load NIP-43 membership cache at startup")
	}

	groups := NewGroupsService(store)
	if relayMetadata != nil {
		groups.SetRelayAdmins(relayMetadata.Self)
	}
	if cfg.GroupsModerationPolicy != nil {
		groups.setPolicy(cfg.GroupsModerationPolicy)
	}
	if cfg.GroupsRoleDescriptions != nil {
		groups.setRoleDescriptions(cfg.GroupsRoleDescriptions)
	}
	if err := groups.LoadFromStore(); err != nil {
		// Non-fatal, for the same reason as the membership cache above.
		cfg.Logger.Error().Err(err).Msg("failed to load NIP-29 groups cache at startup")
	}
	if relayMetadata != nil {
		// Groups created before roles were published, or under another
		// policy, get a current kind:39003 and kind:39001 under the policy
		// WithGroupsModerationPolicy set; unchanged ones are skipped.
		groups.setSigner(relayMetadata.Self, cfg.PrivKey)
		groups.publishAllRoles(context.Background())
		groups.publishAllAdmins(context.Background())
	}

	// Not fatal: a relay that only ever hosts public groups works fine
	// without relayMetadata.URL. But NIP-42 AUTH validates a client's
	// "relay" tag against exactly this field (nip42.ValidateAuthEvent),
	// and a freshly created NIP-29 group defaults to private+closed -- so
	// an operator who enables group hosting without also setting it gets
	// a relay where AUTH silently fails its relay-tag check on every
	// connection, and every private group ends up invisible even to its
	// own creator (ncli groups show/list come back exactly as empty as
	// "this group doesn't exist"). Warn once at startup rather than
	// leaving that to be discovered the hard way.
	if nip29Registered() && relayMetadata != nil && relayMetadata.URL == "" {
		cfg.Logger.Warn().Msg("NIP-29 group hosting is enabled but nip11.url is not set: NIP-42 AUTH will fail its relay-tag check on every connection, so a private group (the default on creation) will be invisible even to its own creator. Set nip11.url to this relay's own canonical address (e.g. wss://relay.example.com).")
	}
	warnMissingIndexes(cfg, store, searchService != nil)

	sh := &SessionHandler{
		store:              store,
		sessions:           sync.Map{},
		relayMetadata:      relayMetadata,
		config:             cfg,
		searchService:      searchService,
		VerificationWorker: NewProfileVerificationWorker(store, cfg.Verification),
		membership:         membership,
		groups:             groups,
		presence:           &presenceStatuses{},
	}
	membership.onRemove = sh.revokeMembership
	membership.onAdd = sh.grantMembership
	membership.onChange = sh.publishMembershipList
	return sh
}

func (sh *SessionHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {

	if r.Header.Get("Accept") == nip11.ContentTypeHeader {
		metadata := sh.relayMetadata
		if nip29Registered() {
			// A shallow copy, never a mutation of sh.relayMetadata itself
			// -- that value is shared, long-lived config state, read
			// concurrently by every other request this handler serves.
			withNIP29 := *sh.relayMetadata
			withNIP29.NIP29 = &nip11.NIP29Capabilities{Subgroups: true}
			metadata = &withNIP29
		}
		nip11.NewHandler(metadata, sh.SupportedNIPs()).ServeHTTP(w, r)
		return
	}

	var clientIP string
	if lim := sh.config.RateLimiter; lim != nil {
		clientIP = lim.ClientIP(r)
		release, ok := lim.OpenConn(clientIP)
		if !ok {
			http.Error(w, ratelimit.ConnMessage, http.StatusTooManyRequests)
			return
		}
		defer release()
	}

	upgrader := websocket.Upgrader{
		ReadBufferSize:  wsReadBuffer,
		WriteBufferSize: wsWriteBuffer,
		WriteBufferPool: wsBufferPool,
		CheckOrigin:     wsHandshakeValidator(sh.config.AllowedOrigins, sh.config.Logger),
	}

	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		sh.config.Logger.Debug().Err(err).Str("remote", r.RemoteAddr).Msg("websocket upgrade failed")
		return
	}

	_ = ws.SetCompressionLevel(flate.BestSpeed)

	info := &ClientInfo{
		RemoteAddr: ws.RemoteAddr().String(),
		IP:         clientIP,
		HTTP: struct {
			UserAgent string
			Origin    string
			Host      string
		}{
			UserAgent: r.Header.Get("User-Agent"),
			Origin:    r.Header.Get("Origin"),
			Host:      r.Host,
		},
	}

	sessID := atomic.AddInt64(&sh.nextSessID, 1)

	sc := NewSessionContext(sh.store, info, sh.relayMetadata, sh.searchService, sh.VerificationWorker, sh.config)
	sc.membership = sh.membership
	sc.groups = sh.groups
	sc.presence = sh.presence
	session := NewSession(sessID, ws, sc, sh.relayMetadata.Limitation.MaxMessageLength)
	sh.sessions.Store(sessID, session)
	sh.sessionCount.Add(1)
	sh.config.observer().SessionOpened()
	defer func() {
		sh.sessions.Delete(sessID)
		sh.forgetPresence(session)
		sh.sessionCount.Add(-1)
		sh.config.observer().SessionClosed()
	}()

	sh.config.Logger.Debug().
		Int64("session", sessID).
		Str("remote", info.RemoteAddr).
		Msg("session started")

	err = session.Start(r.Context())
	if err != nil && shouldLogError(err) {
		sh.config.Logger.Error().
			Int64("session", sessID).
			Err(err).
			Msg("unexpected error in session")
	}

	sh.config.Logger.Debug().
		Int64("session", sessID).
		AnErr("reason", err).
		Msg("session ended")
}

// Membership returns this handler's NIP-43 MembershipService, shared by
// every Session it serves. Never nil.
func (sh *SessionHandler) Membership() *MembershipService {
	return sh.membership
}

// Groups returns this handler's NIP-29 GroupsService, shared by every
// Session it serves. Never nil.
func (sh *SessionHandler) Groups() *GroupsService {
	return sh.groups
}

// revokeMembership applies a NIP-43 removal to live connections. Status is
// cached per session at AUTH, so without this a removed member keeps
// reading and writing on the connection it already had. A session left
// with no membership on a membership-required relay also loses its open
// subscriptions.
func (sh *SessionHandler) revokeMembership(pubkey string) {
	required := sh.relayMetadata != nil && sh.relayMetadata.Limitation.MembershipRequired
	sh.sessions.Range(func(_, v any) bool {
		s, ok := v.(*Session)
		if !ok || !s.revokeActiveMembership(pubkey) || !required || s.HasMembership() {
			return true
		}
		ids := s.subscriptions.StopAllIDs()
		// reply blocks on a slow client; don't hold up the caller.
		go func() {
			for _, id := range ids {
				s.reply(&wire.ClosedSubscriptionResponse{
					SubscriptionID: id,
					Message:        "restricted: NIP-43 membership revoked",
				})
			}
		}()
		return true
	})
}

// grantMembership applies a NIP-43 join to live connections: one already
// authenticated as pubkey gains access without reconnecting.
func (sh *SessionHandler) grantMembership(pubkey string) {
	sh.sessions.Range(func(_, v any) bool {
		if s, ok := v.(*Session); ok {
			s.grantActiveMembership(pubkey)
		}
		return true
	})
}

// publishMembershipList stores the relay-signed kind:13534 list of every
// member and their roles, replacing the previous one.
func (sh *SessionHandler) publishMembershipList() {
	if sh.config.PrivKey == "" || sh.relayMetadata == nil || sh.relayMetadata.Self == "" {
		return
	}
	records, err := sh.membership.List()
	if err != nil {
		sh.config.Logger.Error().Err(err).Msg("failed to list members for kind:13534")
		return
	}
	members := make([]nip43.Member, 0, len(records))
	for _, r := range records {
		members = append(members, nip43.Member{Pubkey: r.Pubkey, Roles: r.Roles})
	}
	ev := nip43.NewMembershipList(nip43.MembershipListParams{SelfPubkey: sh.relayMetadata.Self, Members: members})
	// Strictly newer than the stored list: two changes in one second would
	// otherwise tie, and a replaceable tie may keep the older list.
	ctx := context.Background()
	if prev, err := sh.store.QueryEvents(ctx, &nip01.SubscriptionFilter{
		Kinds: []int{nip43.KindMembershipList}, Authors: []string{sh.relayMetadata.Self}, Limit: 1,
	}); err == nil && len(prev) == 1 && ev.CreatedAt <= prev[0].CreatedAt {
		ev.CreatedAt = prev[0].CreatedAt + 1
	}
	if err := ev.Sign(sh.config.PrivKey); err != nil {
		sh.config.Logger.Error().Err(err).Msg("failed to sign kind:13534")
		return
	}
	if err := sh.store.InsertEvents(ctx, []*nip01.Event{ev}); err != nil {
		sh.config.Logger.Error().Err(err).Msg("failed to store kind:13534")
	}
}

// SessionCount returns the number of currently connected sessions.
func (sh *SessionHandler) SessionCount() int {
	return int(sh.sessionCount.Load())
}

func wsHandshakeValidator(allowedOrigins []string, logger zerolog.Logger) func(*http.Request) bool {
	origins := map[string]bool{}
	allowAllOrigins := false

	for _, origin := range allowedOrigins {
		if origin == "*" {
			allowAllOrigins = true
		}
		if origin != "" {
			origins[origin] = true
		}
	}
	if len(origins) == 0 {
		origins["http://localhost"] = true
		if hostname, err := os.Hostname(); err == nil {
			origins["http://"+hostname] = true
		}
	}

	f := func(req *http.Request) bool {
		if allowAllOrigins {
			return true
		}
		if _, ok := req.Header["Origin"]; !ok {
			return true
		}

		browserOrigin := strings.ToLower(req.Header.Get("Origin"))

		for origin := range origins {
			if ruleAllowsOrigin(origin, browserOrigin, logger) {
				return true
			}
		}

		logger.Debug().Str("origin", browserOrigin).Msg("rejected websocket origin")
		return false
	}

	return f
}

func ruleAllowsOrigin(allowedOrigin string, browserOrigin string, logger zerolog.Logger) bool {
	var (
		allowedScheme, allowedHostname, allowedPort string
		browserScheme, browserHostname, browserPort string
		err                                         error
	)
	allowedScheme, allowedHostname, allowedPort, err = parseOriginURL(allowedOrigin)
	if err != nil {
		logger.Warn().Msgf("Error parsing allowed origin specification, spec=%s. %v", allowedOrigin, err)
		return false
	}
	browserScheme, browserHostname, browserPort, err = parseOriginURL(browserOrigin)
	if err != nil {
		logger.Warn().Msgf("Error parsing browser 'Origin' field, Origin=%s. %v", browserOrigin, err)
		return false
	}
	if allowedScheme != "" && allowedScheme != browserScheme {
		return false
	}
	if allowedHostname != "" && allowedHostname != browserHostname {
		return false
	}
	if allowedPort != "" && allowedPort != browserPort {
		return false
	}
	return true
}

func parseOriginURL(origin string) (string, string, string, error) {
	parsedURL, err := url.Parse(strings.ToLower(origin))
	if err != nil {
		return "", "", "", err
	}
	var scheme, hostname, port string
	if strings.Contains(origin, "://") {
		scheme = parsedURL.Scheme
		hostname = parsedURL.Hostname()
		port = parsedURL.Port()
	} else {
		scheme = ""
		hostname = parsedURL.Scheme
		port = parsedURL.Opaque
		if hostname == "" {
			hostname = origin
		}
	}
	return scheme, hostname, port, nil
}

// peerGone reports a write that failed only because the client already
// hung up -- ordinary churn, not a relay fault.
func peerGone(err error) bool {
	return errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF)
}

func shouldLogError(err error) bool {
	// A client over max_message_length, or hanging up, is routine.
	if errors.Is(err, websocket.ErrReadLimit) || peerGone(err) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		// Only suppress logging for timeouts here; writes to a peer that
		// already hung up are filtered first, by peerGone.
		return !netErr.Timeout()
	}
	return true
}

func (s *Session) pingLoop() {
	defer s.wg.Done()
	if s.config.PingInterval <= 0 {
		return
	}
	ticker := time.NewTicker(s.config.PingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.closed():
			return
		case <-ticker.C:
			if err := s.writeControl(websocket.PingMessage, nil); err != nil {
				s.config.Logger.Err(err).
					Int64("session", s.id).
					Str("remote", s.info.RemoteAddr).
					Msg("ping failed, closing")
				go s.Close()
				return
			}
		}
	}
}

func controlFrameName(messageType int) string {
	switch messageType {
	case websocket.CloseMessage:
		return "close"
	case websocket.PingMessage:
		return "ping"
	case websocket.PongMessage:
		return "pong"
	default:
		return fmt.Sprintf("%d", messageType)
	}
}
