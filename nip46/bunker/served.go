package bunker

import (
	"context"
	"crypto/sha256"
	"slices"
	"sync"
	"time"

	"github.com/ohstr/nmilat/nip01"
	relayclient "github.com/ohstr/nmilat/relay/client"
)

const (
	// seenRequestsSize is how many relay requests the server remembers to
	// answer each once.
	seenRequestsSize = 10_000
	// maxRequestID is the longest request id served, in bytes. NIP-46 ids
	// are short random strings.
	maxRequestID = 1024
	// keptAnswers is how many of the latest answers are kept for a copy of
	// the request that another relay brings late, and keptAnswerSize the
	// largest one kept.
	keptAnswers    = 64
	keptAnswerSize = 64 << 10
	// resendWait is how long an answer waits for a relay that dropped its
	// connection to come back.
	resendWait = 10 * time.Second
)

// seenKey identifies a request: a digest of its client and id, so a long id
// costs no memory.
type seenKey [sha256.Size]byte

func seenKeyOf(client, id string) seenKey { return sha256.Sum256([]byte(client + "\x00" + id)) }

// seenRequests is a bounded set of (client, request id): the oldest is
// forgotten first.
type seenRequests struct {
	mu   sync.Mutex
	set  map[seenKey]*servedRequest
	ring []seenKey
	next int
}

func newSeenRequests(size int) *seenRequests {
	return &seenRequests{set: map[seenKey]*servedRequest{}, ring: make([]seenKey, size)}
}

// add records client's request id and reports whether it was new.
func (s *seenRequests) add(client, id string) bool {
	key := seenKeyOf(client, id)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.set[key]; ok {
		return false
	}
	delete(s.set, s.ring[s.next])
	s.ring[s.next] = key
	s.set[key] = &servedRequest{}
	s.next = (s.next + 1) % len(s.ring)
	return true
}

// get returns a request added before, nil once forgotten.
func (s *seenRequests) get(client, id string) *servedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.set[seenKeyOf(client, id)]
}

// servedRequest is one request and the relay connections that brought it:
// each gets what is sent for it, since the client may hear only one of them.
type servedRequest struct {
	mu    sync.Mutex
	conns []*relayclient.Connection
	last  *nip01.Event // the auth challenge or answer sent last
	over  bool         // nothing more is sent, nor kept
}

// join adds conn, and returns what it missed: nil when nothing was sent yet
// or conn is known.
func (r *servedRequest) join(conn *relayclient.Connection) *nip01.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.over || slices.Contains(r.conns, conn) {
		return nil
	}
	r.conns = append(r.conns, conn)
	return r.last
}

// say records ev as sent and returns the connections to send it on; one
// that joins later gets it from join.
func (r *servedRequest) say(ev *nip01.Event) []*relayclient.Connection {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = ev
	return slices.Clone(r.conns)
}

// forget lets go of the connections and the answer.
func (r *servedRequest) forget() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.conns, r.last, r.over = nil, nil, true
}

// keepAnswer keeps r's answer for late copies, forgetting the oldest kept.
func (s *Server) keepAnswer(r *servedRequest, answer *nip01.Event) {
	if len(answer.Content) > keptAnswerSize {
		r.forget()
		return
	}
	s.keptMu.Lock()
	old := s.kept[s.keptNext]
	s.kept[s.keptNext] = r
	s.keptNext = (s.keptNext + 1) % len(s.kept)
	s.keptMu.Unlock()
	if old != nil {
		old.forget()
	}
}

// sendOn sends ev on every connection of conns at once, and on the relay's
// next connection where one has closed. If none of them takes it, it goes
// to every relay connected. It returns as soon as one took it and reports
// whether one did; the others go on on their own.
func (s *Server) sendOn(ctx context.Context, conns []*relayclient.Connection, ev *nip01.Event) bool {
	took := make(chan bool, len(conns))
	for _, conn := range conns {
		go func() { took <- s.sendVia(ctx, conn, ev) }()
	}
	for range conns {
		if <-took {
			return true
		}
	}
	return s.pool.Broadcast(ev) > 0
}

func (s *Server) sendVia(ctx context.Context, conn *relayclient.Connection, ev *nip01.Event) bool {
	if conn.Send(ev) {
		return true
	}
	relay := conn.Relay().String()
	ctx, cancel := context.WithTimeout(ctx, resendWait)
	defer cancel()
	for {
		// Conn fails at once while the relay is down, so this polls.
		if next, err := s.pool.Conn(ctx, relay, resendWait); err == nil && next.Send(ev) {
			return true
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-ctx.Done():
			return false
		}
	}
}
