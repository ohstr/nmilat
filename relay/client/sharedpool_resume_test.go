package client

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/wire"
)

func contents(evs []RelayEvent) []string {
	var out []string
	for _, e := range evs {
		out = append(out, e.Event.Content)
	}
	slices.Sort(out)
	return out
}

// A relay that connects after another has answered is still asked for
// everything: its older events are not taken for seen.
func TestFetchKeepsTheSlowerRelaysOlderEvents(t *testing.T) {
	fast := newScriptRelay(t, &scriptRelay{}, false)
	fast.store(note(t, 1_700_002_000, "new, on the fast relay"))
	fastDone := make(chan struct{})
	old := note(t, 1_700_001_000, "older, only on the slow relay")
	slow := handRelay(t, func(c *handConn, pkt wire.Packet) bool {
		if pkt == nil {
			<-fastDone // the fast relay's event is in before this one is asked
		}
		if rq, ok := pkt.(*wire.RequestPacket); ok {
			if rq.Filters.Match(old) {
				c.say(&wire.EventSubscriptionResponse{SubscriptionID: rq.SubscriptionID, Event: old})
			}
			c.say(&wire.EOSESubscriptionResponse{SubscriptionID: rq.SubscriptionID})
		}
		return true
	})
	p := fastPool(SharedPoolConfig{})
	defer p.Close()
	go func() {
		defer close(fastDone)
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			for _, h := range p.Health() {
				if h.URL == fast.url.String() && h.Received > 0 {
					return
				}
			}
		}
	}()
	rep := fetchReport(t, p, 10*time.Second, fast.url.String(), slow)
	if len(rep.Events) != 2 || rep.Require(2) != nil {
		t.Fatalf("got %q, Require(2) = %v", contents(rep.Events), rep.Require(2))
	}
}

// Relays send stored events newest first. When the connection drops part
// way, the next REQ asks for all of them again, not from the newest.
func TestSubscriptionAsksAgainForAnUnfinishedBacklog(t *testing.T) {
	const total = 6
	var evs []*nip01.Event
	for i := total - 1; i >= 0; i-- {
		evs = append(evs, note(t, uint64(1_700_000_000+i), fmt.Sprint(i)))
	}
	u := handRelay(t, func(c *handConn, pkt wire.Packet) bool {
		rq, ok := pkt.(*wire.RequestPacket)
		if !ok {
			return true
		}
		for i, ev := range evs {
			if c.n == 1 && i == 2 {
				c.goingAway()
				return false
			}
			if rq.Filters.Match(ev) {
				c.say(&wire.EventSubscriptionResponse{SubscriptionID: rq.SubscriptionID, Event: ev})
			}
		}
		c.say(&wire.EOSESubscriptionResponse{SubscriptionID: rq.SubscriptionID})
		return true
	})
	p := fastPool(SharedPoolConfig{})
	defer p.Close()
	s, err := p.Subscribe(context.Background(), SubscribeRequest{Relays: []string{u}, Filters: []nip01.SubscriptionFilter{kind1}})
	if err != nil {
		t.Fatal(err)
	}
	receive(t, s, total)
	noMore(t, s)
}

// One relay's newer events do not move the point another one resumes from.
func TestSubscriptionResumesEachRelayFromItsOwnPoint(t *testing.T) {
	a := newScriptRelay(t, &scriptRelay{}, false)
	b := newScriptRelay(t, &scriptRelay{}, false)
	first := note(t, 1_700_000_050, "first, on A")
	a.store(first)
	p := fastPool(SharedPoolConfig{})
	defer p.Close()
	s, err := p.Subscribe(context.Background(), SubscribeRequest{Relays: []string{a.url.String(), b.url.String()},
		Filters: []nip01.SubscriptionFilter{kind1}, WaitReady: true})
	if err != nil {
		t.Fatal(err)
	}
	receive(t, s, 1)
	b.store(note(t, 1_700_000_200, "on B, later"))
	receive(t, s, 1)
	n := a.reqCount()
	a.mu.Lock() // stored while the pool is away from A
	a.events = append(a.events, note(t, 1_700_000_100, "only on A"))
	a.mu.Unlock()
	a.dropAll()
	if got := receive(t, s, 1); got[0].Event.Content != "only on A" {
		t.Fatalf("got %q", got[0].Event.Content)
	}
	waitUntil(t, "the second REQ", func() bool { return a.reqCount() > n })
	if since := a.lastReq().Since; since != first.CreatedAt {
		t.Errorf("A resumed from %d, want its own newest %d", since, first.CreatedAt)
	}
	if got := s.Since(); got != 1_700_000_200 {
		t.Errorf("Since() = %d, want the newest over all relays", got)
	}
}

// An event dated in the future moves the resume point to now at most: the
// honest events after a reconnection still come.
func TestSubscriptionResumeIgnoresFutureDates(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	r := newScriptRelay(t, &scriptRelay{}, false)
	p := fastPool(SharedPoolConfig{Now: func() time.Time { return now }})
	defer p.Close()
	s, err := p.Subscribe(context.Background(), SubscribeRequest{Relays: []string{r.url.String()}, Filters: []nip01.SubscriptionFilter{kind1}, WaitReady: true})
	if err != nil {
		t.Fatal(err)
	}
	r.store(note(t, 4_102_444_800, "dated 2100"))
	receive(t, s, 1)
	if got := s.Since(); got != uint64(now.Unix()) {
		t.Errorf("Since() = %d, want now", got)
	}
	n := r.reqCount()
	r.dropAll()
	waitUntil(t, "the resumed REQ", func() bool { return r.reqCount() > n })
	if since := r.lastReq().Since; since != uint64(now.Unix()) {
		t.Fatalf("resumed from %d, want now", since)
	}
	r.store(note(t, uint64(now.Unix()), "honest"))
	receive(t, s, 1)
}

// A filter for ephemeral kinds alone is sent as given every time: a live
// answer dated by a clock behind is not filtered out.
func TestSubscriptionNeverResumesEphemeralKinds(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{ephemeral: true}, false)
	p := fastPool(SharedPoolConfig{})
	defer p.Close()
	s, err := p.Subscribe(context.Background(), SubscribeRequest{Relays: []string{r.url.String()}, WaitReady: true,
		Filters: []nip01.SubscriptionFilter{{Kinds: []int{24133}, Since: 1_600_000_000}}})
	if err != nil {
		t.Fatal(err)
	}
	r.store(signedNote(t, 24133, 1_700_000_000, "x"))
	receive(t, s, 1)
	n := r.reqCount()
	r.dropAll()
	waitUntil(t, "the resumed REQ", func() bool { return r.reqCount() > n })
	if since := r.lastReq().Since; since != 1_600_000_000 {
		t.Fatalf("resumed from %d, want the filter's own since", since)
	}
}

// Everything the relay sent before it closed is delivered, though the close
// is already known when the pool gets to it.
func TestSubscriptionDeliversWhatCameBeforeTheClose(t *testing.T) {
	const rounds, per = 15, 20
	for i := range rounds {
		var evs []*nip01.Event
		for j := range per {
			evs = append(evs, signedNote(t, 23195, uint64(1_700_000_000+j), fmt.Sprint(i, j)))
		}
		u := handRelay(t, func(c *handConn, pkt wire.Packet) bool {
			rq, ok := pkt.(*wire.RequestPacket)
			if !ok || c.n > 1 {
				return true
			}
			for _, ev := range evs {
				c.say(&wire.EventSubscriptionResponse{SubscriptionID: rq.SubscriptionID, Event: ev})
			}
			c.goingAway()
			return true // until the client closes
		})
		p := fastPool(SharedPoolConfig{})
		s, err := p.Subscribe(context.Background(), SubscribeRequest{Relays: []string{u}, Filters: []nip01.SubscriptionFilter{{Kinds: []int{23195}}}})
		if err != nil {
			t.Fatal(err)
		}
		receive(t, s, per)
		p.Close()
	}
}

// The ids remembered are pruned rarely, never those that may still come
// back, and are bounded.
func TestSubscriptionPrunesSeenIDs(t *testing.T) {
	p := fastPool(SharedPoolConfig{})
	defer p.Close()
	s, err := p.open(SubscribeRequest{Relays: []string{"ws://127.0.0.1:1/"}, Filters: []nip01.SubscriptionFilter{kind1}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r := s.relays[0]
	s.mu.Lock()
	defer s.mu.Unlock()
	fill := func(n int, at uint64) {
		for range n {
			s.seenN++
			s.seen[fmt.Sprint(s.seenN)] = seenEvent{at: at, n: s.seenN}
		}
	}

	fill(seenPrune+1, 100)
	s.prune()
	if len(s.seen) != seenPrune+1 || s.pruneAt != 2*len(s.seen) {
		t.Fatalf("no resume point: %d ids kept, next prune at %d", len(s.seen), s.pruneAt)
	}
	s.points[r.key].at = 200 // the relay will be asked from 200
	fill(10, 300)
	s.prune()
	if want := seenRecent; len(s.seen) != want {
		t.Fatalf("%d ids kept past the resume point, want the %d latest", len(s.seen), want)
	}
	s.points[r.key].at = 0
	fill(seenMax, 100)
	s.prune()
	if len(s.seen) > seenMax/2+1 || s.pruneAt > seenMax {
		t.Fatalf("%d ids kept, next prune at %d: not bounded by %d", len(s.seen), s.pruneAt, seenMax)
	}
	if _, ok := s.seen[fmt.Sprint(s.seenN)]; !ok {
		t.Error("the latest id was forgotten")
	}
}

// A backlog larger than the buffer does not keep WaitReady waiting: nobody
// can read it before Subscribe returns.
func TestWaitReadyHoldsABacklogOverTheBuffer(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{}, false)
	const n = 20
	for i := range n {
		r.store(note(t, uint64(1_700_000_000+i), fmt.Sprint(i)))
	}
	p := fastPool(SharedPoolConfig{SubscriptionBuffer: 4})
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := p.Subscribe(ctx, SubscribeRequest{Relays: []string{r.url.String()}, Filters: []nip01.SubscriptionFilter{kind1}, WaitReady: true})
	if err != nil {
		t.Fatal(err)
	}
	r.store(note(t, 1_700_000_100, "live"))
	for i, re := range receive(t, s, n+1) {
		want := fmt.Sprint(i)
		if i == n {
			want = "live"
		}
		if re.Event.Content != want {
			t.Fatalf("event %d is %q, want %q", i, re.Event.Content, want)
		}
	}
}

// A pool that closes during a fetch ends it without events that are none.
func TestFetchDuringCloseReturnsNoEmptyEvents(t *testing.T) {
	for range 20 {
		r := newScriptRelay(t, &scriptRelay{noEOSE: true}, false)
		p := fastPool(SharedPoolConfig{})
		for range 5 { // so that Close takes a moment
			_, _ = p.Subscribe(context.Background(), SubscribeRequest{Relays: []string{r.url.String()}, Filters: []nip01.SubscriptionFilter{kind1}})
		}
		res := make(chan *FetchReport, 1)
		go func() {
			rep, _ := p.FetchWithReport(context.Background(), []string{r.url.String()}, kind1)
			res <- rep
		}()
		waitUntil(t, "the fetch's REQ", func() bool { return r.reqCount() == 6 })
		p.Close()
		if rep := <-res; rep != nil && len(rep.Events) != 0 {
			t.Fatalf("got %d events from a relay that has none", len(rep.Events))
		}
	}
}

// A query is part of the relay's address: dialed, kept apart from the same
// relay without it, and never shown.
func TestSharedPoolKeepsTheQueryOfARelayURL(t *testing.T) {
	paths := make(chan string, 8)
	u := handRelay(t, func(c *handConn, pkt wire.Packet) bool {
		if pkt == nil {
			paths <- c.path
		}
		if ep, ok := pkt.(*wire.EventPacket); ok {
			c.say(&wire.OkSubscriptionResponse{EventID: ep.Event.ID, Accepted: true})
		}
		return true
	})
	var mu sync.Mutex
	var logs []string
	p := fastPool(SharedPoolConfig{PublishTimeout: time.Second, Logf: func(f string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		logs = append(logs, fmt.Sprintf(f, a...))
	}})
	res := p.Publish(context.Background(), []string{u + "inbox?token=s3cret"}, note(t, 1, "x"))
	if res[0].Outcome != Published || res[0].Relay != u+"inbox" {
		t.Errorf("result %+v", res[0])
	}
	if got := <-paths; got != "/inbox?token=s3cret" {
		t.Errorf("dialed %q", got)
	}
	if res := p.Publish(context.Background(), []string{u + "inbox"}, note(t, 2, "y")); res[0].Outcome != Published {
		t.Errorf("result %+v", res[0])
	}
	if got := <-paths; got != "/inbox" {
		t.Errorf("without the query, dialed %q", got)
	}
	// A failed dial names the relay without it too.
	res = p.Publish(context.Background(), []string{"ws://127.0.0.1:1/?token=s3cret"}, note(t, 3, "z"))
	health := fmt.Sprintf("%+v %+v", p.Health(), res)
	p.Close()
	mu.Lock()
	defer mu.Unlock()
	if all := health + strings.Join(logs, "\n"); strings.Contains(all, "s3cret") {
		t.Errorf("the query is shown: %s", all)
	}
}

// A relay that accepts connections and drops them without ever answering is
// dialed less and less often.
func TestSharedPoolBacksOffFromARelayThatOnlyDrops(t *testing.T) {
	conns := make(chan time.Time, 64)
	u := handRelay(t, func(c *handConn, pkt wire.Packet) bool {
		if pkt == nil {
			conns <- time.Now()
			return true
		}
		return false
	})
	p := NewSharedPool(SharedPoolConfig{ReconnectBase: 10 * time.Millisecond, ReconnectMax: time.Minute, Jitter: func() float64 { return 1 }})
	defer p.Close()
	if _, err := p.Subscribe(context.Background(), SubscribeRequest{Relays: []string{u}, Filters: []nip01.SubscriptionFilter{kind1}}); err != nil {
		t.Fatal(err)
	}
	last := <-conns
	for i, want := 0, 10*time.Millisecond; i < 5; i, want = i+1, 2*want {
		at := <-conns
		if got := at.Sub(last); got < want {
			t.Fatalf("reconnection %d came after %v, want at least %v", i+1, got, want)
		}
		last = at
	}
}

// One stored event over the read limit is skipped, and said to be: the
// others come, on the same connection.
func TestSharedPoolSkipsAnOversizedEvent(t *testing.T) {
	big := note(t, 1_700_000_002, strings.Repeat("x", 8<<10))
	small := note(t, 1_700_000_001, "small")
	var conns atomic.Int32
	u := handRelay(t, func(c *handConn, pkt wire.Packet) bool {
		conns.Store(int32(c.n))
		if rq, ok := pkt.(*wire.RequestPacket); ok {
			for _, ev := range []*nip01.Event{big, small} {
				c.say(&wire.EventSubscriptionResponse{SubscriptionID: rq.SubscriptionID, Event: ev})
			}
			c.say(&wire.EOSESubscriptionResponse{SubscriptionID: rq.SubscriptionID})
		}
		return true
	})
	p := fastPool(SharedPoolConfig{Connection: &ConnectionConfig{MaxMessageBytes: 4 << 10}})
	defer p.Close()
	rep := fetchReport(t, p, 5*time.Second, u)
	if len(rep.Events) != 1 || rep.Events[0].Event.ID != small.ID {
		t.Fatalf("got %q", contents(rep.Events))
	}
	wantOutcome(t, rep.Relays[0], u, FetchTooLarge, "1 events over the read limit were skipped")
	if rep.Require(1) == nil {
		t.Error("a fetch that skipped an event counts as complete")
	}
	if h := healthOf(t, p, u); h.Invalid != 1 || !h.Connected || conns.Load() != 1 {
		t.Errorf("health %+v after %d connections", h, conns.Load())
	}
}

// Past a multiple of the limit the event is not even read to its end.
func TestSharedPoolDropsRelayOverTheSkipLimit(t *testing.T) {
	huge := note(t, 1, strings.Repeat("x", 80<<10))
	u := handRelay(t, func(c *handConn, pkt wire.Packet) bool {
		if rq, ok := pkt.(*wire.RequestPacket); ok {
			c.say(&wire.EventSubscriptionResponse{SubscriptionID: rq.SubscriptionID, Event: huge})
		}
		return true
	})
	p := fastPool(SharedPoolConfig{Connection: &ConnectionConfig{MaxMessageBytes: 4 << 10}})
	defer p.Close()
	rep := fetchReport(t, p, 5*time.Second, u)
	if res := rep.Relays[0]; res.Outcome != FetchUnreachable || !strings.Contains(res.Reason, "over the read limit") {
		t.Fatalf("result %+v", res)
	}
}

// An event the relay accepted fits the client's read limit however many
// characters HTML escaping would have made longer.
func TestSharedPoolReadsLargeEventsFullOfMarkup(t *testing.T) {
	u, _ := startRealRelay(t, 100)
	big := signedNote(t, 1, 1_700_000_000, strings.Repeat("<&>", 300_000))
	p := fastPool(SharedPoolConfig{})
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if res := p.Publish(ctx, []string{u.String()}, big); res[0].Outcome != Published {
		t.Fatalf("publish: %+v", res[0])
	}
	evs, err := p.Fetch(ctx, []string{u.String()}, nip01.SubscriptionFilter{IDs: []string{big.ID}})
	if err != nil || len(evs) != 1 {
		t.Fatalf("got %d events, %v", len(evs), err)
	}
	if ev := evs[0].Event; ev.Content != big.Content || ev.Verify() != nil {
		t.Fatal("the event came back changed")
	}
}
