package client

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
)

// fakeClock is a settable clock for SharedPoolConfig.Now.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func poolURLs(p *SharedPool) []string {
	var out []string
	for _, h := range p.Health() {
		out = append(out, h.URL)
	}
	return out
}

// A relay idle for IdleTimeout is closed and forgotten; a pinned one, and
// one with an open subscription, are kept. Using an evicted relay again
// connects anew.
func TestSharedPoolEvictsIdleRelays(t *testing.T) {
	pinned := newScriptRelay(t, &scriptRelay{}, false)
	idle := newScriptRelay(t, &scriptRelay{}, false)
	subbed := newScriptRelay(t, &scriptRelay{}, false)
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	// An hour: the janitor never runs within the test, evictIdle does.
	p := fastPool(SharedPoolConfig{IdleTimeout: time.Hour, Now: clock.Now, Pinned: []string{pinned.url.String()}})
	defer p.Close()

	publishOK(t, p, pinned.url.String(), note(t, 1, "a"))
	publishOK(t, p, idle.url.String(), note(t, 2, "b"))
	s, err := p.Subscribe(context.Background(), SubscribeRequest{Relays: []string{subbed.url.String()}, Filters: []nip01.SubscriptionFilter{{Kinds: []int{1}}}, WaitReady: true})
	if err != nil {
		t.Fatal(err)
	}

	clock.Advance(59 * time.Minute)
	if n := p.evictIdle(); n != 0 {
		t.Fatalf("evicted %d relays before IdleTimeout", n)
	}
	clock.Advance(time.Minute)
	if n := p.evictIdle(); n != 1 {
		t.Fatalf("evicted %d relays, want 1", n)
	}
	want := []string{pinned.url.String(), subbed.url.String()}
	slices.Sort(want)
	if got := poolURLs(p); !slices.Equal(got, want) {
		t.Fatalf("pool keeps %v, want %v", got, want)
	}
	waitFor(t, "the idle relay's connection to close", func() bool { return connCount(idle) == 0 })
	if connCount(pinned) != 1 || connCount(subbed) != 1 {
		t.Fatalf("kept relays lost their connection: pinned %d, subscribed %d", connCount(pinned), connCount(subbed))
	}

	// The subscription keeps its relay however long it lasts; once it is
	// closed, the relay is idle from then on.
	clock.Advance(24 * time.Hour)
	if n := p.evictIdle(); n != 0 {
		t.Fatalf("evicted %d relays in use", n)
	}
	s.Close()
	if n := p.evictIdle(); n != 0 {
		t.Fatalf("evicted a relay idle for no time")
	}
	clock.Advance(time.Hour)
	if n := p.evictIdle(); n != 1 {
		t.Fatalf("evicted %d relays after the subscription closed, want 1", n)
	}
	if got := poolURLs(p); !slices.Equal(got, []string{pinned.url.String()}) {
		t.Fatalf("pool keeps %v", got)
	}

	// Used again, an evicted relay connects anew.
	publishOK(t, p, idle.url.String(), note(t, 3, "c"))
	if got := len(poolURLs(p)); got != 2 {
		t.Fatalf("pool holds %d relays after reuse", got)
	}
}

// The janitor evicts on its own, on the real clock.
func TestSharedPoolJanitorEvicts(t *testing.T) {
	r := newScriptRelay(t, &scriptRelay{}, false)
	var mu sync.Mutex
	var evicted []error
	p := fastPool(SharedPoolConfig{IdleTimeout: 50 * time.Millisecond, OnDisconnect: func(_ string, err error, _ int) {
		mu.Lock()
		evicted = append(evicted, err)
		mu.Unlock()
	}})
	defer p.Close()
	publishOK(t, p, r.url.String(), note(t, 1, "a"))
	waitFor(t, "the janitor to evict the relay", func() bool { return len(p.Health()) == 0 && connCount(r) == 0 })
	waitFor(t, "OnDisconnect", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(evicted) > 0
	})
	mu.Lock()
	defer mu.Unlock()
	if !errors.Is(evicted[0], ErrRelayEvicted) {
		t.Fatalf("OnDisconnect error %v, want ErrRelayEvicted", evicted[0])
	}
}

// Over MaxRelays, the least recently used idle relay goes; pinned relays
// are neither counted nor evicted; when every relay is in use, the new one
// fails.
func TestSharedPoolMaxRelaysEvictsLRU(t *testing.T) {
	pinned := newScriptRelay(t, &scriptRelay{}, false)
	b := newScriptRelay(t, &scriptRelay{}, false)
	c := newScriptRelay(t, &scriptRelay{}, false)
	d := newScriptRelay(t, &scriptRelay{}, false)
	e := newScriptRelay(t, &scriptRelay{}, false)
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	p := fastPool(SharedPoolConfig{MaxRelays: 2, Now: clock.Now})
	defer p.Close()
	p.Pin(pinned.url.String())

	publishOK(t, p, pinned.url.String(), note(t, 1, "p"))
	clock.Advance(time.Second)
	publishOK(t, p, b.url.String(), note(t, 2, "b"))
	clock.Advance(time.Second)
	publishOK(t, p, c.url.String(), note(t, 3, "c"))
	clock.Advance(time.Second)
	publishOK(t, p, b.url.String(), note(t, 4, "b again")) // b is now the most recent
	clock.Advance(time.Second)
	publishOK(t, p, d.url.String(), note(t, 5, "d")) // evicts c

	want := []string{pinned.url.String(), b.url.String(), d.url.String()}
	slices.Sort(want)
	if got := poolURLs(p); !slices.Equal(got, want) {
		t.Fatalf("pool keeps %v, want %v", got, want)
	}
	waitFor(t, "the evicted relay's connection to close", func() bool { return connCount(c) == 0 })

	// With b and d in use, e has no room.
	s, err := p.Subscribe(context.Background(), SubscribeRequest{Relays: []string{b.url.String(), d.url.String()}, Filters: []nip01.SubscriptionFilter{{Kinds: []int{1}}}})
	if err != nil {
		t.Fatal(err)
	}
	res := p.Publish(context.Background(), []string{e.url.String()}, note(t, 6, "e"))
	if res[0].Outcome != Failed || res[0].Reason != ErrTooManyRelays.Error() {
		t.Fatalf("publish over a full pool: %+v", res[0])
	}
	if _, err := p.Subscribe(context.Background(), SubscribeRequest{Relays: []string{e.url.String()}, Filters: []nip01.SubscriptionFilter{{Kinds: []int{1}}}}); !errors.Is(err, ErrTooManyRelays) {
		t.Fatalf("subscribe over a full pool: %v", err)
	}
	if _, err := p.Fetch(context.Background(), []string{pinned.url.String(), e.url.String()}, nip01.SubscriptionFilter{Kinds: []int{1}}); !errors.Is(err, ErrTooManyRelays) {
		t.Fatalf("fetch over a full pool: %v", err)
	}
	// A failed open released what it took: the pinned relay is idle.
	p.mu.Lock()
	refs := p.relays[pinned.url.String()].refs
	p.mu.Unlock()
	if refs != 0 {
		t.Fatalf("pinned relay holds %d uses after a failed fetch", refs)
	}
	// A pinned relay is always admitted.
	other := newScriptRelay(t, &scriptRelay{}, false)
	p.Pin(other.url.String())
	publishOK(t, p, other.url.String(), note(t, 7, "pinned"))

	// Once the subscription ends, e takes the least recently used slot.
	s.Close()
	publishOK(t, p, e.url.String(), note(t, 8, "e"))
	if got := len(poolURLs(p)); got != 4 { // two pinned and two others
		t.Fatalf("pool holds %v", poolURLs(p))
	}
}
