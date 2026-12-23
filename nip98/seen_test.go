package nip98

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
)

// TestSeenIDs_KeyQuota: one pubkey is held to its quota, others are not,
// a replay is a replay whatever the quota, and expiry gives the room back.
func TestSeenIDs_KeyQuota(t *testing.T) {
	s := NewSeenIDsWith(SeenConfig{PerKey: 4})
	now := fixedNow
	forget := now.Add(2 * time.Minute)
	for i := range 4 {
		if err := s.UseKey("a", fmt.Sprint(i), forget, now); err != nil {
			t.Fatal(i, err)
		}
	}
	if err := s.UseKey("a", "4", forget, now); !errors.Is(err, ErrReplayKeyQuota) {
		t.Fatal("past the quota:", err)
	}
	if err := s.UseKey("a", "0", forget, now); !errors.Is(err, ErrReplayed) {
		t.Fatal("a replay at the quota:", err)
	}
	if err := s.UseKey("b", "0", forget, now); err != nil {
		t.Fatal("another key:", err)
	}
	if err := s.Use("x", forget, now); err != nil {
		t.Fatal("no key, no quota:", err)
	}
	if err := s.UseKey("a", "4", forget.Add(time.Minute), forget); err != nil {
		t.Fatal("after expiry:", err)
	}
	if s.Len() != 3 { // b's, x's and a's new one expired with a's others
		t.Fatalf("len %d", s.Len())
	}
	if err := NewSeenIDsWith(SeenConfig{PerKey: -1}).UseKey("a", "0", forget, now); err != nil {
		t.Fatal(err)
	}
}

// TestSeenIDs_ThrowawayFlood: a flood of one-shot keys fills the cache up
// to the reserve only; a priority key still logs in, and the flood's ids
// expire by whole seconds.
func TestSeenIDs_ThrowawayFlood(t *testing.T) {
	const capacity, reserve = 10_000, 1_000
	s := NewSeenIDsWith(SeenConfig{Max: capacity, Reserve: reserve, Priority: func(k string) bool { return k == "honest" }})
	now := fixedNow
	forget := now.Add(DefaultWindow + time.Second)
	var refused int
	for i := range 3 * capacity {
		err := s.UseKey(fmt.Sprint("throwaway-", i), "id", forget, now)
		switch {
		case err == nil:
		case errors.Is(err, ErrReplayCacheReserved) && errors.Is(err, ErrReplayCacheFull):
			refused++
		default:
			t.Fatal(i, err)
		}
	}
	if refused != 3*capacity-(capacity-reserve) || s.Len() != capacity-reserve {
		t.Fatalf("refused %d, held %d", refused, s.Len())
	}
	for i := range 10 {
		if err := s.UseKey("honest", fmt.Sprint(i), forget, now); err != nil {
			t.Fatal("priority key locked out:", err)
		}
	}
	// Once the flood's ids expire their room is free again, though most
	// shards had no call since.
	for i := range capacity - reserve {
		if err := s.UseKey(fmt.Sprint("fresh-", i), "id", forget.Add(time.Minute), forget); err != nil {
			t.Fatal("after the flood expired:", i, err)
		}
	}

	// Without Priority there is no reserve: the cache fills to Max.
	s = NewSeenIDsWith(SeenConfig{Max: 100})
	for i := range 100 {
		if err := s.UseKey(fmt.Sprint(i), "id", forget, now); err != nil {
			t.Fatal(i, err)
		}
	}
	if err := s.UseKey("one more", "id", forget, now); !errors.Is(err, ErrReplayCacheFull) || errors.Is(err, ErrReplayCacheReserved) {
		t.Fatal(err)
	}
}

// TestSeenIDs_FullCacheLatency: a full cache refuses in constant time and
// a mass expiry costs no call a scan of the cache.
func TestSeenIDs_FullCacheLatency(t *testing.T) {
	const capacity = 1 << 18
	s := NewSeenIDsWith(SeenConfig{Max: capacity})
	now := fixedNow
	window := DefaultWindow + time.Second
	for i := range capacity {
		// Spread over the window, as a steady flood records them.
		at := now.Add(time.Duration(i) * window / capacity)
		if err := s.UseKey(fmt.Sprint("k", i), "id", at.Add(window), at); err != nil {
			t.Fatal(i, err)
		}
	}
	at := now.Add(window - time.Second)
	slowest, total := time.Duration(0), time.Duration(0)
	const calls = 2000
	for i := range calls {
		start := time.Now()
		err := s.UseKey(fmt.Sprint("new", i), "id", at.Add(window), at)
		d := time.Since(start)
		total += d
		slowest = max(slowest, d)
		if !errors.Is(err, ErrReplayCacheFull) {
			t.Fatal(err)
		}
	}
	t.Logf("full cache of %d: average %v, slowest %v", capacity, total/calls, slowest)
	if avg := total / calls; avg > 200*time.Microsecond || slowest > 20*time.Millisecond {
		t.Fatalf("full cache: average %v, slowest %v", avg, slowest)
	}
	// Everything expires: each call takes whole buckets off the count and
	// deletes at most a batch of ids.
	later := now.Add(2 * window)
	slowest = 0
	for i := range calls {
		start := time.Now()
		err := s.UseKey(fmt.Sprint("later", i), "id", later.Add(window), later)
		slowest = max(slowest, time.Since(start))
		if err != nil {
			t.Fatal(i, err)
		}
	}
	t.Logf("after a mass expiry: slowest %v", slowest)
	if slowest > 20*time.Millisecond {
		t.Fatalf("after a mass expiry: slowest %v", slowest)
	}
	if s.Len() != calls {
		t.Fatalf("len %d", s.Len())
	}
}

// TestSeenIDs_Concurrent: many callers spending the same ids under many
// keys at once: each id is accepted exactly once.
func TestSeenIDs_Concurrent(t *testing.T) {
	s := NewSeenIDsWith(SeenConfig{Max: 1 << 16, PerKey: -1, Shards: 8})
	forget := fixedNow.Add(time.Minute)
	var ok atomic.Int64
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for k := range 50 {
				for id := range 20 {
					if s.UseKey(fmt.Sprint("k", k), fmt.Sprint(id), forget, fixedNow) == nil {
						ok.Add(1)
					}
				}
			}
		})
	}
	wg.Wait()
	if ok.Load() != 50*20 || s.Len() != 50*20 {
		t.Fatalf("accepted %d, held %d", ok.Load(), s.Len())
	}
}

// TestVerify_SeenQuotaPerPubkey: Options.Seen records each login under its
// pubkey.
func TestVerify_SeenQuotaPerPubkey(t *testing.T) {
	opts := withPubkey(t, strictOpts(NewSeenIDsWith(SeenConfig{PerKey: 2})))
	for i := range 3 {
		h := signed(t, testPrivKey, func(ev *nip01.Event) { ev.CreatedAt -= uint64(i) }, true)
		_, err := Verify(backendRequest(http.MethodPost, h), opts)
		if i < 2 && err != nil || i == 2 && !errors.Is(err, ErrReplayKeyQuota) {
			t.Fatal(i, err)
		}
	}
}

// A call that read the clock just before a second ended, and gets to the
// cache after one that read it after, does not bring back an id forgotten in
// between.
func TestSeenIDs_OvertakenCallCannotReplay(t *testing.T) {
	s := NewSeenIDsWith(SeenConfig{Shards: 1})
	created := fixedNow
	forget := created.Add(DefaultWindow + time.Second)
	if err := s.UseKey("k", "id", forget, created); err != nil {
		t.Fatal(err)
	}
	if err := s.UseKey("k2", "other", forget.Add(time.Minute), forget); err != nil {
		t.Fatal(err)
	}
	behind := forget.Add(-time.Second) // "id" still passes the window here
	if err := s.UseKey("k", "id", forget, behind); !errors.Is(err, ErrReplayed) {
		t.Fatalf("a replay by an overtaken call: %v", err)
	}
	if err := s.UseKey("k", "new", behind.Add(DefaultWindow), behind); err != nil {
		t.Fatalf("a new id by an overtaken call: %v", err)
	}
	// A clock set back is followed, not refused until it catches up.
	back := created.Add(-time.Hour)
	if err := s.UseKey("k", "after the step", back.Add(time.Second), back); err != nil {
		t.Fatalf("after the clock was set back: %v", err)
	}
}
