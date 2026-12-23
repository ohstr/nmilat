package nip98

import (
	"container/heap"
	"errors"
	"fmt"
	"hash/maphash"
	"sync"
	"sync/atomic"
	"time"
)

// SeenIDs defaults, used when NewSeenIDs or SeenConfig leaves one zero.
const (
	// DefaultSeenMax is the most live ids held.
	DefaultSeenMax = 1 << 20
	// DefaultSeenPerKey is the most live ids one pubkey holds: about two
	// logins a second each, at the default window.
	DefaultSeenPerKey = 256
	// DefaultSeenReserve is the room kept for priority pubkeys.
	DefaultSeenReserve = 1 << 16
	// DefaultSeenShards is the number of independently locked shards.
	DefaultSeenShards = 64
)

// seenSweepBatch bounds how many expired ids one call deletes: the live
// count drops by whole seconds at once, the memory is freed a batch at a
// time, so no call stalls on a mass expiry.
const seenSweepBatch = 256

// seenClockSlack is how many seconds a call's clock may be behind the
// shard's and still be taken for a call that was overtaken. Further back,
// the clock itself was set back, and the shard follows it.
const seenClockSlack = 60

var (
	// ErrReplayKeyQuota is a pubkey holding its quota of live ids
	// (SeenConfig.PerKey): that key alone is refused until its ids expire.
	ErrReplayKeyQuota = errors.New("NIP-98 pubkey holds its quota of unexpired auth events")
	// ErrReplayCacheReserved is a cache within SeenConfig.Reserve of full
	// refusing a pubkey that is not a priority one. It matches
	// ErrReplayCacheFull.
	ErrReplayCacheReserved = fmt.Errorf("%w: the remaining room is kept for priority pubkeys", ErrReplayCacheFull)
)

// SeenConfig sizes a SeenIDs.
type SeenConfig struct {
	// Max is the most live ids held (zero: DefaultSeenMax); past it every
	// new id is refused with ErrReplayCacheFull.
	Max int
	// PerKey is the most live ids one pubkey may hold (zero:
	// DefaultSeenPerKey, negative: no quota), so that one key cannot fill
	// the cache. Ids recorded with Use, without a pubkey, have no quota.
	PerKey int
	// Priority, when set, names the pubkeys that may take the last Reserve
	// places: once the live ids reach Max less Reserve, any other pubkey is
	// refused with ErrReplayCacheReserved, so a flood of throwaway keys
	// does not lock out the ones a server serves.
	Priority func(pubkey string) bool
	// Reserve is the room kept for Priority pubkeys (zero:
	// DefaultSeenReserve), at most half of Max. Unused without Priority.
	Reserve int
	// Shards is the number of independently locked parts (zero:
	// DefaultSeenShards).
	Shards int
}

// SeenIDs remembers the NIP-98 event ids a server has accepted, each until
// the moment it would fail the freshness window anyway, so that a captured
// Authorization header can't be used a second time (Options.Seen). It is
// safe for concurrent use.
//
// It is bounded: when it holds Max live ids, a new one is refused
// (ErrReplayCacheFull) rather than an old one forgotten, so a flood of
// valid logins fails closed instead of reopening replay. Each pubkey holds
// at most PerKey of them (ErrReplayKeyQuota). Ids expire by whole seconds:
// a call costs O(1) amortised, never a scan of the cache, and holds only
// the lock of the shard its pubkey falls in.
type SeenIDs struct {
	max, perKey, reserve int
	priority             func(string) bool
	seed                 maphash.Seed
	live                 atomic.Int64
	shards               []seenShard
}

type seenShard struct {
	mu      sync.Mutex
	keys    map[string]map[string]int64 // pubkey ("" for Use) -> id -> the unix second it is forgotten from
	buckets map[int64][]seenEntry       // forget second -> the ids recorded to be forgotten then
	order   secHeap                     // the buckets' seconds
	sweep   [][]seenEntry               // expired buckets whose ids are still in keys
	clock   int64                       // the latest second ids were expired at
	_       [64]byte                    // keeps neighbouring shards' locks off one cache line
}

type seenEntry struct {
	key, id string
	sec     int64
}

type secHeap []int64

func (h secHeap) Len() int           { return len(h) }
func (h secHeap) Less(i, j int) bool { return h[i] < h[j] }
func (h secHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *secHeap) Push(x any)        { *h = append(*h, x.(int64)) }
func (h *secHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// NewSeenIDs makes an empty cache holding at most max live ids (zero:
// DefaultSeenMax), with SeenConfig's other defaults.
func NewSeenIDs(max int) *SeenIDs {
	return NewSeenIDsWith(SeenConfig{Max: max})
}

// NewSeenIDsWith makes an empty cache sized by cfg.
func NewSeenIDsWith(cfg SeenConfig) *SeenIDs {
	if cfg.Max <= 0 {
		cfg.Max = DefaultSeenMax
	}
	if cfg.PerKey == 0 {
		cfg.PerKey = DefaultSeenPerKey
	}
	if cfg.Reserve <= 0 {
		cfg.Reserve = DefaultSeenReserve
	}
	if cfg.Priority == nil {
		cfg.Reserve = 0
	}
	if cfg.Shards <= 0 {
		cfg.Shards = DefaultSeenShards
	}
	s := &SeenIDs{
		max: cfg.Max, perKey: cfg.PerKey, reserve: min(cfg.Reserve, cfg.Max/2), priority: cfg.Priority,
		seed: maphash.MakeSeed(), shards: make([]seenShard, cfg.Shards),
	}
	for i := range s.shards {
		s.shards[i].keys = map[string]map[string]int64{}
		s.shards[i].buckets = map[int64][]seenEntry{}
	}
	return s
}

// Use records id as spent until forgetAt and reports ErrReplayed if it
// was already spent and not yet forgotten at now. The check and the
// record are one step. An id recorded here has no pubkey and so no quota;
// Options.Seen records ids with UseKey.
func (s *SeenIDs) Use(id string, forgetAt, now time.Time) error {
	return s.use(&s.shards[s.shard(id)], "", id, forgetAt, now)
}

// UseKey is Use for an event of pubkey: ErrReplayed for its id spent and
// not yet forgotten, ErrReplayKeyQuota when pubkey holds its quota of live
// ids, ErrReplayCacheReserved for a pubkey that is not a priority one once
// the cache is within the reserve of full, ErrReplayCacheFull when full.
// An event id commits to its pubkey, so a replay is always found under it.
func (s *SeenIDs) UseKey(pubkey, id string, forgetAt, now time.Time) error {
	return s.use(&s.shards[s.shard(pubkey)], pubkey, id, forgetAt, now)
}

// Len is the number of live ids, as of each shard's last call.
func (s *SeenIDs) Len() int { return int(s.live.Load()) }

func (s *SeenIDs) shard(key string) int {
	return int(maphash.String(s.seed, key) % uint64(len(s.shards)))
}

func (s *SeenIDs) use(sh *seenShard, key, id string, forgetAt, now time.Time) error {
	nowSec := now.Unix()
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if back := sh.clock - nowSec; back > 0 && back <= seenClockSlack {
		// Another call read the clock after this one and got here first: an
		// id forgotten at its time may have been spent, so it is refused.
		nowSec = sh.clock
		if forgetSecond(forgetAt) <= nowSec {
			return ErrReplayed
		}
	}
	s.expire(sh, nowSec)
	ids := sh.keys[key]
	if sec, ok := ids[id]; ok && sec > nowSec {
		return ErrReplayed
	}
	if key != "" && s.perKey > 0 {
		n := 0
		for i, sec := range ids {
			if sec <= nowSec {
				delete(ids, i) // expired: already off the live count
				continue
			}
			n++
		}
		if n >= s.perKey {
			return ErrReplayKeyQuota
		}
	}
	if err := s.take(sh, key, nowSec); err != nil {
		return err
	}
	if ids == nil {
		ids = map[string]int64{}
		sh.keys[key] = ids
	}
	sec := max(forgetSecond(forgetAt), nowSec+1)
	ids[id] = sec
	if _, ok := sh.buckets[sec]; !ok {
		heap.Push(&sh.order, sec)
	}
	sh.buckets[sec] = append(sh.buckets[sec], seenEntry{key, id, sec})
	return nil
}

// take counts one more live id, or refuses it at the capacity or, for a
// pubkey that is not a priority one, within the reserve of it.
func (s *SeenIDs) take(sh *seenShard, key string, nowSec int64) error {
	limit := int64(s.max)
	if s.reserve > 0 && !s.priority(key) {
		limit -= int64(s.reserve)
	}
	if s.live.Add(1) <= limit {
		return nil
	}
	s.live.Add(-1)
	// Other shards may hold ids already expired that no call has taken
	// off the live count yet: take them off, then look again. A shard busy
	// with another call is skipped (it expires its own), and waiting for
	// its lock while holding sh's could deadlock.
	for i := range s.shards {
		if o := &s.shards[i]; o != sh && o.mu.TryLock() {
			s.expire(o, nowSec)
			o.mu.Unlock()
		}
	}
	if s.live.Add(1) <= limit {
		return nil
	}
	s.live.Add(-1)
	if limit < int64(s.max) {
		return ErrReplayCacheReserved
	}
	return ErrReplayCacheFull
}

// expire takes every bucket of sh whose second has come off the live
// count, and deletes up to seenSweepBatch expired ids from its maps.
func (s *SeenIDs) expire(sh *seenShard, nowSec int64) {
	if nowSec > sh.clock || sh.clock-nowSec > seenClockSlack {
		sh.clock = nowSec
	}
	for sh.order.Len() > 0 && sh.order[0] <= nowSec {
		sec := heap.Pop(&sh.order).(int64)
		b := sh.buckets[sec]
		delete(sh.buckets, sec)
		s.live.Add(-int64(len(b)))
		sh.sweep = append(sh.sweep, b) // the bucket itself: O(1) however many ids expire at once
	}
	for n := 0; n < seenSweepBatch && len(sh.sweep) > 0; {
		b := sh.sweep[0]
		k := min(len(b), seenSweepBatch-n)
		for _, e := range b[:k] {
			if ids := sh.keys[e.key]; ids != nil {
				if ids[e.id] == e.sec {
					delete(ids, e.id)
				}
				if len(ids) == 0 {
					delete(sh.keys, e.key)
				}
			}
		}
		n += k
		if k == len(b) {
			sh.sweep[0] = nil
			sh.sweep = sh.sweep[1:]
		} else {
			clear(b[:k])
			sh.sweep[0] = b[k:]
		}
	}
	if len(sh.sweep) == 0 {
		sh.sweep = nil
	}
}

// forgetSecond rounds a forget time up to a whole second, so an id is
// never forgotten early.
func forgetSecond(t time.Time) int64 {
	s := t.Unix()
	if t.After(time.Unix(s, 0)) {
		s++
	}
	return s
}
