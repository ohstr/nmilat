package client

import (
	"context"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
)

// Pool's connection comes up before the relay registered its REQ;
// SyncedConn and WaitSynced wait for that, so an ephemeral event published
// after them reaches OnEvent.
func TestPoolSyncedConnCatchesEphemeralEvents(t *testing.T) {
	relay := newScriptRelay(t, &scriptRelay{reqDelay: 300 * time.Millisecond, ephemeral: true}, false)
	got := make(chan string, 4)
	pool, err := NewPool(PoolConfig{
		Filter:  nip01.NewSubscriptionFilterGroup(&nip01.SubscriptionFilter{Kinds: []int{20001}}),
		OnEvent: func(_ *Connection, ev *nip01.Event) { got <- ev.Content },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer func() { cancel(); pool.Wait() }()
	key := relay.url.String()
	if err := pool.Add(ctx, key); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Conn(ctx, key, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := pool.WaitSynced(ctx); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 200*time.Millisecond {
		t.Fatalf("WaitSynced returned %s after the connection, before the relay registered the REQ", time.Since(start))
	}
	if _, err := pool.SyncedConn(ctx, key, time.Second); err != nil {
		t.Fatal(err)
	}
	writer := fastPool(SharedPoolConfig{})
	defer writer.Close()
	writer.Publish(ctx, []string{key}, signedNote(t, 20001, uint64(time.Now().Unix()), "after sync"))
	select {
	case c := <-got:
		if c != "after sync" {
			t.Fatalf("got %q", c)
		}
	case <-ctx.Done():
		t.Fatal("the event published after the sync never came")
	}

	// A relay that is down does not hold WaitSynced back.
	dead := newScriptRelay(t, &scriptRelay{}, false)
	dead.srv.Close()
	_ = pool.Add(ctx, dead.url.String())
	if err := pool.WaitSynced(ctx); err != nil {
		t.Fatalf("with a dead relay: %v", err)
	}
	if _, err := pool.SyncedConn(ctx, dead.url.String(), time.Second); err == nil {
		t.Fatal("SyncedConn of a dead relay")
	}
}
