package client

import (
	"context"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
)

// A relay registers a REQ some time after it arrives; an ephemeral event
// published before then is lost. Ready (and WaitReady) say when it is not.
func TestSubscriptionReadyCatchesEphemeralEvents(t *testing.T) {
	relay := newScriptRelay(t, &scriptRelay{reqDelay: 300 * time.Millisecond, ephemeral: true}, false)
	reader, writer := fastPool(SharedPoolConfig{}), fastPool(SharedPoolConfig{})
	defer reader.Close()
	defer writer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	filter := []nip01.SubscriptionFilter{{Kinds: []int{20001}}}
	relays := []string{relay.url.String()}

	// Without waiting, the event goes out before the relay registered the
	// REQ: this is the race NIP-46 answers lost.
	early, err := reader.Subscribe(ctx, SubscribeRequest{Relays: relays, Filters: filter})
	if err != nil {
		t.Fatal(err)
	}
	writer.Publish(ctx, relays, signedNote(t, 20001, uint64(time.Now().Unix()), "early"))
	select {
	case <-early.Ready():
		t.Fatal("Ready before the relay registered the REQ")
	default:
	}
	select {
	case re := <-early.Events():
		t.Fatalf("got %q though the relay had not registered the REQ", re.Event.Content)
	case <-early.Ready():
	}
	early.Close()

	sub, err := reader.Subscribe(ctx, SubscribeRequest{Relays: relays, Filters: filter, WaitReady: true})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	select {
	case <-sub.Ready():
	default:
		t.Fatal("WaitReady returned before Ready")
	}
	writer.Publish(ctx, relays, signedNote(t, 20001, uint64(time.Now().Unix()), "after ready"))
	select {
	case re := <-sub.Events():
		if re.Event.Content != "after ready" {
			t.Fatalf("got %q", re.Event.Content)
		}
	case <-ctx.Done():
		t.Fatal("the event published after Ready never came")
	}
}

// A relay that is down does not hold Ready back, and WaitReady gives up
// with ctx.
func TestSubscriptionReadyWithARelayDown(t *testing.T) {
	good := newScriptRelay(t, &scriptRelay{}, false)
	dead := newScriptRelay(t, &scriptRelay{}, false)
	dead.srv.Close()
	pool := fastPool(SharedPoolConfig{})
	defer pool.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sub, err := pool.Subscribe(ctx, SubscribeRequest{Relays: []string{good.url.String(), dead.url.String()},
		Filters: []nip01.SubscriptionFilter{{Kinds: []int{1}}}, WaitReady: true})
	if err != nil {
		t.Fatal(err)
	}
	sub.Close()

	// Once the dead relay is in backoff, a new subscription is Ready as
	// soon as the good one registers it.
	start := time.Now()
	sub, err = pool.Subscribe(ctx, SubscribeRequest{Relays: []string{good.url.String(), dead.url.String()},
		Filters: []nip01.SubscriptionFilter{{Kinds: []int{1}}}, WaitReady: true})
	if err != nil || time.Since(start) > time.Second {
		t.Fatalf("second subscription: %v after %s", err, time.Since(start))
	}
	sub.Close()

	slow := newScriptRelay(t, &scriptRelay{reqDelay: time.Hour}, false)
	short, cancelShort := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancelShort()
	if _, err := pool.Subscribe(short, SubscribeRequest{Relays: []string{slow.url.String()},
		Filters: []nip01.SubscriptionFilter{{Kinds: []int{1}}}, WaitReady: true}); err != context.DeadlineExceeded {
		t.Fatalf("WaitReady on a relay that never registers: %v", err)
	}
}
