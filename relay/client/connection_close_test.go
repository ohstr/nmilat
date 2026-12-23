package client

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/wire"
)

// floodRelay sends the same event for as long as the connection lasts.
func floodRelay(t *testing.T) *url.URL {
	ev := signedNote(t, 1, 1_700_000_000, "x")
	raw := handRelay(t, func(c *handConn, pkt wire.Packet) bool {
		rq, ok := pkt.(*wire.RequestPacket)
		if !ok {
			return true
		}
		b, _ := (&wire.EventSubscriptionResponse{SubscriptionID: rq.SubscriptionID, Event: ev}).MarshalJSON()
		for c.WriteMessage(1, b) == nil {
		}
		return false
	})
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// Close while events arrive ends the subscription's channel without a send
// on it after.
func TestConnectionCloseWhileEventsArrive(t *testing.T) {
	u := floodRelay(t)
	for i := range 150 {
		c, err := NewConnection(context.Background(), u, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, events, done := c.Subscribe(nip01.NewSubscriptionFilterGroup(&kind1))
		<-events
		time.Sleep(time.Duration(i%50) * 10 * time.Microsecond)
		c.Close()
		<-done
	}
}

// The interleaving itself: a send that found the subscription before Close
// took it away.
func TestSubDispatchSendAfterClose(t *testing.T) {
	sd := &subDispatch{events: make(chan *wire.EventSubscriptionResponse), done: make(chan struct{})}
	stop := make(chan interface{})
	sent := make(chan struct{})
	go func() {
		sd.send(&wire.EventSubscriptionResponse{}, stop) // blocks: nobody reads
		close(sent)
	}()
	close(stop) // as Close does before it closes the subscriptions
	<-sent
	sd.close()
	sd.close()
	sd.send(&wire.EventSubscriptionResponse{}, stop)
	if _, ok := <-sd.events; ok {
		t.Fatal("an event after close")
	}
}

// Publish reports the OK that came just before the relay closed.
func TestConnectionPublishKeepsTheAnswerBeforeTheClose(t *testing.T) {
	raw := handRelay(t, func(c *handConn, pkt wire.Packet) bool {
		if ep, ok := pkt.(*wire.EventPacket); ok {
			c.say(&wire.OkSubscriptionResponse{EventID: ep.Event.ID, Accepted: true})
			c.goingAway()
		}
		return true
	})
	u, _ := url.Parse(raw)
	ev := note(t, 1, "x")
	for range 40 {
		if ok, err := PublishEventToRelay(context.Background(), u, ev); err != nil || !ok.Accepted {
			t.Fatalf("PublishEventToRelay = %+v, %v", ok, err)
		}
	}
}

// A relay that closes right after EOSE has answered in full.
func TestReadEventsFromRelayThatClosesAfterEOSE(t *testing.T) {
	ev := note(t, 1, "x")
	raw := handRelay(t, func(c *handConn, pkt wire.Packet) bool {
		if rq, ok := pkt.(*wire.RequestPacket); ok {
			c.say(&wire.EventSubscriptionResponse{SubscriptionID: rq.SubscriptionID, Event: ev})
			c.say(&wire.EOSESubscriptionResponse{SubscriptionID: rq.SubscriptionID})
			c.goingAway()
		}
		return true
	})
	u, _ := url.Parse(raw)
	for range 40 {
		evs, err := ReadEventsFromRelay(context.Background(), u, nip01.NewSubscriptionFilterGroup(&kind1))
		if err != nil || len(evs) != 1 {
			t.Fatalf("got %d events, %v", len(evs), err)
		}
	}
}
