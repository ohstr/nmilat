package bunker

import (
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip46"
)

// An app publishes each request to every relay; a server on two of them
// decides and answers each once.
func TestServerHandlesARequestOnceAcrossRelays(t *testing.T) {
	h := startServer(t, ServerConfig{Relays: []string{startRelay(t), startRelay(t)}})
	c := dial(t, h, ClientOptions{})
	const pings = 3
	for i := 0; i < pings; i++ {
		if err := c.Ping(ctx5(t)); err != nil {
			t.Fatal(err)
		}
	}
	ev := note("once")
	if err := c.Sign(ctx5(t), ev); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond) // a second copy would arrive by now
	count := map[string]int{}
	for _, d := range h.decisions() {
		count[d.Call.Method]++
	}
	if count[nip46.MethodConnect] != 1 || count[nip46.MethodPing] != pings || count[nip46.MethodSignEvent] != 1 {
		t.Fatalf("decisions per method over two relays: %v", count)
	}
}

func TestSeenRequestsBounded(t *testing.T) {
	s := newSeenRequests(2)
	if !s.add("a", "1") || s.add("a", "1") || !s.add("b", "1") {
		t.Fatal("add: a request per client and id")
	}
	if !s.add("a", "2") || !s.add("a", "1") {
		t.Fatal("the oldest is forgotten first")
	}
}
