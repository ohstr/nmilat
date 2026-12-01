package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/wire"
)

// notice is a NOTICE message of exactly size bytes.
func notice(size int) []byte {
	const head, tail = `["NOTICE","`, `"]`
	return []byte(head + strings.Repeat("a", size-len(head)-len(tail)) + tail)
}

// sendingRelay is a relay that answers every connection by sending msg,
// with permessage-deflate when compress is set. It reports each
// handshake's Sec-WebSocket-Extensions and the close code it got back.
type sendingRelay struct {
	url        *url.URL
	conns      atomic.Int32
	mu         sync.Mutex
	extensions []string
	closeCodes []int
}

func newSendingRelay(t *testing.T, msg []byte, compress bool) *sendingRelay {
	t.Helper()
	r := &sendingRelay{}
	up := websocket.Upgrader{EnableCompression: compress}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ws, err := up.Upgrade(w, req, nil)
		if err != nil {
			return
		}
		defer func() { _ = ws.Close() }()
		r.conns.Add(1)
		r.mu.Lock()
		r.extensions = append(r.extensions, req.Header.Get("Sec-WebSocket-Extensions"))
		r.mu.Unlock()
		ws.EnableWriteCompression(compress)
		_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := ws.WriteMessage(websocket.TextMessage, msg); err != nil {
			return
		}
		_ = ws.SetReadDeadline(time.Now().Add(10 * time.Second))
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				var ce *websocket.CloseError
				if errors.As(err, &ce) {
					r.mu.Lock()
					r.closeCodes = append(r.closeCodes, ce.Code)
					r.mu.Unlock()
				}
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	r.url, _ = url.Parse("ws" + strings.TrimPrefix(srv.URL, "http"))
	return r
}

func (r *sendingRelay) closeCode(t *testing.T) int {
	t.Helper()
	waitUntil(t, "the relay's close frame", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return len(r.closeCodes) > 0
	})
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closeCodes[0]
}

// readOne returns the connection's first message, or the error it ended on.
func readOne(t *testing.T, c *Connection) (wire.SubscriptionResponse, error) {
	t.Helper()
	select {
	case m := <-c.Read():
		return m, nil
	case err := <-c.Errors():
		return nil, err
	case <-time.After(10 * time.Second):
		t.Fatal("no message and no error")
		return nil, nil
	}
}

func TestConnectionReadLimit(t *testing.T) {
	cases := []struct {
		name string
		cfg  ConnectionConfig
		want int64
	}{
		{"default", ConnectionConfig{}, DefaultMaxMessageBytes},
		{"configured", ConnectionConfig{MaxMessageBytes: 4096}, 4096},
		{"negative is the default", ConnectionConfig{MaxMessageBytes: -1}, DefaultMaxMessageBytes},
		{"relay's smaller", ConnectionConfig{RelayMaxMessageLength: 131072}, 131072 + relayEnvelopeBytes},
		{"configured smaller", ConnectionConfig{MaxMessageBytes: 4096, RelayMaxMessageLength: 131072}, 4096},
		{"relay's larger", ConnectionConfig{RelayMaxMessageLength: 64 << 20}, DefaultMaxMessageBytes},
		{"relay's at the edge", ConnectionConfig{RelayMaxMessageLength: 1<<63 - 1}, DefaultMaxMessageBytes},
	}
	for _, tc := range cases {
		if got := tc.cfg.ReadLimit(); got != tc.want {
			t.Errorf("%s: ReadLimit() = %d, want %d", tc.name, got, tc.want)
		}
	}
	if got := (*ConnectionConfig)(nil).ReadLimit(); got != DefaultMaxMessageBytes {
		t.Errorf("nil: ReadLimit() = %d, want %d", got, DefaultMaxMessageBytes)
	}
}

// A relay that sends one message over the limit ends that connection with
// ErrMessageTooLarge and a 1009 close frame. A message of exactly the
// limit still arrives.
func TestConnectionRefusesOversizedMessage(t *testing.T) {
	const limit = 64 << 10
	for _, compress := range []bool{false, true} {
		name := "plain"
		if compress {
			name = "compressed"
		}
		t.Run(name, func(t *testing.T) {
			cfg := &ConnectionConfig{MaxMessageBytes: limit, EnableCompression: compress}

			atLimit := newSendingRelay(t, notice(limit), compress)
			c, err := NewConnection(context.Background(), atLimit.url, cfg)
			if err != nil {
				t.Fatal(err)
			}
			m, err := readOne(t, c)
			if err != nil {
				t.Fatalf("a message of exactly the limit: %v", err)
			}
			if n, ok := m.(*wire.NoticeSubscriptionResponse); !ok || len(n.Message) != limit-len(`["NOTICE",""]`) {
				t.Fatalf("got %T, want the whole NOTICE", m)
			}
			c.Close()

			over := newSendingRelay(t, notice(limit+1), compress)
			c, err = NewConnection(context.Background(), over.url, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if _, err := readOne(t, c); !errors.Is(err, ErrMessageTooLarge) {
				t.Fatalf("one byte over the limit: err = %v, want ErrMessageTooLarge", err)
			}
			select {
			case <-c.Closed():
			case <-time.After(5 * time.Second):
				t.Fatal("the connection stayed open")
			}
			if code := over.closeCode(t); code != websocket.CloseMessageTooBig {
				t.Errorf("close code %d, want %d", code, websocket.CloseMessageTooBig)
			}
		})
	}
}

// Compression is off unless asked for: the handshake offers no
// permessage-deflate, so a relay cannot send a compressed message.
func TestConnectionOffersCompressionOnlyWhenAsked(t *testing.T) {
	r := newSendingRelay(t, notice(64), true)
	for _, on := range []bool{false, true} {
		c, err := NewConnection(context.Background(), r.url, &ConnectionConfig{EnableCompression: on})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readOne(t, c); err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.extensions[0] != "" {
		t.Errorf("default handshake offered %q", r.extensions[0])
	}
	if !strings.Contains(r.extensions[1], "permessage-deflate") {
		t.Errorf("EnableCompression handshake offered %q", r.extensions[1])
	}
}

// A deflate bomb: 32 MiB that compresses to well under the read limit.
// The connection reads no more than the limit of it once inflated, and
// ends with ErrMessageTooLarge instead of holding the message.
func TestConnectionRefusesDeflateBomb(t *testing.T) {
	const limit = 256 << 10
	bomb := notice(32 << 20)
	r := newSendingRelay(t, bomb, true)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	c, err := NewConnection(context.Background(), r.url, &ConnectionConfig{MaxMessageBytes: limit, EnableCompression: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := readOne(t, c); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("err = %v, want ErrMessageTooLarge", err)
	}

	runtime.ReadMemStats(&after)
	// The server side of this test allocates too; the bound only has to
	// tell a read of about the limit from a read of the whole bomb.
	if grew := after.TotalAlloc - before.TotalAlloc; grew > uint64(len(bomb))/2 {
		t.Errorf("allocated %d bytes reading a %d-byte bomb with a %d-byte limit", grew, len(bomb), limit)
	}
}

// The default limit takes a message over a megabyte, the size this
// repository's relay accepts, compressed or not.
func TestConnectionDefaultLimitTakesLargeMessages(t *testing.T) {
	const size = 1_500_000
	for _, compress := range []bool{false, true} {
		r := newSendingRelay(t, notice(size), compress)
		c, err := NewConnection(context.Background(), r.url, &ConnectionConfig{EnableCompression: compress})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readOne(t, c); err != nil {
			t.Fatalf("compress=%v: a %d-byte message: %v", compress, size, err)
		}
		c.Close()
	}
}

// A relay that sends an oversized message is a failing relay to the
// pool: the connection drops with ErrMessageTooLarge, the pool reconnects
// after its backoff, and nothing panics.
func TestSharedPoolDropsRelayOverReadLimit(t *testing.T) {
	r := newSendingRelay(t, notice(8<<10), false)
	var mu sync.Mutex
	var errs []error
	p := fastPool(SharedPoolConfig{
		Connection: &ConnectionConfig{MaxMessageBytes: 4 << 10},
		OnDisconnect: func(_ string, err error, _ int) {
			mu.Lock()
			errs = append(errs, err)
			mu.Unlock()
		},
	})
	defer p.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := p.Subscribe(ctx, SubscribeRequest{
		Relays:  []string{r.url.String()},
		Filters: []nip01.SubscriptionFilter{{Kinds: []int{1}}},
	}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "a reconnect after the oversized message", func() bool { return r.conns.Load() >= 3 })
	mu.Lock()
	defer mu.Unlock()
	if len(errs) == 0 || !errors.Is(errs[0], ErrMessageTooLarge) {
		t.Fatalf("disconnect errors %v, want ErrMessageTooLarge", errs)
	}
}

// The pool honours a relay's NIP-11 max_message_length when it is
// smaller than its own limit.
func TestSharedPoolHonoursRelayMaxMessageLength(t *testing.T) {
	r := newSendingRelay(t, notice(8<<10), false)
	var mu sync.Mutex
	var errs []error
	p := fastPool(SharedPoolConfig{
		RelayMaxMessageLength: func(string) int64 { return 2 << 10 },
		OnDisconnect: func(_ string, err error, _ int) {
			mu.Lock()
			errs = append(errs, err)
			mu.Unlock()
		},
	})
	defer p.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := p.Subscribe(ctx, SubscribeRequest{
		Relays:  []string{r.url.String()},
		Filters: []nip01.SubscriptionFilter{{Kinds: []int{1}}},
	}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "a disconnect", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(errs) > 0
	})
	mu.Lock()
	defer mu.Unlock()
	if !errors.Is(errs[0], ErrMessageTooLarge) {
		t.Fatalf("disconnect error %v, want ErrMessageTooLarge", errs[0])
	}
}

// A large event the relay accepted reaches a pool with the default limit,
// and the relay offers no compression to a client that asks for it.
func TestSharedPoolDeliversLargeEventFromRealRelay(t *testing.T) {
	u, _ := startRealRelay(t, 100)
	big := signedNote(t, 1, 1_700_000_000, strings.Repeat("x", 900_000))
	publish(t, u, big)

	p := fastPool(SharedPoolConfig{Connection: &ConnectionConfig{EnableCompression: true}})
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	evs, err := p.Fetch(ctx, []string{u.String()}, nip01.SubscriptionFilter{IDs: []string{big.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || evs[0].Event.ID != big.ID {
		t.Fatalf("got %d events, want the large one", len(evs))
	}

	d := websocket.Dialer{EnableCompression: true}
	ws, resp, err := d.Dial(u.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ws.Close() }()
	if ext := resp.Header.Get("Sec-WebSocket-Extensions"); ext != "" {
		t.Errorf("the relay negotiated %q", ext)
	}
}
