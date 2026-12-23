package client

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/ohstr/nmilat/wire"
)

// handConn is one connection to a handRelay.
type handConn struct {
	*websocket.Conn
	n    int // the relay's n-th connection, from 1
	path string
}

func (c *handConn) say(m json.Marshaler) {
	b, err := m.MarshalJSON()
	if err == nil {
		_ = c.WriteMessage(websocket.TextMessage, b)
	}
}

// goingAway ends the connection as a relay that restarts does, after
// everything said so far.
func (c *handConn) goingAway() {
	_ = c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseGoingAway, "restart"), time.Now().Add(time.Second))
}

// handRelay serves a relay whose every reaction the test writes: on gets
// each packet, on the connection's own goroutine, and reports whether the
// connection goes on. It returns the relay's ws:// URL.
func handRelay(t *testing.T, on func(c *handConn, pkt wire.Packet) bool) string {
	t.Helper()
	var conns atomic.Int32
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = ws.Close() }()
		c := &handConn{Conn: ws, n: int(conns.Add(1)), path: r.URL.String()}
		if !on(c, nil) { // connected
			return
		}
		for {
			_, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			var pl wire.RelayPayload
			if json.Unmarshal(data, &pl) != nil || !on(c, pl.Packet) {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http") + "/"
}
