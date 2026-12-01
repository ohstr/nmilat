package bunker

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip46"
)

func TestServerSilenceAndDelayHooks(t *testing.T) {
	h := startServer(t, ServerConfig{
		Silent: func(c *Call) bool { return c.Method == nip46.MethodLogout },
		Delay: func(c *Call) time.Duration {
			if c.Method == nip46.MethodPing {
				return 300 * time.Millisecond
			}
			return 0
		},
	})
	c := dial(t, h, ClientOptions{})

	start := time.Now()
	if err := c.Ping(ctx5(t)); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 300*time.Millisecond {
		t.Fatalf("delayed ping answered in %s", d)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := c.Logout(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("silenced logout: %v", err)
	}
	for _, d := range h.decisions() {
		if d.Call.Method == nip46.MethodLogout {
			t.Fatal("a silenced request reached the policy")
		}
	}
}
