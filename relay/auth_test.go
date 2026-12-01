package relay

import (
	"context"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip11"
	"github.com/ohstr/nmilat/nip42"
	"github.com/ohstr/nmilat/wire"
)

// Shared test keypair (see test_common_test.go's publicKey).
const (
	authTestPrivKey = "0acd12cbf0fb87cd13b17bc9b57dffd11b3870b407984cec5a4ce2a69b90268c"
	authTestPubKey  = publicKey
)

// newAuthTestSession builds a Session with AuthRequired on, relayURL as its
// configured identity, and challenge as the value already sent to the
// client. Uses a real EventStore so authed EVENT inserts don't panic.
func newAuthTestSession(t *testing.T, relayURL, challenge string) *Session {
	t.Helper()
	sc := NewSessionContext(newStore(t), &ClientInfo{}, &nip11.Metadata{
		URL:        relayURL,
		Limitation: nip11.Limitation{AuthRequired: true},
	}, nil, nil, nil)
	return &Session{SessionContext: sc, challenge: challenge}
}

func TestProcessAuth_Success(t *testing.T) {
	sess := newAuthTestSession(t, "wss://relay.example", "chal-1")

	ev := nip42.NewAuthEvent("chal-1", "wss://relay.example")
	if err := ev.Sign(authTestPrivKey); err != nil {
		t.Fatalf("sign: %v", err)
	}

	if err := sess.processAuth(context.Background(), &wire.AuthPacket{Event: ev}); err != nil {
		t.Fatalf("processAuth: %v", err)
	}

	if sess.AuthedPubkey() != authTestPubKey {
		t.Fatalf("AuthedPubkey() = %q, want %q", sess.AuthedPubkey(), authTestPubKey)
	}

	reply := <-sess.incoming
	ok, isOk := reply.(*wire.OkSubscriptionResponse)
	if !isOk {
		t.Fatalf("reply type = %T, want *wire.OkSubscriptionResponse", reply)
	}
	if !ok.Accepted {
		t.Fatalf("Accepted = false, want true (message: %s)", ok.Message)
	}
}

// Regression test: an AUTH event addressed to a different relay must be
// rejected, not accepted because the tag matched itself.
func TestProcessAuth_RejectsRelayTagForAnotherRelay(t *testing.T) {
	sess := newAuthTestSession(t, "wss://real-relay.example", "chal-2")

	ev := nip42.NewAuthEvent("chal-2", "wss://attacker.example")
	if err := ev.Sign(authTestPrivKey); err != nil {
		t.Fatalf("sign: %v", err)
	}

	if err := sess.processAuth(context.Background(), &wire.AuthPacket{Event: ev}); err != nil {
		t.Fatalf("processAuth: %v", err)
	}

	if sess.AuthedPubkey() != "" {
		t.Fatalf("AuthedPubkey() = %q, want empty -- event's relay tag did not match this relay", sess.AuthedPubkey())
	}

	reply := <-sess.incoming
	ok, isOk := reply.(*wire.OkSubscriptionResponse)
	if !isOk {
		t.Fatalf("reply type = %T, want *wire.OkSubscriptionResponse", reply)
	}
	if ok.Accepted {
		t.Fatal("Accepted = true, want false for an AUTH event addressed to a different relay")
	}
}

// authOutcome runs one signed AUTH naming tagURL against a session whose
// configured URL is relayURL, and reports whether it was accepted.
func authOutcome(t *testing.T, relayURL, tagURL string) (accepted bool, message string) {
	t.Helper()
	sess := newAuthTestSession(t, relayURL, "chal-n")
	ev := nip42.NewAuthEvent("chal-n", tagURL)
	if err := ev.Sign(authTestPrivKey); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := sess.processAuth(context.Background(), &wire.AuthPacket{Event: ev}); err != nil {
		t.Fatalf("processAuth: %v", err)
	}
	ok, isOk := (<-sess.incoming).(*wire.OkSubscriptionResponse)
	if !isOk {
		t.Fatal("reply is not an OK")
	}
	if ok.Accepted != (sess.AuthedPubkey() == authTestPubKey) {
		t.Fatalf("Accepted = %v but AuthedPubkey() = %q", ok.Accepted, sess.AuthedPubkey())
	}
	return ok.Accepted, ok.Message
}

// NIP-42 allows the relay tag to be compared after URL normalization: a
// client naming the configured relay in a different but equivalent
// spelling authenticates.
func TestProcessAuth_AcceptsNormalizedRelayTag(t *testing.T) {
	for _, tc := range []struct{ relayURL, tag string }{
		{"wss://relay.example", "wss://relay.example/"},
		{"wss://relay.example/", "wss://Relay.Example:443"},
		{"ws://relay.example", "wss://relay.example"}, // TLS-terminating proxy
		{"ws://localhost:7777/", "ws://LOCALHOST:7777"},
	} {
		if accepted, msg := authOutcome(t, tc.relayURL, tc.tag); !accepted {
			t.Errorf("relay %q, tag %q: refused (%s), want accepted", tc.relayURL, tc.tag, msg)
		}
	}
}

func TestProcessAuth_RejectsOtherHostPathOrEmptyURL(t *testing.T) {
	for _, tc := range []struct{ relayURL, tag string }{
		{"wss://relay.example", "wss://relay.example.attacker.example"},
		{"wss://relay.example/nostr", "wss://relay.example/other"},
		{"wss://relay.example", "ws://relay.example"}, // downgrade: plaintext tag on a TLS relay
		{"ws://relay.example:7777", "wss://relay.example"},
		{"", "wss://relay.example"},
		{"", ""},
	} {
		accepted, msg := authOutcome(t, tc.relayURL, tc.tag)
		if accepted {
			t.Errorf("relay %q, tag %q: accepted, want refused", tc.relayURL, tc.tag)
			continue
		}
		if !strings.Contains(msg, nip42.ErrRelayTagMismatch.Error()) {
			t.Errorf("relay %q, tag %q: message %q, want it to name %q", tc.relayURL, tc.tag, msg, nip42.ErrRelayTagMismatch)
		}
	}
}

func TestProcessAuth_NoChallengeSent(t *testing.T) {
	sess := newAuthTestSession(t, "wss://relay.example", "")

	ev := nip42.NewAuthEvent("whatever", "wss://relay.example")
	if err := ev.Sign(authTestPrivKey); err != nil {
		t.Fatalf("sign: %v", err)
	}

	if err := sess.processAuth(context.Background(), &wire.AuthPacket{Event: ev}); err != nil {
		t.Fatalf("processAuth: %v", err)
	}

	if sess.AuthedPubkey() != "" {
		t.Fatalf("AuthedPubkey() = %q, want empty", sess.AuthedPubkey())
	}

	reply := <-sess.incoming
	notice, isNotice := reply.(*wire.NoticeSubscriptionResponse)
	if !isNotice {
		t.Fatalf("reply type = %T, want *wire.NoticeSubscriptionResponse", reply)
	}
	if notice.Message != "auth: no challenge sent" {
		t.Fatalf("Message = %q, want %q", notice.Message, "auth: no challenge sent")
	}
}

func TestProcessAuth_InvalidSignature(t *testing.T) {
	sess := newAuthTestSession(t, "wss://relay.example", "chal-3")

	ev := nip42.NewAuthEvent("chal-3", "wss://relay.example")
	if err := ev.Sign(authTestPrivKey); err != nil {
		t.Fatalf("sign: %v", err)
	}
	// Corrupt the signature only, so Verify() is what fails; a signature
	// already starting 00 would be left unchanged.
	if strings.HasPrefix(ev.Sig, "00") {
		ev.Sig = "ff" + ev.Sig[2:]
	} else {
		ev.Sig = "00" + ev.Sig[2:]
	}

	if err := sess.processAuth(context.Background(), &wire.AuthPacket{Event: ev}); err != nil {
		t.Fatalf("processAuth: %v", err)
	}

	if sess.AuthedPubkey() != "" {
		t.Fatalf("AuthedPubkey() = %q, want empty", sess.AuthedPubkey())
	}

	reply := <-sess.incoming
	ok, isOk := reply.(*wire.OkSubscriptionResponse)
	if !isOk {
		t.Fatalf("reply type = %T, want *wire.OkSubscriptionResponse", reply)
	}
	if ok.Accepted {
		t.Fatal("Accepted = true, want false for a corrupted signature")
	}
}

// REQ and EVENT are rejected before AUTH and allowed after.
func TestAuthGating_RequestAndEvent(t *testing.T) {
	sess := newAuthTestSession(t, "wss://relay.example", "chal-4")

	req := &wire.RequestPacket{SubscriptionID: "sub-1", Filters: CreateFilter([]int{}, 10)}
	if err := sess.processRequest(context.Background(), req); err != nil {
		t.Fatalf("processRequest (unauthed): %v", err)
	}
	if reply := <-sess.incoming; reply == nil {
		t.Fatal("expected a NOTICE reply for unauthed REQ")
	} else if _, isNotice := reply.(*wire.NoticeSubscriptionResponse); !isNotice {
		t.Fatalf("reply type = %T, want *wire.NoticeSubscriptionResponse", reply)
	}
	if reply := <-sess.incoming; reply == nil {
		t.Fatal("expected a CLOSED reply for unauthed REQ")
	} else if _, isClosed := reply.(*wire.ClosedSubscriptionResponse); !isClosed {
		t.Fatalf("reply type = %T, want *wire.ClosedSubscriptionResponse", reply)
	}

	ev := CreateEvent(t, 1)
	if err := sess.processEvent(context.Background(), &wire.EventPacket{Event: ev}); err != nil {
		t.Fatalf("processEvent (unauthed): %v", err)
	}
	if reply := <-sess.incoming; reply == nil {
		t.Fatal("expected an OK reply for unauthed EVENT")
	} else if ok, isOk := reply.(*wire.OkSubscriptionResponse); !isOk || ok.Accepted {
		t.Fatalf("reply = %+v, want OK false for unauthed EVENT", reply)
	}

	// Authenticate, then drain its own OK reply.
	authEv := nip42.NewAuthEvent("chal-4", "wss://relay.example")
	if err := authEv.Sign(authTestPrivKey); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := sess.processAuth(context.Background(), &wire.AuthPacket{Event: authEv}); err != nil {
		t.Fatalf("processAuth: %v", err)
	}
	<-sess.incoming

	if err := sess.processEvent(context.Background(), &wire.EventPacket{Event: ev}); err != nil {
		t.Fatalf("processEvent (authed): %v", err)
	}
	reply := <-sess.incoming
	ok, isOk := reply.(*wire.OkSubscriptionResponse)
	if !isOk {
		t.Fatalf("reply type = %T, want *wire.OkSubscriptionResponse", reply)
	}
	if !ok.Accepted {
		t.Fatalf("Accepted = false, want true once authed (message: %s)", ok.Message)
	}
}
