package bolt11

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/flokiorg/go-flokicoin/chainutil/bech32"
)

// specVector is an entry of testdata/invoice-test.json, BOLT11's
// machine-readable test vectors (lightning/bolts bolt11/invoice-test.json).
type specVector struct {
	Description string `json:"description"`
	Valid       bool   `json:"valid"`
	Invoice     string `json:"invoice"`
}

// The spec's examples are signed with this key, by node specPayee, and
// carry this payment hash and secret unless noted.
const (
	specPriv    = "e126f68f7eafcc8b74f54d269fe206be715000f94dac067d1c04a8ca3b2db734"
	specPayee   = "03e7156ae33b0a208d0744199163177e909e80176e55d97a2f221ede0f934dd9ad"
	specHash    = "0001020304050607080900010203040506070809000102030405060708090102"
	specSecret  = "1111111111111111111111111111111111111111111111111111111111111111"
	specTime    = 1496314658
	specHashed  = "One piece of chocolate cake, one icecream cone, one pickle, one slice of swiss cheese, one slice of salami, one lollypop, one piece of cherry pie, one sausage, one cupcake, and one slice of watermelon"
	specHighS   = "Public-key recovery with high-S signature"
	specPicoBTC = "Please send 0.00967878534 BTC for a list of items within one week, amount in pico-BTC"
)

func specVectors(t *testing.T) []specVector {
	t.Helper()
	b, err := os.ReadFile("testdata/invoice-test.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []specVector
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs) != 31 {
		t.Fatalf("%d vectors", len(vs))
	}
	return vs
}

func decodeVector(t *testing.T, prefix string) *Invoice {
	t.Helper()
	for _, v := range specVectors(t) {
		if strings.HasPrefix(v.Description, prefix) {
			inv, err := Decode(v.Invoice)
			if err != nil {
				t.Fatalf("%s: %v", v.Description, err)
			}
			return inv
		}
	}
	t.Fatalf("no vector %q", prefix)
	return nil
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func specKey(t *testing.T) *secp256k1.PrivateKey {
	return secp256k1.PrivKeyFromBytes(unhex(t, specPriv))
}

// Every spec vector decodes exactly when it is valid.
func TestSpecVectorsValidity(t *testing.T) {
	for _, v := range specVectors(t) {
		inv, err := Decode(v.Invoice)
		if v.Valid && err != nil {
			t.Errorf("%s: %v", v.Description, err)
		}
		if !v.Valid && err == nil {
			t.Errorf("%s: decoded %+v", v.Description, inv)
		}
		if !v.Valid && !errors.Is(err, ErrInvoice) {
			t.Errorf("%s: %v is not ErrInvoice", v.Description, err)
		}
	}
}

// The valid vectors decode to what the spec's breakdowns say.
func TestSpecVectorsContent(t *testing.T) {
	for _, v := range specVectors(t) {
		if !v.Valid {
			continue
		}
		inv, err := Decode(v.Invoice)
		if err != nil {
			t.Fatal(v.Description, err)
		}
		if v.Description != specHighS && inv.PayeeHex() != specPayee {
			t.Errorf("%s: payee %s", v.Description, inv.PayeeHex())
		}
		if v.Description == specPicoBTC {
			continue
		}
		if inv.PaymentHashHex() != specHash || hex.EncodeToString(inv.PaymentSecret[:]) != specSecret || inv.Timestamp.Unix() != specTime {
			t.Errorf("%s: hash %x secret %x at %d", v.Description, inv.PaymentHash, inv.PaymentSecret, inv.Timestamp.Unix())
		}
	}

	donation := decodeVector(t, "Please make a donation")
	if donation.AmountMsat != 0 || donation.Description != "Please consider supporting this project" || donation.Expiry != time.Hour ||
		donation.MinFinalCLTVExpiryDelta != 18 || !reflect.DeepEqual(donation.Features, Features{8, 14}) || donation.Network() != "mainnet" {
		t.Errorf("donation: %+v", donation)
	}
	coffee := decodeVector(t, "Please send $3")
	if coffee.AmountMsat != 250_000_000 || coffee.Description != "1 cup coffee" || coffee.Expiry != time.Minute {
		t.Errorf("coffee: %+v", coffee)
	}
	if n := decodeVector(t, "Please send 0.0025 BTC"); n.Description != "ナンセンス 1杯" {
		t.Errorf("nonsense: %q", n.Description)
	}

	hashed := decodeVector(t, "Now send $24")
	if hashed.AmountMsat != 2_000_000_000 || hashed.DescriptionHash == nil || hashed.CheckDescription([]byte(specHashed)) != nil {
		t.Errorf("hashed: %+v", hashed)
	}
	if err := hashed.CheckDescription([]byte(specHashed + ".")); !errors.Is(err, ErrDescription) {
		t.Errorf("hashed, another description: %v", err)
	}

	if tb := decodeVector(t, "The same, on testnet"); tb.Prefix != "lntb" || tb.Network() != "testnet" ||
		len(tb.Fallbacks) != 1 || tb.Fallbacks[0].Version != 17 || len(tb.Fallbacks[0].Program) != 20 {
		t.Errorf("testnet: %+v", tb)
	}

	routed := decodeVector(t, "On mainnet, with fallback address 1Rusty")
	want := []RouteHop{
		{PubKey: [33]byte(unhex(t, "029e03a901b85534ff1e92c43c74431f7ce72046060fcf7a95c37e148f78c77255")), ShortChannelID: 66051<<40 | 263430<<16 | 1800,
			FeeBaseMsat: 1, FeeProportionalMillionths: 20, CLTVExpiryDelta: 3},
		{PubKey: [33]byte(unhex(t, "039e03a901b85534ff1e92c43c74431f7ce72046060fcf7a95c37e148f78c77255")), ShortChannelID: 197637<<40 | 395016<<16 | 2314,
			FeeBaseMsat: 2, FeeProportionalMillionths: 30, CLTVExpiryDelta: 4},
	}
	if len(routed.Routes) != 1 || !reflect.DeepEqual(routed.Routes[0], want) {
		t.Errorf("routes: %+v", routed.Routes)
	}
	if routed.Fallbacks[0].Version != 17 || hex.EncodeToString(routed.Fallbacks[0].Program) != "04b61f7dc1ea0dc99424464cc4064dc564d91e89" {
		t.Errorf("P2PKH fallback: %+v", routed.Fallbacks)
	}
	if f := decodeVector(t, "On mainnet, with fallback (P2SH)").Fallbacks; f[0].Version != 18 || len(f[0].Program) != 20 {
		t.Errorf("P2SH fallback: %+v", f)
	}
	if f := decodeVector(t, "On mainnet, with fallback (P2WPKH)").Fallbacks; f[0].Version != 0 || hex.EncodeToString(f[0].Program) != "751e76e8199196d454941c45d1b3a323f1433bd6" {
		t.Errorf("P2WPKH fallback: %+v", f)
	}
	if f := decodeVector(t, "On mainnet, with fallback (P2WSH)").Fallbacks; f[0].Version != 0 || len(f[0].Program) != 32 {
		t.Errorf("P2WSH fallback: %+v", f)
	}
	if f := decodeVector(t, "On mainnet, with fallback (P2TR)").Fallbacks; f[0].Version != 1 || len(f[0].Program) != 32 {
		t.Errorf("P2TR fallback: %+v", f)
	}

	pico := decodeVector(t, specPicoBTC)
	if pico.AmountMsat != 967_878_534 || pico.Expiry != 7*24*time.Hour || pico.MinFinalCLTVExpiryDelta != 10 ||
		pico.PaymentHashHex() != "462264ede7e14047e9b249da94fefc47f41f7d02ee9b091815a5506bc8abf75f" ||
		len(pico.Routes) != 1 || len(pico.Routes[0]) != 1 {
		t.Fatalf("pico: %+v", pico)
	}
	if h := pico.Routes[0][0]; hex.EncodeToString(h.PubKey[:]) != "03d06758583bb5154774a6eb221b1276c9e82d65bbaceca806d90e20c108f4b1c7" ||
		h.ShortChannelID != 589390<<40|3312<<16|1 || h.FeeBaseMsat != 1000 || h.FeeProportionalMillionths != 2500 || h.CLTVExpiryDelta != 40 {
		t.Errorf("pico hop: %+v", h)
	}

	beans := decodeVector(t, "Please send $30")
	if beans.AmountMsat != 2_500_000_000 || !reflect.DeepEqual(beans.Features, Features{8, 14, 99}) || !beans.Features.Has(99) || beans.Features.Has(100) {
		t.Errorf("beans: %+v", beans)
	}
	if upper := decodeVector(t, "Same, but all upper case"); !reflect.DeepEqual(upper, beans) {
		t.Errorf("upper case: %+v", upper)
	}
	if ignored := decodeVector(t, "Same, but including fields which must be ignored"); !reflect.DeepEqual(ignored, beans) {
		t.Errorf("ignored fields: %+v", ignored)
	}
	if meta := decodeVector(t, "Please send 0.01 BTC with payment metadata"); !bytes.Equal(meta.Metadata, []byte{0x01, 0xfa, 0xfa, 0xf0}) || !meta.Features.Has(48) {
		t.Errorf("metadata: %+v", meta)
	}
}

// Encode reproduces the spec's invoices byte for byte where its field
// order is the spec example's, and every valid vector round-trips.
func TestEncodeSpecVectors(t *testing.T) {
	exact := map[string]bool{
		"Please make a donation": true, "Please send $3 ": true, "Now send $24": true,
		"On mainnet, with fallback address 1Rusty": true, "On mainnet, with fallback (P2TR)": true,
	}
	matched := 0
	for _, v := range specVectors(t) {
		if !v.Valid || v.Description == specHighS {
			continue
		}
		inv, _ := Decode(v.Invoice)
		s, err := Encode(inv, specKey(t))
		if err != nil {
			t.Fatalf("%s: %v", v.Description, err)
		}
		again, err := Decode(s)
		if err != nil || !reflect.DeepEqual(again, inv) {
			t.Errorf("%s: round trip %+v, %v", v.Description, again, err)
		}
		for prefix := range exact {
			if strings.HasPrefix(v.Description, prefix) {
				matched++
				if s != v.Invoice {
					t.Errorf("%s:\n got %s\nwant %s", v.Description, s, v.Invoice)
				}
			}
		}
	}
	if matched != len(exact) {
		t.Fatalf("matched %d exact vectors", matched)
	}
}

func TestParseAmount(t *testing.T) {
	for in, want := range map[string]int64{
		"": 0, "1": 100_000_000_000, "2500u": 250_000_000, "20m": 2_000_000_000, "1n": 100, "10p": 1,
		"9678785340p": 967_878_534, "92233720368m": 9_223_372_036_800_000_000, "92233720368547758070p": 9_223_372_036_854_775_807,
	} {
		if got, err := ParseAmount(in); err != nil || got != want {
			t.Errorf("ParseAmount(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{
		"0", "01m", "m", "1x", "1.5m", "-1m", "1p", "2500000001p", // malformed or sub-millisatoshi
		"92233720369m", "92233720368547758080p", "99999999999999999999", "93000000", // past an int64 of msat
	} {
		if got, err := ParseAmount(in); !errors.Is(err, ErrAmount) || !errors.Is(err, ErrInvoice) {
			t.Errorf("ParseAmount(%q) = %d, %v", in, got, err)
		}
	}
}

func TestFormatAmount(t *testing.T) {
	for msat, want := range map[int64]string{
		100_000_000_000: "1", 250_000_000: "2500u", 2_000_000_000: "20m", 100: "1n", 1: "10p", 967_878_534: "9678785340p",
	} {
		if got, err := FormatAmount(msat); err != nil || got != want {
			t.Errorf("FormatAmount(%d) = %q, %v; want %q", msat, got, err, want)
		}
		if back, err := ParseAmount(want); err != nil || back != msat {
			t.Errorf("ParseAmount(%q) = %d, %v", want, back, err)
		}
	}
	// The largest amounts only fit with a multiplier.
	if got, err := FormatAmount(9_223_372_036_854_775_800); err != nil || got != "92233720368547758n" {
		t.Errorf("FormatAmount(max-7) = %q, %v", got, err)
	}
	// An int64 of msat ending in a digit other than 0 does not fit in pico.
	for _, msat := range []int64{0, -1, 9_223_372_036_854_775_807} {
		if got, err := FormatAmount(msat); !errors.Is(err, ErrAmount) {
			t.Errorf("FormatAmount(%d) = %q, %v", msat, got, err)
		}
	}
}

func TestParseHRP(t *testing.T) {
	for hrp, want := range map[string]struct {
		prefix string
		msat   int64
	}{
		"lnbc": {"lnbc", 0}, "lnbc2500u": {"lnbc", 250_000_000}, "lnbcrt1m": {"lnbcrt", 100_000_000},
		"lntbs10n": {"lntbs", 1000}, "lnfc50n": {"lnfc", 5000}, "LNBC1": {"lnbc", 100_000_000_000},
	} {
		p, msat, err := ParseHRP(hrp)
		if err != nil || p != want.prefix || msat != want.msat {
			t.Errorf("ParseHRP(%q) = %q %d %v", hrp, p, msat, err)
		}
	}
	for _, hrp := range []string{"", "ln", "ln1m", "bc1m", "lnbc1x", "lnbc0"} {
		if _, _, err := ParseHRP(hrp); !errors.Is(err, ErrInvoice) {
			t.Errorf("ParseHRP(%q): %v", hrp, err)
		}
	}
}

func TestPrefixes(t *testing.T) {
	for _, c := range []struct{ chain, network, prefix string }{
		{"bitcoin", "mainnet", "lnbc"}, {"bitcoin", "bitcoin", "lnbc"}, {"bitcoin", "testnet3", "lntb"}, {"bitcoin", "signet", "lntbs"},
		{"bitcoin", "regtest", "lnbcrt"}, {"Flokicoin", "mainnet", "lnfc"}, {"flokicoin", "regtest", "lnfcrt"}, {"bitcoin", "moon", ""},
	} {
		if got := PrefixFor(c.chain, c.network); got != c.prefix {
			t.Errorf("PrefixFor(%s, %s) = %q", c.chain, c.network, got)
		}
	}
	if Prefix("regtest") != "lnbcrt" || (&Invoice{Prefix: "lnbcrt"}).Network() != "regtest" || (&Invoice{Prefix: "lnxyz"}).Network() != "" {
		t.Fatal("Prefix / Network")
	}
}

// testInvoice is a regtest invoice signed by key.
func testInvoice(t *testing.T, key *secp256k1.PrivateKey, mutate func(*Invoice)) (string, *Invoice) {
	t.Helper()
	inv := &Invoice{
		Prefix: "lnbcrt", AmountMsat: 21_000, Timestamp: time.Unix(1_700_000_000, 0).UTC(), Description: "hashub",
		PaymentHash: [32]byte{1}, PaymentSecret: [32]byte{2}, Expiry: 10 * time.Minute, MinFinalCLTVExpiryDelta: 40,
		Features: Features{9, 15, 17},
	}
	if mutate != nil {
		mutate(inv)
	}
	s, err := Encode(inv, key)
	if err != nil {
		t.Fatal(err)
	}
	return s, inv
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	key := specKey(t)
	s, inv := testInvoice(t, key, nil)
	copy(inv.Payee[:], key.PubKey().SerializeCompressed())
	for _, in := range []string{s, strings.ToUpper(s), "lightning:" + s, " LIGHTNING:" + strings.ToUpper(s) + "\n"} {
		got, err := Decode(in)
		if err != nil || !reflect.DeepEqual(got, inv) {
			t.Fatalf("Decode(%q) = %+v, %v; want %+v", in, got, err, inv)
		}
	}
	if !inv.ExpiresAt().Equal(time.Unix(1_700_000_600, 0)) || inv.Expired(time.Unix(1_700_000_599, 0)) || !inv.Expired(time.Unix(1_700_000_600, 0)) {
		t.Fatal("ExpiresAt / Expired")
	}

	// A Flokicoin invoice with a description hash, metadata and the largest amount.
	h := [32]byte{9}
	s, inv = testInvoice(t, key, func(inv *Invoice) {
		inv.Prefix, inv.AmountMsat, inv.DescriptionHash, inv.Metadata = "lnfc", 9_223_372_036_854_775_800, &h, []byte{0xfa}
	})
	got, err := Decode(s)
	if err != nil || got.Prefix != "lnfc" || got.AmountMsat != inv.AmountMsat || *got.DescriptionHash != h || got.Description != "" || got.Network() != "mainnet" {
		t.Fatalf("flokicoin: %+v, %v", got, err)
	}
}

func TestDecodeNetwork(t *testing.T) {
	s, _ := testInvoice(t, specKey(t), nil)
	if _, err := DecodeWith(s, Options{Prefix: Prefix("regtest")}); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeWith(s, Options{Prefix: Prefix("mainnet")}); !errors.Is(err, ErrNetwork) {
		t.Fatalf("regtest invoice read as mainnet: %v", err)
	}
}

func TestDecodeKnownFeatures(t *testing.T) {
	s, _ := testInvoice(t, specKey(t), func(inv *Invoice) { inv.Features = Features{8, 14, 200} })
	if _, err := Decode(s); !errors.Is(err, ErrUnknownFeature) {
		t.Fatalf("feature 200: %v", err)
	}
	if _, err := DecodeWith(s, Options{KnownFeature: func(bit int) bool { return bit == 200 || KnownFeature(bit) }}); err != nil {
		t.Fatalf("feature 200, known: %v", err)
	}
}

// reencode re-signs an invoice after edit changes its data words.
func reencode(t *testing.T, s string, key *secp256k1.PrivateKey, edit func(hrp string, data []byte) []byte) string {
	t.Helper()
	hrp, words, err := bech32.DecodeNoLimit(s)
	if err != nil {
		t.Fatal(err)
	}
	data := edit(hrp, append([]byte(nil), words[:len(words)-signatureWords]...))
	msg, _ := bech32.ConvertBits(data, 5, 8, true)
	digest := sha256Sum(append([]byte(hrp), msg...))
	compact := ecdsaSignCompact(key, digest[:])
	sig, _ := bech32.ConvertBits(append(compact[1:], compact[0]-31), 8, 5, true)
	out, err := bech32.Encode(hrp, append(data, sig...))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDecodeRefusesMalformedFields(t *testing.T) {
	key := specKey(t)
	s, _ := testInvoice(t, key, nil)
	appendField := func(typ byte, field ...byte) func(string, []byte) []byte {
		return func(_ string, data []byte) []byte {
			return append(data, append([]byte{typ, byte(len(field) >> 5), byte(len(field) & 31)}, field...)...)
		}
	}
	for name, edit := range map[string]func(string, []byte) []byte{
		"second d": appendField(fieldDescription, 1, 2),
		"d and h":  appendField(fieldDescriptionHash, make([]byte, hashWords)...),
		"second x": appendField(fieldExpiry, 1),
		"non-minimal c": func(hrp string, data []byte) []byte {
			return appendField(fieldMinFinalCLTV, 0, 1)(hrp, dropField(data, fieldMinFinalCLTV))
		},
		"non-minimal 9": func(hrp string, data []byte) []byte {
			return appendField(fieldFeatures, 0, 1)(hrp, dropField(data, fieldFeatures))
		},
		"short p": func(hrp string, data []byte) []byte {
			return appendField(fieldPaymentHash, make([]byte, 51)...)(hrp, dropField(data, fieldPaymentHash))
		},
		"route of 50 bytes": appendField(fieldRoute, mustWords(make([]byte, 50))...),
		"empty f":           appendField(fieldFallback),
		"truncated field":   func(_ string, data []byte) []byte { return append(data, fieldMetadata, 0, 5, 1) },
		"no d nor h":        func(_ string, data []byte) []byte { return dropField(data, fieldDescription) },
		"d not UTF-8": func(hrp string, data []byte) []byte {
			return appendField(fieldDescription, mustWords([]byte{0xff})...)(hrp, dropField(data, fieldDescription))
		},
	} {
		if inv, err := Decode(reencode(t, s, key, edit)); !errors.Is(err, ErrInvoice) {
			t.Errorf("%s: %+v, %v", name, inv, err)
		}
	}
	if _, err := Decode(strings.Repeat("q", MaxLength+1)); !errors.Is(err, ErrInvoice) {
		t.Errorf("too long: %v", err)
	}
}

// With an n field the signature must verify against it, in low-S form.
func TestDecodeChecksSignatureAgainstN(t *testing.T) {
	key := specKey(t)
	other, _ := secp256k1.GeneratePrivateKey()
	s, _ := testInvoice(t, key, nil)
	withN := func(pub *secp256k1.PublicKey) func(string, []byte) []byte {
		return func(_ string, data []byte) []byte {
			n := mustWords(pub.SerializeCompressed())
			return append(data, append([]byte{fieldPayee, byte(len(n) >> 5), byte(len(n) & 31)}, n...)...)
		}
	}
	good := reencode(t, s, key, withN(key.PubKey()))
	inv, err := Decode(good)
	if err != nil || inv.PayeeHex() != hex.EncodeToString(key.PubKey().SerializeCompressed()) {
		t.Fatalf("n field: %+v, %v", inv, err)
	}
	if _, err := Decode(reencode(t, s, key, withN(other.PubKey()))); !errors.Is(err, ErrSignature) {
		t.Fatalf("n of another node: %v", err)
	}
	high := highS(t, good)
	if _, err := Decode(high); !errors.Is(err, ErrSignature) {
		t.Fatalf("high-S with n: %v", err)
	}
	// Without n, recovery takes either form (the spec's high-S vector).
	if _, err := Decode(highS(t, s)); err != nil {
		t.Fatalf("high-S without n: %v", err)
	}
}

func TestEncodeRefusals(t *testing.T) {
	key := specKey(t)
	for name, mutate := range map[string]func(*Invoice){
		"no secret":      func(inv *Invoice) { inv.PaymentSecret = [32]byte{} },
		"prefix":         func(inv *Invoice) { inv.Prefix = "bc" },
		"prefix digits":  func(inv *Invoice) { inv.Prefix = "lnbc1" },
		"amount":         func(inv *Invoice) { inv.AmountMsat = -1 },
		"timestamp":      func(inv *Invoice) { inv.Timestamp = time.Unix(1<<35, 0) },
		"expiry":         func(inv *Invoice) { inv.Expiry = time.Millisecond },
		"description":    func(inv *Invoice) { inv.Description = "\xff" },
		"fallback":       func(inv *Invoice) { inv.Fallbacks = []Fallback{{Version: 19}} },
		"long metadata":  func(inv *Invoice) { inv.Metadata = make([]byte, 640) },
		"empty route":    func(inv *Invoice) { inv.Routes = [][]RouteHop{{}} },
		"feature 5115+1": func(inv *Invoice) { inv.Features = Features{5115} },
	} {
		inv := &Invoice{Prefix: "lnbc", Timestamp: time.Unix(specTime, 0), PaymentSecret: [32]byte{1}}
		mutate(inv)
		if s, err := Encode(inv, key); !errors.Is(err, ErrInvoice) {
			t.Errorf("%s: %q, %v", name, s, err)
		}
	}
	if _, err := Encode(&Invoice{Prefix: "lnbc", PaymentSecret: [32]byte{1}}, nil); !errors.Is(err, ErrInvoice) {
		t.Errorf("no key: %v", err)
	}
}

// dropField removes every field of type typ from data (timestamp first).
func dropField(data []byte, typ byte) []byte {
	out := append([]byte(nil), data[:timestampWords]...)
	for rest := data[timestampWords:]; len(rest) >= 3; {
		n := int(rest[1])<<5 | int(rest[2])
		if rest[0] != typ {
			out = append(out, rest[:3+n]...)
		}
		rest = rest[3+n:]
	}
	return out
}

func mustWords(b []byte) []byte {
	w, err := bech32.ConvertBits(b, 8, 5, true)
	if err != nil {
		panic(err)
	}
	return w
}

func sha256Sum(b []byte) [32]byte { return sha256.Sum256(b) }

func ecdsaSignCompact(key *secp256k1.PrivateKey, digest []byte) []byte {
	return ecdsa.SignCompact(key, digest, true)
}

// highS replaces an invoice's signature s with n - s, flipping the
// recovery id so the same key still recovers from it.
func highS(t *testing.T, s string) string {
	t.Helper()
	hrp, words, err := bech32.DecodeNoLimit(s)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := bech32.ConvertBits(words[len(words)-signatureWords:], 5, 8, false)
	var sc secp256k1.ModNScalar
	sc.SetByteSlice(sig[32:64])
	sc.Negate()
	b := sc.Bytes()
	copy(sig[32:64], b[:])
	sig[64] ^= 1
	out, err := bech32.Encode(hrp, append(append([]byte(nil), words[:len(words)-signatureWords]...), mustWords(sig[:65])...))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// An invoice has a bech32 checksum: with bech32m's it is refused.
func TestDecodeRefusesBech32m(t *testing.T) {
	s, _ := testInvoice(t, specKey(t), nil)
	hrp, words, err := bech32.DecodeNoLimit(s)
	if err != nil {
		t.Fatal(err)
	}
	m, err := bech32.EncodeM(hrp, words)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{m, strings.ToUpper(m)} {
		if _, err := Decode(in); !errors.Is(err, ErrInvoice) {
			t.Errorf("Decode(%q) = %v", in, err)
		}
	}
}

// A known prefix with a multiplier and no digits is a broken amount, not an
// amountless invoice of another currency.
func TestParseHRPRefusesAMultiplierWithoutDigits(t *testing.T) {
	for _, hrp := range []string{"lnbcu", "lnbcm", "LNTBN", "lnbcrtp", "lnfcu"} {
		if p, msat, err := ParseHRP(hrp); !errors.Is(err, ErrAmount) {
			t.Errorf("ParseHRP(%q) = %q %d %v", hrp, p, msat, err)
		}
	}
	for _, hrp := range []string{"lnbc", "lntbs", "lnxyzm"} { // no amount, one of them another chain's
		if p, msat, err := ParseHRP(hrp); err != nil || p != hrp || msat != 0 {
			t.Errorf("ParseHRP(%q) = %q %d %v", hrp, p, msat, err)
		}
	}
}
