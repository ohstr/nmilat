// Package bolt11 reads and writes BOLT11 Lightning invoices as the BOLT11
// spec requires of a reader and a writer: the amount in the human-readable
// part (refusing sub-millisatoshi amounts and any that does not fit an
// int64), exactly one payment hash and payment secret, a description or its
// hash, and the signature, checked against the n field when there is one
// and otherwise used to recover the payee's node key.
//
// Amounts are in millisatoshi, or milli-loki on Flokicoin: BOLT11's unit is
// the chain's whole coin, so the arithmetic is the same.
//
// nip57.DecodeBolt11 stays the lenient reader NIP-57 receipts need; this
// package is for a payer or payee that must trust what it reads.
package bolt11

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/flokiorg/go-flokicoin/chainutil/bech32"
)

// DefaultExpiry is an invoice's expiry when it carries no x field.
const DefaultExpiry = time.Hour

// DefaultMinFinalCLTVExpiryDelta is the final CLTV delta of an invoice
// with no c field.
const DefaultMinFinalCLTVExpiryDelta = 18

// MaxLength bounds the invoice string Decode reads.
const MaxLength = 7089

// Tagged field types (BOLT11 "Tagged Fields").
const (
	fieldPaymentHash     = 1  // p
	fieldRoute           = 3  // r
	fieldFeatures        = 5  // 9
	fieldExpiry          = 6  // x
	fieldFallback        = 9  // f
	fieldDescription     = 13 // d
	fieldPaymentSecret   = 16 // s
	fieldPayee           = 19 // n
	fieldDescriptionHash = 23 // h
	fieldMinFinalCLTV    = 24 // c
	fieldMetadata        = 27 // m
)

const (
	timestampWords = 7   // 35 bits
	signatureWords = 104 // 65 bytes: r, s and the recovery id
	hashWords      = 52  // 32 bytes
	payeeWords     = 53  // 33 bytes
	routeHopSize   = 51  // pubkey 33, short channel id 8, fees 4+4, cltv delta 2
	maxFieldWords  = 1<<10 - 1
)

var (
	// ErrInvoice is wrapped by every refusal of Decode and Encode.
	ErrInvoice = errors.New("bolt11: invalid invoice")
	// ErrAmount is an amount that is malformed, below a millisatoshi, or
	// too large for an int64; it also matches ErrInvoice.
	ErrAmount = fmt.Errorf("%w: amount", ErrInvoice)
	// ErrSignature is a signature that does not verify against the n
	// field, a high-S one with an n field, or one no key can be recovered
	// from; it also matches ErrInvoice.
	ErrSignature = fmt.Errorf("%w: signature", ErrInvoice)
	// ErrUnknownFeature is a required (even) feature bit the reader does
	// not know; it also matches ErrInvoice.
	ErrUnknownFeature = fmt.Errorf("%w: unknown required feature", ErrInvoice)
	// ErrNetwork is an invoice for another network than the one asked for.
	ErrNetwork = errors.New("bolt11: invoice for another network")
	// ErrDescription is a description that is not the one the invoice's
	// description hash commits to.
	ErrDescription = errors.New("bolt11: description does not match the invoice's hash")
)

// Invoice is a decoded invoice, or one to encode.
type Invoice struct {
	// Prefix is "ln" and the network's currency: "lnbc" (Bitcoin mainnet),
	// "lntb" (testnet), "lntbs" (signet), "lnbcrt" (regtest), "lnfc"
	// (Flokicoin mainnet), ...
	Prefix string
	// AmountMsat is the amount asked, in millisatoshi; 0 for an invoice
	// without one.
	AmountMsat int64
	// Timestamp is when the invoice was created, to the second.
	Timestamp time.Time
	// PaymentHash is the p field, the hash whose preimage proves payment.
	PaymentHash [32]byte
	// PaymentSecret is the s field, sent to the payee in the onion.
	PaymentSecret [32]byte
	// Description is the d field; DescriptionHash, when set, is the h field
	// in its place.
	Description     string
	DescriptionHash *[32]byte
	// Payee is the payee node's compressed public key: the n field, or the
	// key recovered from the signature. Encode ignores it.
	Payee [33]byte
	// Expiry is the x field; DefaultExpiry when there is none.
	Expiry time.Duration
	// MinFinalCLTVExpiryDelta is the c field;
	// DefaultMinFinalCLTVExpiryDelta when there is none.
	MinFinalCLTVExpiryDelta uint64
	// Metadata is the m field, nil when absent.
	Metadata []byte
	// Features are the feature bits of the 9 field, ascending.
	Features Features
	// Fallbacks are the f fields of a version this package knows (a
	// witness version 0 to 16, 17 for P2PKH, 18 for P2SH), in order.
	Fallbacks []Fallback
	// Routes are the r fields, each a private route to the payee.
	Routes [][]RouteHop
}

// Fallback is an on-chain fallback address (an f field): a witness version
// and program, or version 17 and a public key hash, or 18 and a script hash.
type Fallback struct {
	Version byte
	Program []byte
}

// RouteHop is one entry of an r field.
type RouteHop struct {
	PubKey                    [33]byte
	ShortChannelID            uint64
	FeeBaseMsat               uint32
	FeeProportionalMillionths uint32
	CLTVExpiryDelta           uint16
}

// ExpiresAt is when the invoice can no longer be paid.
func (inv *Invoice) ExpiresAt() time.Time { return inv.Timestamp.Add(inv.Expiry) }

// Expired reports whether the invoice has expired at now.
func (inv *Invoice) Expired(now time.Time) bool { return !now.Before(inv.ExpiresAt()) }

// PayeeHex is Payee as lowercase hex.
func (inv *Invoice) PayeeHex() string { return hex.EncodeToString(inv.Payee[:]) }

// PaymentHashHex is PaymentHash as lowercase hex.
func (inv *Invoice) PaymentHashHex() string { return hex.EncodeToString(inv.PaymentHash[:]) }

// Network is the network the invoice's prefix names (see Networks), or ""
// for a prefix this package does not list.
func (inv *Invoice) Network() string {
	for _, n := range Networks {
		if n.Prefix == inv.Prefix {
			return n.Network
		}
	}
	return ""
}

// CheckDescription checks description is the invoice's: equal to its d
// field, or hashing to its h field (LUD-06 checks an LNURL-pay invoice
// against the payRequest's metadata this way).
func (inv *Invoice) CheckDescription(description []byte) error {
	if inv.DescriptionHash != nil {
		if sha256.Sum256(description) != *inv.DescriptionHash {
			return ErrDescription
		}
		return nil
	}
	if string(description) != inv.Description {
		return ErrDescription
	}
	return nil
}

// NetworkPrefix is one chain and network's invoice prefix.
type NetworkPrefix struct {
	Chain   string // "bitcoin" or "flokicoin"
	Network string // "mainnet", "testnet", "signet", "regtest", "simnet"
	Prefix  string
}

// Networks are the prefixes Prefix, PrefixFor and Invoice.Network know.
var Networks = []NetworkPrefix{
	{"bitcoin", "mainnet", "lnbc"},
	{"bitcoin", "testnet", "lntb"},
	{"bitcoin", "signet", "lntbs"},
	{"bitcoin", "regtest", "lnbcrt"},
	{"bitcoin", "simnet", "lnsb"},
	{"flokicoin", "mainnet", "lnfc"},
	{"flokicoin", "testnet", "lntf"},
	{"flokicoin", "regtest", "lnfcrt"},
	{"flokicoin", "simnet", "lnsf"},
}

// Prefix returns the Bitcoin invoice prefix of network as NIP-47 get_info
// names it ("mainnet", "testnet", "signet", "regtest"; "bitcoin" and
// "testnet3" too), or "" for another.
func Prefix(network string) string { return PrefixFor("bitcoin", network) }

// PrefixFor returns the invoice prefix of chain ("bitcoin", "flokicoin")
// on network, or "" for a pair Networks does not list.
func PrefixFor(chain, network string) string {
	chain, network = strings.ToLower(chain), strings.ToLower(network)
	switch network {
	case "bitcoin", "flokicoin", "main":
		network = "mainnet"
	case "testnet3", "testnet4", "test":
		network = "testnet"
	}
	for _, n := range Networks {
		if n.Chain == chain && n.Network == network {
			return n.Prefix
		}
	}
	return ""
}

// TrimLightningPrefix removes a leading "lightning:" URI scheme (any case)
// and surrounding space.
func TrimLightningPrefix(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 10 && strings.EqualFold(s[:10], "lightning:") {
		s = s[10:]
	}
	return s
}

// Options configure DecodeWith.
type Options struct {
	// Prefix, when set, is the only invoice prefix accepted (ErrNetwork
	// otherwise), e.g. Prefix("regtest").
	Prefix string
	// KnownFeature reports whether the reader understands a feature bit;
	// an invoice requiring (setting the even bit of) a feature it does not
	// know is refused. Nil uses KnownFeature.
	KnownFeature func(bit int) bool
}

// KnownFeature reports whether bit belongs to a feature BOLT9 allows in an
// invoice or assumes: var_onion_optin (8/9), payment_secret (14/15),
// basic_mpp (16/17), option_route_blinding (24/25),
// option_attribution_data (36/37) or option_payment_metadata (48/49).
func KnownFeature(bit int) bool {
	switch bit &^ 1 {
	case 8, 14, 16, 24, 36, 48:
		return true
	}
	return false
}

// Decode reads an invoice (either case, optionally "lightning:"-prefixed)
// with the default Options: any prefix, the features KnownFeature knows.
func Decode(s string) (*Invoice, error) { return DecodeWith(s, Options{}) }

// DecodeWith reads an invoice and checks everything a BOLT11 reader must:
// the bech32 checksum, the amount, exactly one p and one s field, a d or an
// h field but not both, the lengths of p, h, s and n, a minimal x, c and 9,
// the required features, and the signature. The payee is the n field, which
// the signature must verify against in low-S form, or else the key it
// recovers to.
func DecodeWith(s string, o Options) (*Invoice, error) {
	s = TrimLightningPrefix(s)
	if len(s) > MaxLength {
		return nil, fmt.Errorf("%w: longer than %d characters", ErrInvoice, MaxLength)
	}
	hrp, words, err := bech32.DecodeNoLimit(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvoice, err)
	}
	// DecodeNoLimit takes the bech32m checksum of BIP350 too; an invoice's
	// is bech32's, and no other reader would take one with it.
	if b32, err := bech32.Encode(hrp, words); err != nil || !strings.EqualFold(b32, s) {
		return nil, fmt.Errorf("%w: not a bech32 checksum", ErrInvoice)
	}
	prefix, msat, err := ParseHRP(hrp)
	if err != nil {
		return nil, err
	}
	if o.Prefix != "" && prefix != o.Prefix {
		return nil, fmt.Errorf("%w: %s, want %s", ErrNetwork, prefix, o.Prefix)
	}
	known := o.KnownFeature
	if known == nil {
		known = KnownFeature
	}
	if len(words) < timestampWords+signatureWords {
		return nil, fmt.Errorf("%w: too short", ErrInvoice)
	}
	data, sigWords := words[:len(words)-signatureWords], words[len(words)-signatureWords:]
	inv := &Invoice{
		Prefix:                  prefix,
		AmountMsat:              msat,
		Timestamp:               time.Unix(int64(uintOf(data[:timestampWords])), 0).UTC(),
		Expiry:                  DefaultExpiry,
		MinFinalCLTVExpiryDelta: DefaultMinFinalCLTVExpiryDelta,
	}
	var nP, nS, nD, nH, nX, nC, nN, n9 int
	var payee *secp256k1.PublicKey
	for rest := data[timestampWords:]; len(rest) > 0; {
		if len(rest) < 3 {
			return nil, fmt.Errorf("%w: truncated field", ErrInvoice)
		}
		typ, n := rest[0], int(rest[1])<<5|int(rest[2])
		if len(rest) < 3+n {
			return nil, fmt.Errorf("%w: field %d overruns the data", ErrInvoice, typ)
		}
		field := rest[3 : 3+n]
		rest = rest[3+n:]
		switch typ {
		case fieldPaymentHash:
			if nP++; nP > 1 {
				return nil, fmt.Errorf("%w: more than one p field", ErrInvoice)
			}
			if inv.PaymentHash, err = fixed32(field, "p"); err != nil {
				return nil, err
			}
		case fieldPaymentSecret:
			if nS++; nS > 1 {
				return nil, fmt.Errorf("%w: more than one s field", ErrInvoice)
			}
			if inv.PaymentSecret, err = fixed32(field, "s"); err != nil {
				return nil, err
			}
		case fieldDescriptionHash:
			if nH++; nH > 1 {
				return nil, fmt.Errorf("%w: more than one h field", ErrInvoice)
			}
			h, err := fixed32(field, "h")
			if err != nil {
				return nil, err
			}
			inv.DescriptionHash = &h
		case fieldDescription:
			if nD++; nD > 1 {
				return nil, fmt.Errorf("%w: more than one d field", ErrInvoice)
			}
			b, err := bech32.ConvertBits(field, 5, 8, false)
			if err != nil || !utf8.Valid(b) {
				return nil, fmt.Errorf("%w: d is not UTF-8", ErrInvoice)
			}
			inv.Description = string(b)
		case fieldPayee:
			if nN++; nN > 1 {
				return nil, fmt.Errorf("%w: more than one n field", ErrInvoice)
			}
			if len(field) != payeeWords {
				return nil, fmt.Errorf("%w: n is %d words, want %d", ErrInvoice, len(field), payeeWords)
			}
			b, err := bech32.ConvertBits(field, 5, 8, false)
			if err != nil || len(b) != 33 {
				return nil, fmt.Errorf("%w: n", ErrInvoice)
			}
			if payee, err = secp256k1.ParsePubKey(b); err != nil {
				return nil, fmt.Errorf("%w: n is not a public key", ErrInvoice)
			}
		case fieldExpiry:
			if nX++; nX > 1 {
				return nil, fmt.Errorf("%w: more than one x field", ErrInvoice)
			}
			secs, err := minimalUint(field, "x")
			if err != nil {
				return nil, err
			}
			if secs > uint64(math.MaxInt64/int64(time.Second)) {
				return nil, fmt.Errorf("%w: x out of range", ErrInvoice)
			}
			inv.Expiry = time.Duration(secs) * time.Second
		case fieldMinFinalCLTV:
			if nC++; nC > 1 {
				return nil, fmt.Errorf("%w: more than one c field", ErrInvoice)
			}
			if inv.MinFinalCLTVExpiryDelta, err = minimalUint(field, "c"); err != nil {
				return nil, err
			}
		case fieldFeatures:
			if n9++; n9 > 1 {
				return nil, fmt.Errorf("%w: more than one 9 field", ErrInvoice)
			}
			if len(field) > 0 && field[0] == 0 {
				return nil, fmt.Errorf("%w: 9 is not minimal", ErrInvoice)
			}
			inv.Features = featuresOf(field)
			for _, bit := range inv.Features {
				if bit%2 == 0 && !known(int(bit)) {
					return nil, fmt.Errorf("%w: %d", ErrUnknownFeature, bit)
				}
			}
		case fieldMetadata:
			b, err := bech32.ConvertBits(field, 5, 8, false)
			if err != nil {
				return nil, fmt.Errorf("%w: m", ErrInvoice)
			}
			if inv.Metadata == nil {
				inv.Metadata = b
			}
		case fieldFallback:
			if len(field) == 0 {
				return nil, fmt.Errorf("%w: empty f field", ErrInvoice)
			}
			if v := field[0]; v <= 18 {
				prog, err := bech32.ConvertBits(field[1:], 5, 8, false)
				if err != nil {
					return nil, fmt.Errorf("%w: f", ErrInvoice)
				}
				inv.Fallbacks = append(inv.Fallbacks, Fallback{Version: v, Program: prog})
			}
		case fieldRoute:
			b, err := bech32.ConvertBits(field, 5, 8, false)
			if err != nil || len(b) == 0 || len(b)%routeHopSize != 0 {
				return nil, fmt.Errorf("%w: r is not whole route hops", ErrInvoice)
			}
			inv.Routes = append(inv.Routes, routeOf(b))
		}
	}
	switch {
	case nP == 0:
		return nil, fmt.Errorf("%w: no p field", ErrInvoice)
	case nS == 0:
		return nil, fmt.Errorf("%w: no s field", ErrInvoice)
	case nD+nH != 1:
		return nil, fmt.Errorf("%w: neither a d nor an h field, or both", ErrInvoice)
	}
	if err := checkSignature(inv, hrp, data, sigWords, payee); err != nil {
		return nil, err
	}
	return inv, nil
}

// checkSignature verifies the signature over sha256(hrp ‖ data) and sets
// inv.Payee.
func checkSignature(inv *Invoice, hrp string, data, sigWords []byte, payee *secp256k1.PublicKey) error {
	sig, err := bech32.ConvertBits(sigWords, 5, 8, false)
	if err != nil || len(sig) != 65 || sig[64] > 3 {
		return fmt.Errorf("%w: malformed", ErrSignature)
	}
	msg, err := bech32.ConvertBits(data, 5, 8, true)
	if err != nil {
		return fmt.Errorf("%w: data", ErrInvoice)
	}
	digest := sha256.Sum256(append([]byte(hrp), msg...))
	if payee != nil {
		var r, s secp256k1.ModNScalar
		if r.SetByteSlice(sig[:32]) || s.SetByteSlice(sig[32:64]) || r.IsZero() || s.IsZero() {
			return fmt.Errorf("%w: out of range", ErrSignature)
		}
		if s.IsOverHalfOrder() {
			return fmt.Errorf("%w: high S with an n field", ErrSignature)
		}
		if !ecdsa.NewSignature(&r, &s).Verify(digest[:], payee) {
			return fmt.Errorf("%w: does not verify against n", ErrSignature)
		}
	} else {
		compact := make([]byte, 65)
		compact[0] = 27 + 4 + sig[64] // compressed key
		copy(compact[1:], sig[:64])
		var err error
		if payee, _, err = ecdsa.RecoverCompact(compact, digest[:]); err != nil {
			return fmt.Errorf("%w: no key recovers from it", ErrSignature)
		}
	}
	copy(inv.Payee[:], payee.SerializeCompressed())
	return nil
}

// ParseHRP splits a human-readable part into its prefix ("ln" and the
// currency) and amount in millisatoshi (0 when it has none). A prefix of
// Networks followed by a multiplier alone ("lnbcu") is an amount without
// digits, ErrAmount, not another currency.
func ParseHRP(hrp string) (prefix string, amountMsat int64, err error) {
	hrp = strings.ToLower(hrp)
	if !strings.HasPrefix(hrp, "ln") {
		return "", 0, fmt.Errorf("%w: prefix is not ln", ErrInvoice)
	}
	i := 2
	for i < len(hrp) && (hrp[i] < '0' || hrp[i] > '9') {
		i++
	}
	if i == 2 {
		return "", 0, fmt.Errorf("%w: no currency", ErrInvoice)
	}
	if amountMsat, err = ParseAmount(hrp[i:]); err != nil {
		return "", 0, err
	}
	if _, ok := multipliers[hrp[i-1]]; ok && i == len(hrp) && !listed(hrp) && listed(hrp[:i-1]) {
		return "", 0, fmt.Errorf("%w: %q", ErrAmount, hrp[i-1:])
	}
	return hrp[:i], amountMsat, nil
}

// listed reports whether prefix is one of Networks.
func listed(prefix string) bool {
	return slices.ContainsFunc(Networks, func(n NetworkPrefix) bool { return n.Prefix == prefix })
}

// multipliers are pico-units per unit for each multiplier letter.
var multipliers = map[byte]int64{'m': 1_000_000_000, 'u': 1_000_000, 'n': 1_000, 'p': 1}

const picoPerUnit = 1_000_000_000_000 // pico-units in one whole coin

// ParseAmount reads a BOLT11 amount: a positive decimal without leading
// zeros and an optional multiplier (m, u, n, p), as millisatoshi. "" is no
// amount (0). It refuses an amount that is not a whole number of
// millisatoshi or does not fit an int64.
func ParseAmount(amount string) (int64, error) {
	if amount == "" {
		return 0, nil
	}
	digits, perUnit := amount, int64(picoPerUnit)
	if m, ok := multipliers[amount[len(amount)-1]]; ok {
		digits, perUnit = amount[:len(amount)-1], m
	}
	if digits == "" || digits[0] == '0' || strings.Trim(digits, "0123456789") != "" {
		return 0, fmt.Errorf("%w: %q", ErrAmount, amount)
	}
	// msat = digits * perUnit / 10, exact: 10 pico-units make a millisatoshi.
	pico, _ := new(big.Int).SetString(digits, 10)
	pico.Mul(pico, big.NewInt(perUnit))
	msat, rem := new(big.Int).QuoRem(pico, big.NewInt(10), new(big.Int))
	if rem.Sign() != 0 {
		return 0, fmt.Errorf("%w: %q is not a whole millisatoshi", ErrAmount, amount)
	}
	if !msat.IsInt64() {
		return 0, fmt.Errorf("%w: %q does not fit an int64 of millisatoshi", ErrAmount, amount)
	}
	return msat.Int64(), nil
}

// FormatAmount writes msat as the shortest BOLT11 amount: the largest
// multiplier that writes it exactly.
func FormatAmount(msat int64) (string, error) {
	if msat <= 0 {
		return "", fmt.Errorf("%w: %d msat is not positive", ErrAmount, msat)
	}
	for _, u := range []struct {
		suffix string
		msat   int64
	}{{"", picoPerUnit / 10}, {"m", 100_000_000}, {"u", 100_000}, {"n", 100}} {
		if msat%u.msat == 0 {
			return strconv.FormatInt(msat/u.msat, 10) + u.suffix, nil
		}
	}
	if msat > math.MaxInt64/10 {
		return "", fmt.Errorf("%w: %d msat does not fit in pico", ErrAmount, msat)
	}
	return strconv.FormatInt(msat*10, 10) + "p", nil
}

// Encode writes inv as an invoice signed with key: the fields s, p, d or h,
// x and c (when not their defaults), f, r, 9 and m, in that order. The
// signature is deterministic (RFC 6979), so an invoice encodes to the same
// string every time. It refuses an invoice without a payment secret.
func Encode(inv *Invoice, key *secp256k1.PrivateKey) (string, error) {
	if key == nil {
		return "", fmt.Errorf("%w: no key", ErrInvoice)
	}
	prefix := strings.ToLower(inv.Prefix)
	if p, _, err := ParseHRP(prefix); err != nil || p != prefix {
		return "", fmt.Errorf("%w: prefix %q", ErrInvoice, inv.Prefix)
	}
	hrp := prefix
	if inv.AmountMsat != 0 {
		a, err := FormatAmount(inv.AmountMsat)
		if err != nil {
			return "", err
		}
		hrp += a
	}
	ts := inv.Timestamp.Unix()
	if ts < 0 || ts >= 1<<35 {
		return "", fmt.Errorf("%w: timestamp %d", ErrInvoice, ts)
	}
	if inv.PaymentSecret == ([32]byte{}) {
		return "", fmt.Errorf("%w: no payment secret", ErrInvoice)
	}
	if inv.Expiry < 0 || inv.Expiry%time.Second != 0 {
		return "", fmt.Errorf("%w: expiry %s", ErrInvoice, inv.Expiry)
	}

	w := &writer{words: wordsOf(uint64(ts), timestampWords)}
	w.bytes(fieldPaymentSecret, inv.PaymentSecret[:])
	w.bytes(fieldPaymentHash, inv.PaymentHash[:])
	if inv.DescriptionHash != nil {
		w.bytes(fieldDescriptionHash, inv.DescriptionHash[:])
	} else {
		if !utf8.ValidString(inv.Description) {
			return "", fmt.Errorf("%w: description is not UTF-8", ErrInvoice)
		}
		w.bytes(fieldDescription, []byte(inv.Description))
	}
	if inv.Expiry != 0 && inv.Expiry != DefaultExpiry {
		w.field(fieldExpiry, minimalWords(uint64(inv.Expiry/time.Second)))
	}
	if c := inv.MinFinalCLTVExpiryDelta; c != 0 && c != DefaultMinFinalCLTVExpiryDelta {
		w.field(fieldMinFinalCLTV, minimalWords(c))
	}
	for _, f := range inv.Fallbacks {
		if f.Version > 18 {
			return "", fmt.Errorf("%w: fallback version %d", ErrInvoice, f.Version)
		}
		prog, _ := bech32.ConvertBits(f.Program, 8, 5, true)
		w.field(fieldFallback, append([]byte{f.Version}, prog...))
	}
	for _, route := range inv.Routes {
		if len(route) == 0 {
			return "", fmt.Errorf("%w: empty route", ErrInvoice)
		}
		w.bytes(fieldRoute, routeBytes(route))
	}
	if len(inv.Features) > 0 {
		f, err := inv.Features.words()
		if err != nil {
			return "", err
		}
		w.field(fieldFeatures, f)
	}
	if inv.Metadata != nil {
		w.bytes(fieldMetadata, inv.Metadata)
	}
	if w.err != nil {
		return "", w.err
	}

	data, err := bech32.ConvertBits(w.words, 5, 8, true)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(append([]byte(hrp), data...))
	compact := ecdsa.SignCompact(key, digest[:], true) // [27+4+recid] r s
	sig := append(compact[1:], compact[0]-27-4)
	sigWords, _ := bech32.ConvertBits(sig, 8, 5, true)
	return bech32.Encode(hrp, append(w.words, sigWords...))
}

type writer struct {
	words []byte
	err   error
}

func (w *writer) field(typ byte, data []byte) {
	if len(data) > maxFieldWords {
		w.err = fmt.Errorf("%w: field %d longer than %d words", ErrInvoice, typ, maxFieldWords)
		return
	}
	w.words = append(w.words, typ, byte(len(data)>>5), byte(len(data)&31))
	w.words = append(w.words, data...)
}

func (w *writer) bytes(typ byte, b []byte) {
	words, _ := bech32.ConvertBits(b, 8, 5, true)
	w.field(typ, words)
}

// Features is a feature vector as the set bits, ascending.
type Features []uint16

// Has reports whether bit is set.
func (f Features) Has(bit int) bool {
	_, found := slices.BinarySearch(f, uint16(bit))
	return bit >= 0 && found
}

// featuresOf reads a big-endian 5-bit feature field: the last word holds
// bits 0 to 4.
func featuresOf(words []byte) Features {
	var out Features
	for i := len(words) - 1; i >= 0; i-- {
		base := uint16(len(words)-1-i) * 5
		for b := uint16(0); b < 5; b++ {
			if words[i]>>b&1 == 1 {
				out = append(out, base+b)
			}
		}
	}
	return out
}

// words writes f in the fewest 5-bit words.
func (f Features) words() ([]byte, error) {
	top := slices.Max(f)
	n := int(top)/5 + 1
	if n > maxFieldWords {
		return nil, fmt.Errorf("%w: feature %d", ErrInvoice, top)
	}
	out := make([]byte, n)
	for _, bit := range f {
		out[n-1-int(bit)/5] |= 1 << (bit % 5)
	}
	return out, nil
}

func routeOf(b []byte) []RouteHop {
	hops := make([]RouteHop, 0, len(b)/routeHopSize)
	for ; len(b) >= routeHopSize; b = b[routeHopSize:] {
		var h RouteHop
		copy(h.PubKey[:], b[:33])
		h.ShortChannelID = beUint(b[33:41])
		h.FeeBaseMsat = uint32(beUint(b[41:45]))
		h.FeeProportionalMillionths = uint32(beUint(b[45:49]))
		h.CLTVExpiryDelta = uint16(beUint(b[49:51]))
		hops = append(hops, h)
	}
	return hops
}

func routeBytes(route []RouteHop) []byte {
	out := make([]byte, 0, len(route)*routeHopSize)
	for _, h := range route {
		out = append(out, h.PubKey[:]...)
		out = appendBE(out, h.ShortChannelID, 8)
		out = appendBE(out, uint64(h.FeeBaseMsat), 4)
		out = appendBE(out, uint64(h.FeeProportionalMillionths), 4)
		out = appendBE(out, uint64(h.CLTVExpiryDelta), 2)
	}
	return out
}

func beUint(b []byte) uint64 {
	var v uint64
	for _, x := range b {
		v = v<<8 | uint64(x)
	}
	return v
}

func appendBE(out []byte, v uint64, n int) []byte {
	for i := n - 1; i >= 0; i-- {
		out = append(out, byte(v>>(8*uint(i))))
	}
	return out
}

func fixed32(words []byte, name string) ([32]byte, error) {
	var h [32]byte
	if len(words) != hashWords {
		return h, fmt.Errorf("%w: %s is %d words, want %d", ErrInvoice, name, len(words), hashWords)
	}
	b, err := bech32.ConvertBits(words, 5, 8, false)
	if err != nil || len(b) != 32 {
		return h, fmt.Errorf("%w: %s", ErrInvoice, name)
	}
	copy(h[:], b)
	return h, nil
}

// minimalUint reads an x or c field: at most 64 bits, no leading zero word.
func minimalUint(words []byte, name string) (uint64, error) {
	if len(words) > 13 || (len(words) == 13 && words[0] > 15) {
		return 0, fmt.Errorf("%w: %s out of range", ErrInvoice, name)
	}
	if len(words) > 0 && words[0] == 0 {
		return 0, fmt.Errorf("%w: %s is not minimal", ErrInvoice, name)
	}
	return uintOf(words), nil
}

func uintOf(words []byte) uint64 {
	var v uint64
	for _, w := range words {
		v = v<<5 | uint64(w)
	}
	return v
}

func wordsOf(v uint64, n int) []byte {
	out := make([]byte, n)
	for i := n - 1; i >= 0; i-- {
		out[i] = byte(v & 31)
		v >>= 5
	}
	return out
}

// minimalWords writes v in the fewest words; none for 0.
func minimalWords(v uint64) []byte {
	n := 0
	for x := v; x > 0; x >>= 5 {
		n++
	}
	return wordsOf(v, n)
}
