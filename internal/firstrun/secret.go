// SPDX-License-Identifier: BUSL-1.1

// Package firstrun holds the pure pieces of a fresh install's first-administrator
// setup: the one-time setup secret (generation, rendering, hashing, constant-time
// verification) and the private link file that delivers it. It touches no
// datastore and never logs.
package firstrun

import (
	"encoding/hex"
	"errors"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

const (
	// SecretSymbols is the length of a canonical setup secret: 26 Crockford
	// base32 symbols of 5 bits each.
	SecretSymbols = 26
	// randomBytes is the entropy drawn: 17 bytes, of which the first 130 bits are used.
	randomBytes = 17
	crockford   = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	// Bound the work even if the random source keeps returning structured draws.
	maxSecretDraws = 8
	// hashDomain separates the setup secret hash from every other SHA-256 use.
	hashDomain = "trstctl/install/setup-secret/v1\x00"
)

// GenerateSecret draws 130 random bits per candidate and returns a canonical
// setup secret that passes the same structure check as a pre-seeded secret.
// The caller wipes the returned bytes.
func GenerateSecret() ([]byte, error) {
	return generateSecretFrom(drawSecret)
}

func generateSecretFrom(draw func() ([]byte, error)) ([]byte, error) {
	for range maxSecretDraws {
		candidate, err := draw()
		if err != nil {
			return nil, err
		}
		if CheckEntropy(candidate) == nil {
			return candidate, nil
		}
		secret.Wipe(candidate)
	}
	return nil, errors.New("firstrun: random source repeatedly produced a structured setup secret")
}

func drawSecret() ([]byte, error) {
	raw, err := crypto.RandomBytes(randomBytes)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(raw)
	out := make([]byte, SecretSymbols)
	for i := range out {
		bit := i * 5
		// A symbol spans at most two bytes.
		window := uint16(raw[bit/8]) << 8
		if bit/8+1 < len(raw) {
			window |= uint16(raw[bit/8+1])
		}
		out[i] = crockford[(window>>(11-uint(bit%8)))&0x1f]
	}
	return out, nil
}

// Group renders a canonical secret as XXXX-XXXX-... for people and links. The
// result is a new []byte the caller wipes.
func Group(canonical []byte) []byte {
	out := make([]byte, 0, len(canonical)+len(canonical)/4)
	for i, c := range canonical {
		if i > 0 && i%4 == 0 {
			out = append(out, '-')
		}
		out = append(out, c)
	}
	return out
}

// Normalize turns what a person typed or pasted into the canonical form:
// grouping hyphens and spaces dropped, letters upper-cased, and the Crockford
// look-alikes folded (I and L to 1, O to 0). It reports false when the input is
// not a well-formed secret. The result is a new []byte the caller wipes.
func Normalize(input []byte) ([]byte, bool) {
	out := make([]byte, 0, SecretSymbols)
	for _, c := range input {
		switch {
		case c == '-' || c == ' ':
			continue
		case c >= 'a' && c <= 'z':
			c -= 'a' - 'A'
		}
		switch c {
		case 'I', 'L':
			c = '1'
		case 'O':
			c = '0'
		}
		if !isSymbol(c) || len(out) == SecretSymbols {
			secret.Wipe(out)
			return nil, false
		}
		out = append(out, c)
	}
	if len(out) != SecretSymbols {
		secret.Wipe(out)
		return nil, false
	}
	return out, true
}

func isSymbol(c byte) bool {
	for i := 0; i < len(crockford); i++ {
		if crockford[i] == c {
			return true
		}
	}
	return false
}

// Hash returns the lowercase hex SHA-256 of the domain tag and the canonical
// secret. It is the only form of the secret that is ever stored.
func Hash(canonical []byte) string {
	buf := make([]byte, 0, len(hashDomain)+len(canonical))
	buf = append(buf, hashDomain...)
	buf = append(buf, canonical...)
	defer secret.Wipe(buf)
	return hex.EncodeToString(crypto.SHA256Sum(buf))
}

// Matches reports, in constant time, whether presented (any accepted
// rendering) is the secret whose stored hash is storedHash. A malformed
// presentation never matches.
func Matches(storedHash string, presented []byte) bool {
	canonical, ok := Normalize(presented)
	if !ok {
		// Compare anyway so a malformed value costs about the same.
		canonical = make([]byte, SecretSymbols)
	}
	defer secret.Wipe(canonical)
	got := []byte(Hash(canonical))
	want := []byte(storedHash)
	return crypto.ConstantTimeEqual(got, want) && ok
}

// ErrLowEntropy is returned for a pre-seeded secret of the right length that is
// plainly not random.
var ErrLowEntropy = errors.New("firstrun: the setup secret looks structured, not random; use 26 randomly generated Crockford base32 characters (130 bits)")

// CheckEntropy checks a canonical secret for two common placeholder patterns:
// fewer than 12 distinct symbols, or a run of at least eight in alphabet order.
// Genuine random draws occasionally have these patterns too.
func CheckEntropy(canonical []byte) error {
	seen := map[byte]bool{}
	run := 1
	for i, c := range canonical {
		seen[c] = true
		if i > 0 && indexOfSymbol(c) == indexOfSymbol(canonical[i-1])+1 {
			run++
			if run >= 8 {
				return ErrLowEntropy
			}
		} else {
			run = 1
		}
	}
	if len(canonical) < SecretSymbols || len(seen) < 12 {
		return ErrLowEntropy
	}
	return nil
}

func indexOfSymbol(c byte) int {
	for i := 0; i < len(crockford); i++ {
		if crockford[i] == c {
			return i
		}
	}
	return -1
}

// ErrNotASecret is returned for a pre-seeded secret that is not well formed.
var ErrNotASecret = errors.New("firstrun: the setup secret must be 26 Crockford base32 characters (hyphens allowed)")
