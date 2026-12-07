// SPDX-License-Identifier: BUSL-1.1

// Package tenantview turns deployment-wide counters into numbers that are safe
// to show a tenant (C0543, M0067).
//
// Tenants share one event stream and one outbox table. A stream position or an
// outbox row ID is therefore a counter of every tenant's activity: a tenant
// that reads it twice learns how much everyone else did in between. Mask
// replaces such a number with a keyed, per-tenant scrambling of it. The result
// is stable for the same number, unique within its kind, and reversible only
// with the deployment's key, so a value a client sends back (a cursor, a job
// ID) still finds its row. It carries no count and no order.
package tenantview

import (
	"encoding/base64"
	"encoding/binary"
	"sync"

	"trstctl.com/trstctl/internal/crypto"
)

// Kinds of number. Each kind is scrambled separately, so a position and an
// outbox ID with the same value do not look alike.
const (
	// StreamPosition is a position in the shared event stream.
	StreamPosition = "stream-position"
	// OutboxID is a row ID of the shared outbox table.
	OutboxID = "outbox-id"
)

var state struct {
	sync.RWMutex
	key []byte
}

// SetKey installs the deployment's masking key. Every replica must use the
// same key, derived from the deployment key file, or a value one replica hands
// out is not understood by the next.
func SetKey(key []byte) {
	state.Lock()
	defer state.Unlock()
	state.key = append([]byte(nil), key...)
}

// key returns the installed key. A process that was given none (a test, a
// tool) makes a random one for its own lifetime, so masking still hides the
// counters; the values just do not outlive the process.
func key() []byte {
	state.RLock()
	k := state.key
	state.RUnlock()
	if len(k) != 0 {
		return k
	}
	state.Lock()
	defer state.Unlock()
	if len(state.key) == 0 {
		random, err := crypto.RandomBytes(32)
		if err != nil {
			// No randomness: return no key, and Mask shows nothing at all.
			return nil
		}
		state.key = random
	}
	return state.key
}

func tweak(tenantID, kind string) []byte {
	return []byte(kind + "\x00" + tenantID)
}

// Mask returns the tenant-facing stand-in for n. Zero stays zero, so an unset
// field stays unset. A number that cannot be masked is shown as zero rather
// than as itself.
func Mask(tenantID, kind string, n uint64) uint64 {
	if n == 0 {
		return 0
	}
	masked, ok := crypto.Permute52(key(), tweak(tenantID, kind), n, false)
	if !ok {
		return 0
	}
	if masked == 0 {
		// The one number that scrambles to zero takes the value no number can
		// reach, so it is not mistaken for "unset".
		return 1 << crypto.PermuteBits
	}
	return masked
}

// Unmask returns the number a masked value stands for, for this tenant and
// kind. ok is false for a value Mask could not have produced.
func Unmask(tenantID, kind string, masked uint64) (uint64, bool) {
	switch masked {
	case 0:
		return 0, true
	case 1 << crypto.PermuteBits:
		masked = 0
	}
	n, ok := crypto.Permute52(key(), tweak(tenantID, kind), masked, true)
	if !ok || n == 0 {
		return 0, false
	}
	return n, true
}

// MaskID is Mask for a signed row ID. A negative ID is shown as zero.
func MaskID(tenantID, kind string, id int64) int64 {
	if id <= 0 {
		return 0
	}
	return int64(Mask(tenantID, kind, uint64(id))) // #nosec G115 -- Mask returns at most 2^52, which fits int64 (CWE-190)
}

// UnmaskID is Unmask for a signed row ID.
func UnmaskID(tenantID, kind string, masked int64) (int64, bool) {
	if masked < 0 {
		return 0, false
	}
	n, ok := Unmask(tenantID, kind, uint64(masked))
	if !ok {
		return 0, false
	}
	return int64(n), true // #nosec G115 -- n is below 2^52 (CWE-190)
}

// A cursor handed to a tenant is the masked number plus a short keyed tag over
// the tenant, the endpoint and that number. The mask alone is a permutation, so
// any value "opens" to some number; the tag is what lets a cursor minted for
// another tenant or another endpoint be refused instead of read as a guess.
const cursorTagBytes = 12

func cursorKind(endpoint string) string { return "cursor:" + endpoint }

func cursorTag(tenantID, endpoint string, masked uint64) []byte {
	var body [8]byte
	binary.BigEndian.PutUint64(body[:], masked)
	data := append([]byte("trstctl.tenantview.cursor.v1\x00"+endpoint+"\x00"+tenantID+"\x00"), body[:]...)
	return crypto.HMACSHA256(key(), data)[:cursorTagBytes]
}

// SealCursor returns the opaque cursor a tenant is shown for a deployment-wide
// position n on one endpoint. Zero stays "" (no cursor).
func SealCursor(tenantID, endpoint string, n uint64) string {
	if n == 0 {
		return ""
	}
	masked := Mask(tenantID, cursorKind(endpoint), n)
	raw := make([]byte, 8, 8+cursorTagBytes)
	binary.BigEndian.PutUint64(raw, masked)
	raw = append(raw, cursorTag(tenantID, endpoint, masked)...)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// OpenCursor returns the position a cursor stands for. ok is false for a value
// that was not minted by SealCursor for this tenant and endpoint.
func OpenCursor(tenantID, endpoint, cursor string) (uint64, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(raw) != 8+cursorTagBytes {
		return 0, false
	}
	masked := binary.BigEndian.Uint64(raw[:8])
	if !crypto.ConstantTimeEqual(raw[8:], cursorTag(tenantID, endpoint, masked)) {
		return 0, false
	}
	n, ok := Unmask(tenantID, cursorKind(endpoint), masked)
	if !ok || n == 0 {
		return 0, false
	}
	return n, true
}
