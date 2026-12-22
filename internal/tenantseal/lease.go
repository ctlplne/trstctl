// SPDX-License-Identifier: BUSL-1.1

package tenantseal

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
)

type heldCipherKey struct{}

type heldCipher struct {
	access   Access
	tenantID string
	cipher   Cipher
	active   atomic.Bool
}

// HoldCipher returns ctx carrying the cipher an Access.WithTenant callback was
// lent, so work nested in that callback seals and opens under the shared fence
// the callback already holds instead of taking the same fence again. The caller
// ends it before the callback returns.
//
// Borrowing gives the nested work the guarantee its own fence would: a rotation
// re-wraps a tenant's data only under that tenant's exclusive fence, so whatever
// the held cipher sealed is finished before the re-wrap starts.
func HoldCipher(ctx context.Context, access Access, tenantID string, cipher Cipher) (held context.Context, end func()) {
	h := &heldCipher{access: access, tenantID: tenantID, cipher: cipher}
	h.active.Store(true)
	return context.WithValue(ctx, heldCipherKey{}, h), func() { h.active.Store(false) }
}

// HeldCipher returns the cipher ctx holds for tenantID, and the Access that lent
// it, while the lending callback runs.
func HeldCipher(ctx context.Context, tenantID string) (Cipher, Access, bool) {
	h, _ := ctx.Value(heldCipherKey{}).(*heldCipher)
	if h == nil || h.tenantID != tenantID || !h.active.Load() {
		return nil, nil, false
	}
	return h.cipher, h.access, true
}

// withHeldTenant runs fn with the cipher ctx already holds from this same
// access, or under a fence of its own. fn may run twice, so it only seals or
// opens.
func withHeldTenant(ctx context.Context, access Access, tenantID string, fn func(Cipher) error) error {
	if cipher, from, ok := HeldCipher(ctx, tenantID); ok && sameAccess(from, access) {
		// The lending callback can end while this runs; its cipher then refuses.
		if err := fn(cipher); !errors.Is(err, ErrCipherLeaseExpired) {
			return err
		}
	}
	return access.WithTenant(ctx, tenantID, fn)
}

func sameAccess(a, b Access) bool {
	t := reflect.TypeOf(a)
	return t != nil && t == reflect.TypeOf(b) && t.Comparable() && a == b
}
