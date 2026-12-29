// SPDX-License-Identifier: BUSL-1.1

package tenantseal

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

// countingAccess lends a cipher per fence and counts the fences it took.
type countingAccess struct {
	fences int
	prefix byte
}

func (a *countingAccess) WithTenant(_ context.Context, tenantID string, fn func(Cipher) error) error {
	a.fences++
	lease := newLeasedCipher(
		func(plain, aad []byte) ([]byte, error) { return append([]byte{a.prefix}, plain...), nil },
		func(sealed, aad []byte) ([]byte, error) {
			if len(sealed) == 0 || sealed[0] != a.prefix {
				return nil, errors.New("wrong key")
			}
			return sealed[1:], nil
		}, nil)
	defer lease.invalidate()
	return fn(lease)
}

// A request or a delivery holds its tenant's key fence until its result is
// stored. Sealing that result took the same fence again: five more database
// round trips, five times per issuance.
func TestAResultIsSealedUnderTheFenceItsRequestHolds(t *testing.T) {
	const tenant, other = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
	access := &countingAccess{prefix: 1}
	protector, err := NewResultProtector(access)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip := func(ctx context.Context, tenantID string) {
		t.Helper()
		codec, sealed, err := protector.Protect(ctx, tenantID, "key", "binding", []byte("result"))
		if err != nil {
			t.Fatal(err)
		}
		if opened, err := protector.Open(ctx, tenantID, "key", "binding", codec, sealed); err != nil || !bytes.Equal(opened, []byte("result")) {
			t.Fatalf("opened %q, %v", opened, err)
		}
	}
	fences := func(when string, want int, do func()) {
		t.Helper()
		before := access.fences
		do()
		if got := access.fences - before; got != want {
			t.Errorf("%s: took %d more fences, want %d", when, got, want)
		}
	}

	var ended context.Context
	if err := access.WithTenant(t.Context(), tenant, func(cipher Cipher) error {
		held, end := HoldCipher(t.Context(), access, tenant, cipher)
		fences("the request's own tenant", 0, func() { roundTrip(held, tenant) })
		fences("another tenant", 2, func() { roundTrip(held, other) })
		foreign, endForeign := HoldCipher(t.Context(), &countingAccess{prefix: 9}, tenant, cipher)
		fences("a cipher from another key source", 2, func() { roundTrip(foreign, tenant) })
		endForeign()
		end()
		fences("after the request let go", 2, func() { roundTrip(held, tenant) })
		// A caller that never ends its hold still cannot use the cipher past the
		// callback that lent it.
		ended, _ = HoldCipher(t.Context(), access, tenant, cipher)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	fences("after the fence was released", 2, func() { roundTrip(ended, tenant) })
	fences("with no fence held", 2, func() { roundTrip(t.Context(), tenant) })
}
