// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// A restore takes the database back to numbers that relying parties have long
// passed. The next list has to be above every list that was ever published, not
// only above the ones the database still holds.
func TestNextCRLNumberIsAboveWhatARestoreForgot(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	const caID = "c4000000-0000-4000-8000-0000000000c4"
	publish := func(number int64) {
		t.Helper()
		now := time.Now().UTC()
		if err := s.InsertCRL(ctx, store.CRL{TenantID: tenantA, CAID: caID, Number: number, DER: []byte{0x30, 0x00},
			ThisUpdate: now, NextUpdate: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	next := func() int64 {
		t.Helper()
		n, err := s.NextCRLNumber(ctx, tenantA, caID)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	// The backup holds list 2. Lists up to 8 were published after it, by a
	// release that counted from one.
	publish(2)
	first := next()
	if first <= 8 || first < time.Now().Add(-time.Minute).UnixMilli() {
		t.Fatalf("next number after a restore = %d, want one taken from the clock", first)
	}
	publish(first)
	if second := next(); second <= first {
		t.Fatalf("next number = %d after %d", second, first)
	}
	// A number that is ahead of the clock stays the floor.
	ahead := time.Now().Add(time.Hour).UnixMilli()
	publish(ahead)
	if n := next(); n != ahead+1 {
		t.Fatalf("next number = %d, want %d", n, ahead+1)
	}
}
