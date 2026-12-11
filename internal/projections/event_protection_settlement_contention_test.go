// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/eventprotect"
	"trstctl.com/trstctl/internal/store"
)

type contendedSettlementCustody struct {
	*eventprotect.FileAuthority
	store   *store.Store
	refused bool
}

func (c *contendedSettlementCustody) WithCustodyFence(ctx context.Context, ref eventprotect.KeyRef, visit func(context.Context) error) error {
	if c.refused {
		return c.FileAuthority.WithCustodyFence(ctx, ref, visit)
	}
	// Hold the same tenant's advisory lock on another PostgreSQL session.
	// Pass the original context so the verifier cannot borrow that grant.
	return c.store.WithTenantEventProtection(ctx, ref.TenantID, func(context.Context) error {
		err := c.FileAuthority.WithCustodyFence(ctx, ref, visit)
		c.refused = errors.Is(err, eventprotect.ErrTenantAdmissionInUse)
		return err
	})
}

func checkSettlementAfterCustodyContention(t *testing.T, s *store.Store, keys *eventprotect.FileAuthority, verify func(*contendedSettlementCustody, func() error) error) {
	t.Helper()
	for _, tc := range []struct {
		name      string
		settleErr error
	}{
		{"settles", nil},
		{"error-after-entry", eventprotect.ErrTenantAdmissionInUse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			custody := &contendedSettlementCustody{FileAuthority: keys, store: s}
			visits := 0
			err := verify(custody, func() error {
				visits++
				return tc.settleErr
			})
			if !custody.refused || visits != 1 || !errors.Is(err, tc.settleErr) {
				t.Fatalf("tenant lock refused=%t, settlement visits=%d, error=%v, want %v", custody.refused, visits, err, tc.settleErr)
			}
		})
	}
}
