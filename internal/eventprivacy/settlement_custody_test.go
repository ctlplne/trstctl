// SPDX-License-Identifier: BUSL-1.1

package eventprivacy

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"trstctl.com/trstctl/internal/eventprotect"
)

type refusingSettlementCustody struct {
	err      error
	attempts int
}

func (c *refusingSettlementCustody) WithCustodyFence(context.Context, eventprotect.KeyRef, func(context.Context) error) error {
	c.attempts++
	return c.err
}

func TestSettlementCustodyReturnsPersistentConflictOrCallerDeadline(t *testing.T) {
	for _, tc := range []struct {
		name     string
		deadline time.Duration
		wantWait time.Duration
		wantErr  error
	}{
		{"tenant stays busy", time.Second, settlementCustodyWait, eventprotect.ErrTenantAdmissionInUse},
		{"caller deadline", 15 * time.Millisecond, 15 * time.Millisecond, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				custody := &refusingSettlementCustody{err: eventprotect.ErrTenantAdmissionInUse}
				ctx, cancel := context.WithTimeout(t.Context(), tc.deadline)
				defer cancel()
				started := time.Now()
				err := withSettlementCustody(ctx, custody, eventprotect.KeyRef{}, func(context.Context) error {
					t.Fatal("refused custody reached settlement")
					return nil
				})
				if elapsed := time.Since(started); elapsed != tc.wantWait || !errors.Is(err, tc.wantErr) {
					t.Fatalf("waited %s and returned %v, want %s and %v", elapsed, err, tc.wantWait, tc.wantErr)
				}
			})
		})
	}
}

func TestSettlementCustodyReturnsUnrelatedAdmissionFailureImmediately(t *testing.T) {
	custody := &refusingSettlementCustody{err: eventprotect.ErrKey}
	err := withSettlementCustody(t.Context(), custody, eventprotect.KeyRef{}, func(context.Context) error {
		t.Fatal("invalid custody reached settlement")
		return nil
	})
	if !errors.Is(err, eventprotect.ErrKey) || custody.attempts != 1 {
		t.Fatalf("attempts=%d error=%v", custody.attempts, err)
	}
}
