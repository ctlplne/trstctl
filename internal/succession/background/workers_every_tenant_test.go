// SPDX-License-Identifier: BUSL-1.1

package background

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenancy"
)

// One tenant whose records cannot be read must not cost the tenants after it their checkpoints
// and their check for a second certificate.
func TestEveryTenantHasItsTurn(t *testing.T) {
	tenants := []corestore.Tenant{{TenantID: "away"}, {TenantID: "broken"}, {TenantID: "fine"}}
	odd := errors.New("record 7 does not decode")
	var seen []string
	err := eachTenant(t.Context(), "checkpoints", tenants, func(_ context.Context, tenantID string) error {
		seen = append(seen, tenantID)
		switch tenantID {
		case "away":
			return fmt.Errorf("read: %w", tenancy.ErrServiceUnavailable)
		case "broken":
			return odd
		}
		return nil
	})
	if !slices.Equal(seen, []string{"away", "broken", "fine"}) {
		t.Fatalf("tenants that had their turn: %v", seen)
	}
	if !errors.Is(err, odd) || !strings.Contains(err.Error(), "checkpoints: tenant broken") || strings.Contains(err.Error(), "away") {
		t.Fatalf("report = %v", err)
	}
}

// A failed pass is reported after a short wait, never after a day-long interval, and a pass that
// succeeds goes on without an end.
func TestAFailedPassIsReportedSoonAndASuccessfulOneRepeats(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		odd := errors.New("signer away")
		start := time.Now()
		if err := repeat(t.Context(), 24*time.Hour, func(context.Context) error { return odd }); !errors.Is(err, odd) {
			t.Fatalf("repeat = %v", err)
		}
		if waited := time.Since(start); waited != retryAfter {
			t.Fatalf("a failed pass was reported after %s, want %s", waited, retryAfter)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute+time.Second)
		defer cancel()
		passes := 0
		if err := repeat(ctx, time.Minute, func(context.Context) error { passes++; return nil }); !errors.Is(err, context.DeadlineExceeded) || passes != 11 {
			t.Fatalf("passes = %d, end = %v", passes, err)
		}
	})
}
