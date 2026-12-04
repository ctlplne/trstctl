// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/orchestrator"
)

// C0298: a recorded credential-exchange result replays inside the retry window
// and answers as a conflict after it; other keys replay as before.
func TestCredentialExchangeReplayExpiresC0298(t *testing.T) {
	st := newStore(t)
	idem := orchestrator.NewIdempotency(st)
	ctx := t.Context()
	const tenantID = "5e0b2a49-3d6e-4f3a-9d0e-0a6a4b1d9c11"
	const binding = "binding"
	ran := 0
	fn := func(context.Context) ([]byte, error) { ran++; return []byte(`{"token":"bearer"}`), nil }
	for _, key := range []string{"machine-login:abc", "ordinary-key"} {
		if _, err := idem.DoBound(ctx, tenantID, key, binding, fn); err != nil {
			t.Fatal(err)
		}
		if out, err := idem.DoBound(ctx, tenantID, key, binding, fn); err != nil || len(out) == 0 {
			t.Fatalf("%s replay inside the window = %q %v", key, out, err)
		}
	}
	if ran != 2 {
		t.Fatalf("callback ran %d times", ran)
	}
	if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE idempotency_keys SET completed_at = now() - interval '1 hour' WHERE tenant_id = $1`, tenantID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := idem.DoBound(ctx, tenantID, "machine-login:abc", binding, fn); !errors.Is(err, orchestrator.ErrIdempotencyConflict) {
		t.Fatalf("late credential replay = %v", err)
	}
	if out, err := idem.DoBound(ctx, tenantID, "ordinary-key", binding, fn); err != nil || len(out) == 0 {
		t.Fatalf("ordinary replay after the window = %q %v", out, err)
	}
}

// C0297: a pending claim left by another request is reclaimed once it is stale,
// but not before.
func TestC0297StalePendingClaimOfAnotherRequestIsReclaimed(t *testing.T) {
	st := newStore(t)
	idem := orchestrator.NewIdempotency(st)
	ctx := t.Context()
	const tenantID = "5e0b2a49-3d6e-4f3a-9d0e-0a6a4b1d9c12"
	const key = "reserved:victim-key"
	if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO idempotency_keys (tenant_id, key, status, request_binding)
			VALUES ($1, $2, 'pending', 'someone-elses-binding')`, tenantID, key)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	fn := func(context.Context) ([]byte, error) { return []byte(`{"ok":true}`), nil }
	if _, err := idem.DoBound(ctx, tenantID, key, "my-binding", fn); !errors.Is(err, orchestrator.ErrIdempotencyConflict) {
		t.Fatalf("a fresh foreign pending claim = %v, want a conflict", err)
	}
	if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE idempotency_keys SET created_at = now() - interval '1 hour' WHERE tenant_id = $1`, tenantID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if out, err := idem.DoBound(ctx, tenantID, key, "my-binding", fn); err != nil || len(out) == 0 {
		t.Fatalf("a stale foreign pending claim was not reclaimed: %q %v", out, err)
	}
}
