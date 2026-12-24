// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
)

func TestDurableBoundReceiverConflictReleasesOnlyFreshCacheClaim(t *testing.T) {
	for _, tc := range []struct {
		name string
		new  func(*testing.T) *orchestrator.Idempotency
	}{
		{
			name: "memory",
			new: func(*testing.T) *orchestrator.Idempotency {
				return orchestrator.NewMemoryIdempotency()
			},
		},
		{
			name: "postgres",
			new: func(t *testing.T) *orchestrator.Idempotency {
				return orchestrator.NewIdempotency(newStore(t))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idem := tc.new(t)
			ctx := context.Background()
			const (
				tenantID        = "11111111-1111-1111-1111-111111111111"
				key             = "privacy-erasure-after-generic-cache-gc"
				changedBinding  = "sha256:changed-command"
				originalBinding = "sha256:canonical-command"
			)

			result, err := idem.DoDurableEffectBound(
				ctx, tenantID, key, changedBinding,
				func(context.Context) ([]byte, error) {
					return nil, orchestrator.ErrIdempotencyConflict
				},
			)
			if !errors.Is(err, orchestrator.ErrIdempotencyConflict) || len(result) != 0 {
				t.Fatalf("changed receiver result=%q err=%v, want empty conflict", result, err)
			}

			calls := 0
			result, err = idem.DoDurableEffectBound(
				ctx, tenantID, key, originalBinding,
				func(context.Context) ([]byte, error) {
					calls++
					return []byte("canonical-response"), nil
				},
			)
			if err != nil {
				t.Fatalf("canonical recovery after receiver conflict: %v", err)
			}
			if string(result) != "canonical-response" || calls != 1 {
				t.Fatalf("canonical result=%q calls=%d, want canonical-response/1", result, calls)
			}

			replay, err := idem.DoDurableEffectBound(
				ctx, tenantID, key, originalBinding,
				func(context.Context) ([]byte, error) {
					t.Fatal("canonical replay executed callback")
					return nil, nil
				},
			)
			if err != nil || string(replay) != "canonical-response" {
				t.Fatalf("canonical replay=%q err=%v", replay, err)
			}
		})
	}
}

// A refused input leaves the key free for the corrected command. A failure that says nothing
// about what happened keeps the key bound, so a different command cannot take it over.
func TestDurableBoundKeyIsFreeAfterRefusedInput(t *testing.T) {
	for name, idem := range map[string]*orchestrator.Idempotency{
		"memory": orchestrator.NewMemoryIdempotency(), "postgres": orchestrator.NewIdempotency(newStore(t)),
	} {
		t.Run(name, func(t *testing.T) {
			const tenantID = "11111111-1111-1111-1111-111111111111"
			call := func(key, binding string, fail error) error {
				_, err := idem.DoDurableEffectBound(t.Context(), tenantID, key, binding, func(context.Context) ([]byte, error) {
					return []byte("done"), fail
				})
				return err
			}
			wrong := errors.New("owner_id is required")
			if err := call("refused-input", "sha256:wrong", orchestrator.RefusedInput(wrong)); !errors.Is(err, wrong) {
				t.Fatalf("the refusal arrived as %v", err)
			}
			if err := call("refused-input", "sha256:corrected", nil); err != nil {
				t.Errorf("the corrected command with the same key failed: %v", err)
			}
			if err := call("lost-answer", "sha256:first", errors.New("connection reset")); err == nil {
				t.Fatal("the failure was swallowed")
			}
			if err := call("lost-answer", "sha256:second", nil); !errors.Is(err, orchestrator.ErrIdempotencyConflict) {
				t.Errorf("a different command took over a key whose effect is unknown: %v", err)
			}
		})
	}
}
