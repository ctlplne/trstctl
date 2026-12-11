// SPDX-License-Identifier: BUSL-1.1
package winaccounts

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

type conditionalRestoreBoundary struct {
	recoverBoundary
	changes       int
	policyRefused bool
}

func (d *conditionalRestoreBoundary) ChangePassword(_ context.Context, b RotationBinding, current, retained []byte) error {
	if d.state.Binding != b || !bytes.Equal(current, d.current) || d.policyRefused {
		return ErrRotationInvalid
	}
	d.current = bytes.Clone(retained)
	d.changes++
	return nil
}
func TestEnrolledLocalAccountRestoreRequiresTheExactStillCurrentGeneration(t *testing.T) {
	b := ownedRotationBinding()
	parent := RotationProof{Binding: b, GenerationID: ownedGeneration, NewAuthenticated: true, OldRefused: true, ObservedAt: time.Now().UTC()}
	const generation = "58700000-0000-4000-8000-000000000002"
	next := bytes.Repeat([]byte{'N'}, 32)
	next[0], next[1] = 'a', '7'
	old := []byte("previous-value1!")
	for _, tc := range []struct {
		name   string
		actual []byte
		denied bool
		want   bool
	}{
		{"restore exact generation", next, false, true},
		{"intervening change", []byte("another-generation"), false, false},
		{"native password history refusal", next, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			driver := &conditionalRestoreBoundary{recoverBoundary: recoverBoundary{current: bytes.Clone(tc.actual), state: RotationState{Binding: b, LockoutThreshold: 10, MinimumPasswordLength: 12}}, policyRefused: tc.denied}
			fence := &rotationFence{}
			proof, err := (Rotator{driver}).Restore(t.Context(), b, generation, parent, next, old, fence)
			if driver.writes != 0 {
				t.Fatal("inverse used administrator reset")
			}
			if tc.want {
				if err != nil || proof.GenerationID != generation || proof.Binding != b || !proof.NewAuthenticated || !proof.OldRefused || driver.changes != 1 || driver.logons != 2 || fence.completes != 1 || !bytes.Equal(driver.current, old) {
					t.Fatalf("expected one conditional change and two independent authentication checks: %v", err)
				}
			} else if !errors.Is(err, ErrRotationUncertain) || driver.changes != 0 || driver.logons != 0 || fence.completes != 0 || !bytes.Equal(driver.current, tc.actual) {
				t.Fatalf("refused inverse changed state or claimed completion: %v", err)
			}
		})
	}
	for _, applied := range []bool{true, false} {
		actual := next
		if applied {
			actual = old
		}
		driver := &conditionalRestoreBoundary{recoverBoundary: recoverBoundary{current: bytes.Clone(actual), state: RotationState{Binding: b, LockoutThreshold: 10}}}
		proof, err := (Rotator{driver}).RecoverRestore(t.Context(), b, generation, next, old, &rotationFence{})
		if applied && (err != nil || proof.GenerationID != generation || !proof.NewAuthenticated || !proof.OldRefused) ||
			!applied && !errors.Is(err, ErrRotationNotApplied) || driver.writes != 0 || driver.changes != 0 || driver.logons != 2 {
			t.Fatalf("lost restore result, applied=%v: %v", applied, err)
		}
	}
	driver := &conditionalRestoreBoundary{recoverBoundary: recoverBoundary{current: bytes.Clone(next), state: RotationState{Binding: b, LockoutThreshold: 10}}}
	fence := &rotationFence{}
	parent.OldRefused = false
	if _, err := (Rotator{driver}).Restore(t.Context(), b, generation, parent, next, old, fence); !errors.Is(err, ErrRotationInvalid) || fence.begins != 0 || driver.changes != 0 {
		t.Fatal("incomplete forward proof reached the native boundary")
	}
}
