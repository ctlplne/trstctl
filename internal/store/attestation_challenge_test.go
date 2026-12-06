// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// C0385: a quote challenge is used with one public key. The same key again is
// a retry, another key is refused, another tenant's ledger is separate, and
// old rows are swept as new ones are written.
func TestC0385AttestationChallengeIsSpentForOneKey(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	digest := func(b byte) string { return strings.Repeat(string([]byte{'0' + b}), 64) }
	challenge, keyOne, keyTwo := digest(1), digest(2), digest(3)
	hourAgo := time.Now().Add(-time.Hour)
	if err := st.SpendAttestationChallenge(ctx, tenantA, "tpm", challenge, keyOne, true, hourAgo); err != nil {
		t.Fatal(err)
	}
	if err := st.SpendAttestationChallenge(ctx, tenantA, "tpm", challenge, keyOne, true, hourAgo); err != nil {
		t.Fatalf("a retry with the same key was refused: %v", err)
	}
	if err := st.SpendAttestationChallenge(ctx, tenantA, "tpm", challenge, keyTwo, true, hourAgo); !errors.Is(err, store.ErrAttestationChallengeSpent) {
		t.Fatalf("a spent challenge was accepted for another key: %v", err)
	}
	if err := st.SpendAttestationChallenge(ctx, tenantB, "tpm", challenge, keyTwo, true, hourAgo); err != nil {
		t.Fatalf("another tenant's ledger refused its own first use: %v", err)
	}
	// Releasing the tenant's tpm bindings does not reopen spent challenges.
	if _, err := st.ReleaseAttestedProofBindings(ctx, tenantA, "tpm"); err != nil {
		t.Fatal(err)
	}
	if err := st.SpendAttestationChallenge(ctx, tenantA, "tpm", challenge, keyTwo, true, hourAgo); !errors.Is(err, store.ErrAttestationChallengeSpent) {
		t.Fatalf("a binding release reopened a spent challenge: %v", err)
	}
	// A later spend with a cut-off in the future sweeps the first row.
	if err := st.SpendAttestationChallenge(ctx, tenantA, "tpm", digest(4), keyOne, true, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := st.SpendAttestationChallenge(ctx, tenantA, "tpm", challenge, keyTwo, true, hourAgo); err != nil {
		t.Fatalf("the swept challenge row was still there: %v", err)
	}
	// An expired challenge passes only where it was used in time with the
	// same key.
	if err := st.SpendAttestationChallenge(ctx, tenantA, "tpm", digest(4), keyOne, false, hourAgo); err != nil {
		t.Fatalf("an expired challenge already used with this key was refused: %v", err)
	}
	if err := st.SpendAttestationChallenge(ctx, tenantA, "tpm", digest(4), keyTwo, false, hourAgo); !errors.Is(err, store.ErrAttestationChallengeSpent) {
		t.Fatalf("an expired challenge passed for another key: %v", err)
	}
	if err := st.SpendAttestationChallenge(ctx, tenantA, "tpm", digest(6), keyOne, false, hourAgo); !errors.Is(err, store.ErrAttestationChallengeUnused) {
		t.Fatalf("an expired, never-used challenge passed: %v", err)
	}
	// The binding table still takes the routes it took, and the new ones.
	for _, route := range []string{"broker", "ssh", "ephemeral", "pam"} {
		if err := st.BindAttestedProof(ctx, tenantA, route, "aws_iid", digest(5), keyOne); err != nil {
			t.Fatalf("route %s: %v", route, err)
		}
	}
}
