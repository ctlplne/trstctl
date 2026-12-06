// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrAttestationChallengeSpent is a quote challenge presented again for a
// public key other than the one it was first used with.
var ErrAttestationChallengeSpent = errors.New("store: this attestation challenge was already used with a different public key")

// attestationChallengeRoute is the attested_proof_bindings route that records
// spent quote challenges.
const attestationChallengeRoute = "tpm-challenge"

// ErrAttestationChallengeUnused is a quote challenge presented after its
// expiry that was never used in time.
var ErrAttestationChallengeUnused = errors.New("store: this attestation challenge was not used before it expired")

// SpendAttestationChallenge records that a control-plane-issued quote
// challenge was used with one public key (C0385). challengeDigest and
// keyBinding are SHA-256 hex digests. The first use wins; the same key again
// is accepted, so a client can retry a request or complete an approved one,
// and any other key gets ErrAttestationChallengeSpent. firstUse is whether the
// challenge may be used for the first time now: an expired challenge passes
// only if it was already used, in time, with this same key, and otherwise gets
// ErrAttestationChallengeUnused. Rows recorded before sweepBefore are removed
// in the same transaction.
func (s *Store) SpendAttestationChallenge(ctx context.Context, tenantID, method, challengeDigest, keyBinding string, firstUse bool, sweepBefore time.Time) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM attested_proof_bindings
			WHERE tenant_id = $1 AND route = $2 AND bound_at < $3`,
			tenantID, attestationChallengeRoute, sweepBefore.UTC()); err != nil {
			return err
		}
		if firstUse {
			if _, err := tx.Exec(ctx, `INSERT INTO attested_proof_bindings (tenant_id, route, proof_key, key_binding, method)
				VALUES ($1, $2, $3, $4, $5) ON CONFLICT (tenant_id, route, proof_key) DO NOTHING`,
				tenantID, attestationChallengeRoute, challengeDigest, keyBinding, method+"_challenge"); err != nil {
				return err
			}
		}
		var bound string
		err := tx.QueryRow(ctx, `SELECT key_binding FROM attested_proof_bindings
			WHERE tenant_id = $1 AND route = $2 AND proof_key = $3`,
			tenantID, attestationChallengeRoute, challengeDigest).Scan(&bound)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrAttestationChallengeUnused
		}
		if err != nil {
			return err
		}
		if bound != keyBinding {
			return ErrAttestationChallengeSpent
		}
		return nil
	})
}
