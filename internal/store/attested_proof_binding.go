// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ErrAttestedProofBoundToAnotherKey is a static attestation proof presented
// with a public key other than the one its workload was first bound to.
var ErrAttestedProofBoundToAnotherKey = errors.New("store: this attested workload is already bound to a different public key")

// BindAttestedProof binds an attested workload on one route to the first
// public key its static proof is used with (C0093). proofKey and keyBinding
// are digests. The first caller wins; the same key again is accepted, and a
// different key gets ErrAttestedProofBoundToAnotherKey.
func (s *Store) BindAttestedProof(ctx context.Context, tenantID, route, method, proofKey, keyBinding string) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO attested_proof_bindings (tenant_id, route, proof_key, key_binding, method)
			VALUES ($1, $2, $3, $4, $5) ON CONFLICT (tenant_id, route, proof_key) DO NOTHING`,
			tenantID, route, proofKey, keyBinding, method); err != nil {
			return err
		}
		var bound string
		if err := tx.QueryRow(ctx, `SELECT key_binding FROM attested_proof_bindings
			WHERE tenant_id = $1 AND route = $2 AND proof_key = $3`, tenantID, route, proofKey).Scan(&bound); err != nil {
			return err
		}
		if bound != keyBinding {
			return ErrAttestedProofBoundToAnotherKey
		}
		return nil
	})
}

// ReleaseAttestedProofBindings removes a tenant's bindings for one
// attestation method, so its workloads bind again on their next request. It
// returns how many were removed.
func (s *Store) ReleaseAttestedProofBindings(ctx context.Context, tenantID, method string) (int64, error) {
	var removed int64
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM attested_proof_bindings WHERE tenant_id = $1 AND method = $2`, tenantID, method)
		removed = tag.RowsAffected()
		return err
	})
	return removed, err
}
