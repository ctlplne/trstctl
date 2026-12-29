// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ErrOwnerInUse does not disclose resources outside the caller's permissions.
var ErrOwnerInUse = errors.New("store: owner is still referenced")

// LockOwnerBindingTx closes the gap between validating a new, non-FK
// reference and committing it. A concurrent deletion waits for this write
// or wins first, in which case there is no owner to bind.
func (s *Store) LockOwnerBindingTx(ctx context.Context, tx pgx.Tx, tenantID, id string) error {
	var found int
	return tx.QueryRow(ctx, `SELECT 1 FROM owners WHERE tenant_id=$1 AND id=$2::uuid FOR KEY SHARE`, tenantID, id).Scan(&found)
}

// CheckOwnerDeletionTx runs on the live command only. A replay must not
// re-evaluate an older decision against the current sealed secret store.
// The second statement sees any reference committed while we waited for
// the owner row. Protect both sides of a move into or out of retention.
func (s *Store) CheckOwnerDeletionTx(ctx context.Context, tx pgx.Tx, tenantID, id string) error {
	var found int
	if err := tx.QueryRow(ctx, `SELECT 1 FROM owners WHERE tenant_id=$1 AND id=$2::uuid FOR UPDATE`, tenantID, id).Scan(&found); err != nil {
		return err
	}
	var used bool
	err := tx.QueryRow(ctx, `
 SELECT EXISTS (SELECT 1 FROM certificates WHERE tenant_id=$1 AND owner_id=$2::uuid)
     OR EXISTS (SELECT 1 FROM issuance_requests WHERE tenant_id=$1 AND owner_id=$2::uuid)
     OR EXISTS (SELECT 1 FROM ownership_assignments WHERE tenant_id=$1 AND owner_id=$2::uuid)
     OR EXISTS (SELECT 1 FROM certificate_profiles WHERE tenant_id=$1 AND active AND spec->>'default_owner_id'=$2::uuid::text)
     OR EXISTS (SELECT 1 FROM expiry_interim_responders WHERE tenant_id=$1 AND responder_id=$2::uuid)
     OR EXISTS (SELECT 1 FROM secret_projects WHERE tenant_id=$1 AND lower(owner_id)=$2::uuid::text)
     OR EXISTS (SELECT 1 FROM secret_store WHERE tenant_id=$1 AND owner_id=$2::uuid)
     OR EXISTS (SELECT 1 FROM secret_store_tombstones WHERE tenant_id=$1 AND owner_id=$2::uuid)
     OR EXISTS (SELECT 1 FROM application_secret_mutation_fences WHERE tenant_id=$1 AND operation='create'
           AND lower(convert_from(command_payload,'UTF8')::jsonb->>'owner_id')=$2::uuid::text)`, tenantID, id).Scan(&used)
	if err != nil {
		return err
	}
	if used {
		return ErrOwnerInUse
	}
	return nil
}
