// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// TrackExpiryContactTx records that delivery to one person is still owed.
// The team warning and this cursor must commit in the same transaction.
func (s *Store) TrackExpiryContactTx(ctx context.Context, tx pgx.Tx, tenant, certificate string, at time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE outbox SET expiry_certificate_id=$2::uuid,expiry_contact_checked_at=$3
 WHERE tenant_id=$1 AND destination='notification.expiry' AND idempotency_key='expiry:'||$2::uuid::text`, tenant, certificate, at)
	if err == nil && tag.RowsAffected() != 1 {
		return errors.New("store: missing original expiry warning")
	}
	return err
}

// Use the same filter in the system enumerator and tenant batch. Unassigned
// inventory does not compete with actual candidates. The locked lookup still
// checks the effective owner, attestation, current membership and policy.
const pendingExpiryContactSQL = ` FROM outbox o JOIN certificates c
 ON c.tenant_id=o.tenant_id AND c.id=o.expiry_certificate_id
 WHERE o.expiry_contact_checked_at IS NOT NULL AND o.destination='notification.expiry'
 AND o.idempotency_key='expiry:'||c.id::text AND c.status='active'
 AND c.issuance_idempotency_key NOT LIKE 'ephemeral-issue:%'
 AND c.not_after > $1 AND c.not_after < $2
 AND (c.owner_id IS NOT NULL OR EXISTS (
   SELECT 1 FROM discovery_findings f JOIN identities i
     ON i.tenant_id=f.tenant_id AND i.id=f.managed_identity_id
   WHERE f.tenant_id=c.tenant_id AND f.fingerprint=c.fingerprint AND i.owner_id IS NOT NULL))`

// PendingExpiryContactIDs rotates through at most 100 candidates per tenant
// per sweep. A person with an unverified address cannot starve later warnings.
func (s *Store) PendingExpiryContactIDs(ctx context.Context, tenant string, now, before time.Time) ([]int64, error) {
	var ids []int64
	err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT o.id`+pendingExpiryContactSQL+`
 AND o.tenant_id=$3 ORDER BY o.expiry_contact_checked_at,o.id LIMIT 100`, now, before, tenant)
		if err != nil {
			return err
		}
		var collectErr error
		ids, collectErr = pgx.CollectRows(rows, pgx.RowTo[int64])
		return collectErr
	})
	return ids, err
}

// LockPendingExpiryContactTx serializes competing sweeps on the original
// warning. No external work happens while this lock is held.
func (s *Store) LockPendingExpiryContactTx(ctx context.Context, tx pgx.Tx, tenant string, id int64, now, before time.Time) (string, []byte, error) {
	var cert string
	var payload []byte
	err := tx.QueryRow(ctx, `SELECT c.id::text,o.payload`+pendingExpiryContactSQL+`
 AND o.tenant_id=$3 AND o.id=$4 FOR UPDATE OF o SKIP LOCKED`, now, before, tenant, id).Scan(&cert, &payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, nil
	}
	return cert, payload, err
}

// FinishExpiryContactCheckTx either moves this warning to the back of the
// queue or clears the cursor atomically with the first personal request.
func (s *Store) FinishExpiryContactCheckTx(ctx context.Context, tx pgx.Tx, tenant string, id int64, checked *time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE outbox SET expiry_contact_checked_at=$3
 WHERE tenant_id=$1 AND id=$2 AND destination='notification.expiry' AND expiry_contact_checked_at IS NOT NULL`, tenant, id, checked)
	if err == nil && tag.RowsAffected() != 1 {
		return errors.New("store: unresolved expiry warning changed")
	}
	return err
}
