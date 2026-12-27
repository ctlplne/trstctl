// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// OpenAtRestoreClass ends a certificate request that was open when a backup was
// taken. It may have been signed, and the certificate handed out, after the
// backup: nothing that a restore brings back can say that it was not. So trstctl
// does not sign it by itself, and a person decides.
const OpenAtRestoreClass = "open_at_restore"

// holdOpenIssuanceTx ends every certificate request that a restore brought back
// open. A request whose certificate is on record is left alone: its job only
// reads that certificate and finishes. A first host issuance that was handed to
// an agent ends with the agent's job.
func holdOpenIssuanceTx(ctx context.Context, tx pgx.Tx) error {
	//trstctl:system-query — cross-tenant by design: the owner's last step of a full restore, with row security off, ends the certificate requests of every organization that the backup holds open; each row is matched with certificates of its own tenant_id.
	_, err := tx.Exec(ctx, `UPDATE outbox o
		SET status = 'failed', last_error = $1, worker_id = NULL, lease_until = NULL,
		    claim_expires_at = CASE WHEN o.claimed_by_agent_id IS NULL THEN o.claim_expires_at ELSE now() END,
		    receiver_pending_ids = CASE WHEN o.destination IN ('ca.issue','ca.renew') THEN '{}'::uuid[] ELSE o.receiver_pending_ids END
		WHERE o.status IN ('pending','processing')
		  AND CASE o.destination
		        WHEN 'external-ca.issue' THEN true
		        WHEN 'endpoint.renew' THEN true
		        -- Only these two carry JSON that says which step they belong to.
		        WHEN 'ca.issue' THEN convert_from(o.payload,'UTF8')::jsonb->>'to' = 'issued'
		        WHEN 'ca.renew' THEN convert_from(o.payload,'UTF8')::jsonb->>'to' = 'renewing'
		        ELSE false
		      END
		  AND NOT EXISTS (SELECT 1 FROM certificates c WHERE c.tenant_id = o.tenant_id
		       AND c.issuance_idempotency_key IN ('issue:' || o.idempotency_key, 'renew:' || o.idempotency_key))`,
		OpenAtRestoreClass)
	if err != nil {
		return fmt.Errorf("store: hold the certificate requests that were open at the backup: %w", err)
	}
	return nil
}

// expireRestoredCRLsTx ends the validity of every revocation list that a restore
// brought back. Lists published after the backup carry higher numbers than these,
// so none of them may be served again: the next one is published at once, above
// all of them. A CA whose key is destroyed or revoked gets no next one, so its
// list stays as it was signed: ending it would leave its clients with nothing.
func expireRestoredCRLsTx(ctx context.Context, tx pgx.Tx) error {
	var retirements bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('decommission_retirements') IS NOT NULL`).Scan(&retirements); err != nil {
		return fmt.Errorf("store: look for destroyed CA keys: %w", err)
	}
	query := expireRestoredCRLsSQL
	if retirements {
		query += ` AND NOT EXISTS (SELECT 1 FROM decommission_retirements r
			 WHERE r.tenant_id = l.tenant_id AND r.key_id = l.ca_id::text AND r.status = 'destroyed')`
	}
	//trstctl:system-query — cross-tenant by design: the owner's last step of a full restore, with row security off, ends the lists of every organization; each row keeps its tenant_id and only its next_update changes.
	if _, err := tx.Exec(ctx, query); err != nil {
		return fmt.Errorf("store: end the revocation lists of the backup: %w", err)
	}
	return nil
}

const expireRestoredCRLsSQL = `UPDATE ca_crls l SET next_update = now() WHERE l.next_update > now()
	AND NOT EXISTS (SELECT 1 FROM ca_authorities a
	     WHERE a.tenant_id = l.tenant_id AND a.id = l.ca_id AND a.status = 'revoked')`
