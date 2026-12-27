// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// RenewalRetryDeployedReason is the reason a transition from renewal_failed to
// deployed carries when the failed job's own next attempt installed its new
// certificate. Any other transition between the two is an operator accepting
// the certificate the endpoint serves.
const RenewalRetryDeployedReason = "host-generated renewal retry deployed"

// RenewalServedConfirmedReason is the reason that transition carries when a later
// check found the failed renewal's new certificate at its listener.
const RenewalServedConfirmedReason = "a check found the renewed certificate at its listener"

// RenewalRecovery is an identity that returned to deployed after a failed
// renewal: a new certificate was deployed, by a renewal started again or by the
// failed job's own next attempt, or an operator accepted the certificate the
// endpoint serves and cleared the failure. The lifecycle sweep announces each
// one once, so an operator who received the failure notice also learns the
// incident ended.
type RenewalRecovery struct {
	IdentityID string
	Name       string
	OwnerID    string
	From       string
	Reason     string
	OccurredAt time.Time
	// Sequence is that of the transition, the order of the list.
	Sequence int64
}

// NewCertificate reports whether the recovery deployed a new certificate.
func (r RenewalRecovery) NewCertificate() bool {
	return r.From != "renewal_failed" || r.Reason == RenewalRetryDeployedReason || r.Reason == RenewalServedConfirmedReason
}

// A recovery is a transition into deployed with a renewal failure after the
// identity's previous deployed state.
const renewalRecoveryWhereSQL = `
	 WHERE t.to_state = 'deployed' AND t.from_state IN ('renewal_failed', 'renewing')
	   AND t.occurred_at > $1 AND t.occurred_at <= $2
	   AND EXISTS (SELECT 1 FROM identity_transitions f
	                WHERE f.tenant_id = t.tenant_id AND f.identity_id = t.identity_id
	                  AND f.seq < t.seq AND f.to_state = 'renewal_failed'
	                  AND f.seq > COALESCE((SELECT max(d.seq) FROM identity_transitions d
	                                         WHERE d.tenant_id = t.tenant_id AND d.identity_id = t.identity_id
	                                           AND d.seq < t.seq AND d.to_state = 'deployed'), 0))`

// TenantsWithRenewalRecoveries lists the tenants with a renewal recovery in
// (since, until].
func (s *Store) TenantsWithRenewalRecoveries(ctx context.Context, since, until time.Time) ([]string, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the lifecycle sweep enumerates which tenants have renewal recoveries to announce, then re-enters tenant-scoped RLS for the rows
		`SELECT DISTINCT t.tenant_id::text FROM identity_transitions t`+renewalRecoveryWhereSQL+` ORDER BY 1`, since, until)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ListRenewalRecoveries returns this tenant's renewal recoveries in
// (since, until], oldest first, at most limit.
func (s *Store) ListRenewalRecoveries(ctx context.Context, tenantID string, since, until time.Time, afterSequence int64, limit int) ([]RenewalRecovery, error) {
	var out []RenewalRecovery
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT t.identity_id::text, i.name, i.owner_id::text, t.from_state, t.reason, t.occurred_at, t.seq
			   FROM identity_transitions t
			   JOIN identities i ON i.tenant_id = t.tenant_id AND i.id = t.identity_id`+renewalRecoveryWhereSQL+`
			   AND t.tenant_id = $3 AND t.seq > $5
			 ORDER BY t.seq LIMIT $4`, since, until, tenantID, limit, afterSequence)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (RenewalRecovery, error) {
			var r RenewalRecovery
			err := row.Scan(&r.IdentityID, &r.Name, &r.OwnerID, &r.From, &r.Reason, &r.OccurredAt, &r.Sequence)
			return r, err
		})
		return err
	})
	return out, err
}

// OutboxKeyQueuedTx reports whether a command with this idempotency key is
// already in the tenant's outbox. A sweep that builds a notice from mutable
// details (an owner's name or address) checks it first, so a later pass does
// not offer different bytes under the same key.
func (s *Store) OutboxKeyQueuedTx(ctx context.Context, tx pgx.Tx, tenantID, key string) (bool, error) {
	var queued bool
	err := tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM outbox WHERE tenant_id = $1 AND idempotency_key = $2)`,
		tenantID, key).Scan(&queued)
	return queued, err
}
