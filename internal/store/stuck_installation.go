// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// A site is stuck when its host has verified the certificate at its listener and
// the identity still says Issued: the step to Deployed was refused once, for
// example while the organization was busy, and the job does not run again.
// Release 0.7.5 left sites like that.

// stuckSQL holds for an identity i of $1 whose newest installation receipt r, at
// its current destination, says verified and is older than $2.
const stuckSQL = `i.tenant_id = $1 AND i.kind = 'x509_certificate' AND i.status = 'issued'
     AND r.status = 'verified' AND r.updated_at < $2
     AND r.bound_target_id::text = i.attributes->>'deployment_target_id'`

// ListStuckInstallations lists a tenant's stuck sites in the form of an
// installation that a look has found, so that the same confirmation ends both.
func (s *Store) ListStuckInstallations(ctx context.Context, tenantID string, before time.Time, limit int) ([]UnconfirmedInstallation, error) {
	var out []UnconfirmedInstallation
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT i.id::text, i.name, i.status, i.attributes, r.bound_target_id::text, r.target, r.connector,
			       r.fingerprint, r.idempotency_key, coalesce(r.outbox_id, 0), r.command_queued_at, r.updated_at
			  FROM identities i
			  JOIN LATERAL (SELECT r.* FROM connector_delivery_receipts r
			        WHERE r.tenant_id = i.tenant_id AND r.identity_id = i.id AND `+installedSQL+`
			        ORDER BY `+installedOrderSQL+` LIMIT 1) r ON true
			 WHERE `+stuckSQL+`
			 ORDER BY r.updated_at, i.id LIMIT $3`, tenantID, before.UTC(), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			u := UnconfirmedInstallation{Seen: true, SeenAddress: "the destination's check address"}
			if err := rows.Scan(&u.IdentityID, &u.Name, &u.Status, &u.Attributes, &u.TargetID, &u.Target, &u.Connector,
				&u.Fingerprint, &u.ReceiptKey, &u.OutboxID, &u.CommandQueuedAt, &u.Since); err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}

// TenantsWithStuckInstallations lists the tenants that have a stuck site.
func (s *Store) TenantsWithStuckInstallations(ctx context.Context) ([]string, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the leader scheduler asks which tenants have a stuck site, then reads each under tenant-scoped RLS; each identity is joined to receipts of its own tenant_id.
		`SELECT DISTINCT i.tenant_id::text FROM identities i
		  JOIN connector_delivery_receipts r ON r.tenant_id = i.tenant_id AND r.identity_id = i.id
		 WHERE i.kind = 'x509_certificate' AND i.status = 'issued' AND r.status = 'verified'
		   AND r.bound_target_id::text = i.attributes->>'deployment_target_id' ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
