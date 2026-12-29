// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// FailingRenewal is an identity whose renewal has failed since it was last deployed,
// and the certificate its endpoint serves meanwhile.
type FailingRenewal struct {
	IdentityID  string
	Name        string
	OwnerID     string
	Fingerprint string
	NotBefore   time.Time
	NotAfter    time.Time
	Attributes  []byte
	// Since is when the first failure of this incident was recorded.
	Since time.Time
}

// AnnouncedCertificateEnds is the latest end of a certificate in the notices about ended
// certificates that this tenant's queue still holds, from the second part of their keys; the
// zero time when it holds none.
func (s *Store) AnnouncedCertificateEnds(ctx context.Context, tenantID, destination string) (time.Time, error) {
	var unix *int64
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT max(split_part(idempotency_key, ':', 2)::bigint) FROM outbox
			  WHERE tenant_id = $1 AND destination = $2 AND split_part(idempotency_key, ':', 2) ~ '^[0-9]+$'`,
			tenantID, destination).Scan(&unix)
	})
	if err != nil || unix == nil {
		return time.Time{}, err
	}
	return time.Unix(*unix, 0).UTC(), nil
}

// TenantsWithFailingRenewals lists the tenants that have an identity in renewal_failed.
func (s *Store) TenantsWithFailingRenewals(ctx context.Context) ([]string, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the lifecycle sweep enumerates which tenants have failing renewals to remind about, then re-enters tenant-scoped RLS for the rows
		`SELECT DISTINCT tenant_id::text FROM identities WHERE status = 'renewal_failed' ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// FailingRenewalPosition is the place of a failing renewal in the order of the list.
type FailingRenewalPosition struct {
	NotAfter   time.Time
	IdentityID string
}

// ListFailingRenewals returns this tenant's identities in renewal_failed whose endpoint
// is proved to serve a certificate, at most limit, by the end of that certificate, after
// a position or from the first when after is nil.
func (s *Store) ListFailingRenewals(ctx context.Context, tenantID string, after *FailingRenewalPosition, limit int) ([]FailingRenewal, error) {
	var notAfter *time.Time
	var identity *string
	if after != nil {
		notAfter, identity = &after.NotAfter, &after.IdentityID
	}
	var out []FailingRenewal
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT i.id::text, i.name, i.owner_id::text, c.fingerprint, c.not_before, c.not_after, i.attributes,
			        (SELECT min(f.occurred_at) FROM identity_transitions f
			          WHERE f.tenant_id = i.tenant_id AND f.identity_id = i.id AND f.to_state = 'renewal_failed'
			            AND f.seq > COALESCE((SELECT max(d.seq) FROM identity_transitions d
			                  WHERE d.tenant_id = i.tenant_id AND d.identity_id = i.id AND d.to_state = 'deployed'), 0))
			   FROM identities i
			   JOIN certificates c ON c.tenant_id = i.tenant_id AND c.fingerprint = `+lastServedFingerprintSQL+`
			  WHERE i.tenant_id = $1 AND i.status = 'renewal_failed' AND i.kind = 'x509_certificate'
			    AND c.not_after IS NOT NULL AND c.not_before IS NOT NULL AND `+notHandedOverSQL+`
			    AND ($3::timestamptz IS NULL OR (c.not_after, i.id) > ($3::timestamptz, $4::uuid))
			  ORDER BY c.not_after, i.id LIMIT $2`, tenantID, limit, notAfter, identity)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (FailingRenewal, error) {
			var r FailingRenewal
			var since *time.Time
			err := row.Scan(&r.IdentityID, &r.Name, &r.OwnerID, &r.Fingerprint, &r.NotBefore, &r.NotAfter, &r.Attributes, &since)
			if since != nil {
				r.Since = *since
			}
			return r, err
		})
		return err
	})
	return out, err
}
