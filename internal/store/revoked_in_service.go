// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// RevokedInService is an identity that was revoked while an endpoint served its
// certificate. trstctl renews a revoked identity no more, so that endpoint keeps the
// revoked certificate until a person replaces it or ends the service.
type RevokedInService struct {
	IdentityID string
	Name       string
	OwnerID    string
	Serial     string
	Target     string
	RevokedAt  time.Time
}

const revokedIdentitySQL = ` t.to_state = 'revoked' AND t.occurred_at > $1 AND t.occurred_at <= $2`

// TenantsWithRevokedIdentities lists the tenants in which an identity was revoked in
// (since, until].
func (s *Store) TenantsWithRevokedIdentities(ctx context.Context, since, until time.Time) ([]string, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the lifecycle sweep enumerates which tenants revoked an identity, then re-enters tenant-scoped RLS for the rows
		`SELECT DISTINCT t.tenant_id::text FROM identity_transitions t WHERE`+revokedIdentitySQL+` ORDER BY 1`, since, until)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// revokedHeldJoinSQL follows an identity i to the revoked certificate c that its newest
// confirmed delivery put on a target.
const revokedHeldJoinSQL = `
			  JOIN LATERAL (SELECT r.target, r.connector, r.fingerprint, r.updated_at FROM connector_delivery_receipts r
			                 WHERE r.tenant_id = i.tenant_id AND r.identity_id = i.id AND ` + confirmedServeSQL + `
			                 ORDER BY coalesce(r.latest_event_sequence, 0) DESC, r.updated_at DESC, r.id DESC LIMIT 1) held ON true
			  JOIN certificates c ON c.tenant_id = i.tenant_id AND c.fingerprint = held.fingerprint AND c.status = 'revoked'`

// revokedStillHeldSQL keeps the rows whose target nothing has changed since the
// revocation at revokedAt: nothing was delivered there since, it was not taken down,
// and no check has seen another certificate or no answer.
func revokedStillHeldSQL(revokedAt string) string {
	return `
			   AND NOT EXISTS (SELECT 1 FROM connector_delivery_receipts x
			                    WHERE x.tenant_id = i.tenant_id AND x.target = held.target AND x.updated_at > held.updated_at
			                      AND ((x.identity_id = i.id AND x.status IN ` + certificateRemovedStatusesSQL + `)
			                        OR ` + replacedByAnotherIdentitySQL("x", "i.id", "held") + `))
			   AND NOT EXISTS (SELECT 1 FROM endpoint_verifications ev
			                    WHERE ev.tenant_id = i.tenant_id AND ev.expected_fingerprint = c.fingerprint AND ev.last_checked_at > ` + revokedAt + `
			                      AND (NOT ev.reached OR ev.observed_fingerprint <> c.fingerprint))`
}

func scanRevokedInService(row pgx.CollectableRow) (RevokedInService, error) {
	var r RevokedInService
	err := row.Scan(&r.IdentityID, &r.Name, &r.OwnerID, &r.Serial, &r.Target, &r.RevokedAt)
	return r, err
}

// ListRevokedInService returns the identities revoked in (since, until] whose endpoint is
// still known to serve the revoked certificate: nothing was delivered there since, it was
// not taken down, and no check has seen another certificate or no answer.
func (s *Store) ListRevokedInService(ctx context.Context, tenantID string, since, until time.Time, limit int) ([]RevokedInService, error) {
	var out []RevokedInService
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT i.id::text, i.name, i.owner_id::text, c.serial, held.target, t.occurred_at
			  FROM identity_transitions t
			  JOIN identities i ON i.tenant_id = t.tenant_id AND i.id = t.identity_id AND i.status = 'revoked'`+revokedHeldJoinSQL+`
			 WHERE t.tenant_id = $3 AND`+revokedIdentitySQL+revokedStillHeldSQL("t.occurred_at")+`
			 ORDER BY i.owner_id, t.occurred_at, i.name, i.id LIMIT $4`, since, until, tenantID, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanRevokedInService)
		return err
	})
	return out, err
}

// revokedInServiceReach is how far back a revocation can lie whose certificate a site is
// still looked for: longer than any certificate lives that a browser accepts.
const revokedInServiceReach = 400 * 24 * time.Hour

// NewestRevokedInService returns the newest identities that ListRevokedInService finds at a
// time, and how many there are in all.
func (s *Store) NewestRevokedInService(ctx context.Context, tenantID string, at time.Time, limit int) ([]RevokedInService, int, error) {
	var out []RevokedInService
	total := 0
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT i.id::text, i.name, i.owner_id::text, c.serial, held.target, t.occurred_at, count(*) OVER ()
			  FROM identity_transitions t
			  JOIN identities i ON i.tenant_id = t.tenant_id AND i.id = t.identity_id AND i.status = 'revoked'`+revokedHeldJoinSQL+`
			 WHERE t.tenant_id = $3 AND`+revokedIdentitySQL+revokedStillHeldSQL("t.occurred_at")+`
			 ORDER BY t.occurred_at DESC, i.id LIMIT $4`, at.Add(-revokedInServiceReach), at, tenantID, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (RevokedInService, error) {
			var r RevokedInService
			err := row.Scan(&r.IdentityID, &r.Name, &r.OwnerID, &r.Serial, &r.Target, &r.RevokedAt, &total)
			return r, err
		})
		return err
	})
	return out, total, err
}

// TenantsWithRevokedCertificatesExpiring lists the tenants that hold a revoked
// certificate whose validity ended in (since, until].
func (s *Store) TenantsWithRevokedCertificatesExpiring(ctx context.Context, since, until time.Time) ([]string, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the lifecycle sweep enumerates which tenants hold a revoked certificate that expired in the window, then re-enters tenant-scoped RLS for the rows
		`SELECT DISTINCT c.tenant_id::text FROM certificates c WHERE c.status = 'revoked' AND c.not_after > $1 AND c.not_after <= $2 ORDER BY 1`, since, until)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ListExpiredInService returns the revoked identities whose certificate ended in
// (since, until] while its endpoint is still known to serve it. RevokedAt of each row
// holds the time the certificate expired. trstctl renews a revoked identity no more,
// so only a person's replacement or the end of the service changes what that
// endpoint presents.
func (s *Store) ListExpiredInService(ctx context.Context, tenantID string, since, until time.Time, limit int) ([]RevokedInService, error) {
	var out []RevokedInService
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT i.id::text, i.name, i.owner_id::text, c.serial, held.target, c.not_after
			  FROM identities i`+revokedHeldJoinSQL+`
			 WHERE i.tenant_id = $3 AND i.status = 'revoked' AND c.not_after > $1 AND c.not_after <= $2
			   AND c.revoked_at IS NOT NULL`+revokedStillHeldSQL("c.revoked_at")+`
			 ORDER BY i.owner_id, c.not_after, i.name, i.id LIMIT $4`, since, until, tenantID, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanRevokedInService)
		return err
	})
	return out, err
}
