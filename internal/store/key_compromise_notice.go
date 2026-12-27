// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// KeyCompromisedCertificate is a certificate revoked because its key was compromised.
type KeyCompromisedCertificate struct {
	ID, OwnerID, Subject, Serial, Location string
	RevokedAt                              time.Time
	// ReplacementSerial is empty while no successor is recorded.
	ReplacementSerial string
}

// KeyCompromiseNoticePrefix starts the outbox key of a personal notice about a
// compromised key, followed by the certificate's ID and the person.
const KeyCompromiseNoticePrefix = "key-compromise:"

// TenantsWithKeyCompromise lists the tenants with a certificate revoked for key
// compromise since the given time.
func (s *Store) TenantsWithKeyCompromise(ctx context.Context, since time.Time) ([]string, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the lifecycle sweep asks which tenants have a fresh key compromise, then reads each under RLS
		`SELECT DISTINCT tenant_id::text FROM certificates
		  WHERE status = 'revoked' AND revocation_reason = 'keyCompromise' AND revoked_at >= $1 ORDER BY 1`, since)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// KeyCompromisePosition is the place of a certificate in the order of the untold.
type KeyCompromisePosition struct {
	RevokedAt     time.Time
	CertificateID string
}

// UntoldKeyCompromises lists the certificates with an owner, revoked for key
// compromise since the given time, about which nobody has been told, after a
// position or from the first when after is nil.
func (s *Store) UntoldKeyCompromises(ctx context.Context, tenantID string, since time.Time, after *KeyCompromisePosition, limit int) ([]KeyCompromisedCertificate, error) {
	var revokedAt *time.Time
	var certificate *string
	if after != nil {
		revokedAt, certificate = &after.RevokedAt, &after.CertificateID
	}
	var out []KeyCompromisedCertificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT c.id::text, c.owner_id::text, c.subject, coalesce(c.serial, ''), coalesce(c.deployment_location, ''), c.revoked_at,
			       coalesce((SELECT n.serial FROM certificates n WHERE n.tenant_id = $1 AND n.replaces_id = c.id
			                  ORDER BY n.created_at DESC LIMIT 1), '')
			  FROM certificates c
			 WHERE c.tenant_id = $1 AND c.status = 'revoked' AND c.revocation_reason = 'keyCompromise'
			   AND c.revoked_at >= $2 AND c.owner_id IS NOT NULL
			   AND c.id::text NOT IN (SELECT split_part(o.idempotency_key, ':', 2) FROM outbox o
			        WHERE o.tenant_id = $1 AND o.idempotency_key LIKE $3)
			   AND ($5::timestamptz IS NULL OR (c.revoked_at, c.id) > ($5::timestamptz, $6::uuid))
			 ORDER BY c.revoked_at, c.id LIMIT $4`, tenantID, since, KeyCompromiseNoticePrefix+"%", limit, revokedAt, certificate)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (KeyCompromisedCertificate, error) {
			var c KeyCompromisedCertificate
			err := row.Scan(&c.ID, &c.OwnerID, &c.Subject, &c.Serial, &c.Location, &c.RevokedAt, &c.ReplacementSerial)
			return c, err
		})
		return err
	})
	return out, err
}

// RevokedSuccessorOfRetiredTx reports whether a certificate that a recovery was
// confirmed with has since been revoked while the original is in service
// nowhere. Such a revocation says nothing about the original's warning.
func (s *Store) RevokedSuccessorOfRetiredTx(ctx context.Context, tx pgx.Tx, tenantID, originalID string, successorIDs []string) (bool, error) {
	original := Certificate{ID: originalID, TenantID: tenantID}
	if err := tx.QueryRow(ctx, `SELECT status FROM certificates WHERE tenant_id = $1 AND id = $2`,
		tenantID, originalID).Scan(&original.Status); err != nil {
		return false, err
	}
	if ends, err := s.CertificateEndsInServiceTx(ctx, tx, original); err != nil || ends {
		return false, err
	}
	var revoked bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM certificates
		 WHERE tenant_id = $1 AND id::text = ANY($2) AND status = 'revoked')`, tenantID, successorIDs).Scan(&revoked)
	return revoked, err
}
