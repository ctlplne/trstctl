// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// MarkCertificateTakenBackTx records when a certificate came back from its CA.
func (s *Store) MarkCertificateTakenBackTx(ctx context.Context, tx pgx.Tx, tenantID, fingerprint string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE certificates SET taken_back_at = $3 WHERE tenant_id = $1 AND fingerprint = $2`,
		tenantID, fingerprint, at.UTC())
	return err
}

// ManagingIdentity is an identity whose certificate carries one of a list of names.
type ManagingIdentity struct {
	ID      string
	Name    string
	OwnerID string
}

// ManagingIdentities lists the certificate identities that still manage one of the names. A
// revoked, retired or handed-over identity manages nothing.
func (s *Store) ManagingIdentities(ctx context.Context, tenantID string, names []string) ([]ManagingIdentity, error) {
	var out []ManagingIdentity
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, name, coalesce(owner_id::text, '') FROM identities
			WHERE tenant_id = $1 AND kind IN ('x509_certificate', 'x509') AND lower(name) = ANY($2)
			  AND status NOT IN ('revoked', 'retired', 'handed_over') ORDER BY created_at, id LIMIT 20`, tenantID, names)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ManagingIdentity])
		return err
	})
	return out, err
}
