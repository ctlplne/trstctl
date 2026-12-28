// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// DelegatedCredential is one agent credential that agent delegation issued and
// that has not ended.
type DelegatedCredential struct {
	CredentialID, AgentID string
	DER                   []byte
	NotBefore, NotAfter   time.Time
	Revoked               bool
}

// ListLiveDelegatedCredentials returns the tenant's delegated credentials that
// end after now, at most limit of them. The tables belong to agent delegation:
// a database that never ran its migrations has none.
func (s *Store) ListLiveDelegatedCredentials(ctx context.Context, tenantID string, now time.Time, limit int) ([]DelegatedCredential, error) {
	var out []DelegatedCredential
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var present bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass('agent_issuances') IS NOT NULL`).Scan(&present); err != nil || !present {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT i.credential_id, i.subject_id, i.credential_der, i.not_before, i.not_after,
			       EXISTS (SELECT 1 FROM agent_revocation_jobs j
			                WHERE j.tenant_id = $1 AND j.credential_id = i.credential_id)
			  FROM agent_issuances i
			 WHERE i.tenant_id = $1 AND i.not_after > $2
			 ORDER BY i.credential_id LIMIT $3`, tenantID, now.Unix(), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c DelegatedCredential
			var notBefore, notAfter int64
			if err := rows.Scan(&c.CredentialID, &c.AgentID, &c.DER, &notBefore, &notAfter, &c.Revoked); err != nil {
				return err
			}
			c.NotBefore, c.NotAfter = time.Unix(notBefore, 0).UTC(), time.Unix(notAfter, 0).UTC()
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}
