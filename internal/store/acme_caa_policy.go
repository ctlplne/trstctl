// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// M0084 (owner decision 2026-12-05): the tenant's CAA issuer. When a tenant
// names one, its ACME server checks live CAA records for every order before
// finalizing, whichever challenge validated it. Unset means no tenant-wide
// check.

// ACMECAAPolicy is a tenant's CAA issuer setting.
type ACMECAAPolicy struct {
	TenantID string
	// IssuerDomain is the CA identifier CAA records must name, for example
	// "ca.example.com". Empty means the tenant-wide check is off.
	IssuerDomain string
	SetBy        string
	SetAt        time.Time
}

// ApplyACMECAAPolicySetTx projects tenant.acme_caa_policy.set. The latest
// setting stands.
func (s *Store) ApplyACMECAAPolicySetTx(ctx context.Context, tx pgx.Tx, p ACMECAAPolicy) error {
	if p.TenantID == "" {
		return errors.New("store: an ACME CAA policy needs a tenant")
	}
	_, err := tx.Exec(ctx, `INSERT INTO tenant_acme_caa_policy (tenant_id, issuer_domain, set_by, set_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (tenant_id) DO UPDATE SET issuer_domain = EXCLUDED.issuer_domain,
		  set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at`,
		p.TenantID, p.IssuerDomain, p.SetBy, p.SetAt.UTC())
	return err
}

// ACMECAAPolicyFor reads the tenant's CAA issuer setting; found=false means
// the tenant never set one.
func (s *Store) ACMECAAPolicyFor(ctx context.Context, tenantID string) (ACMECAAPolicy, bool, error) {
	var out ACMECAAPolicy
	found := false
	err := s.tenantQueryRow(ctx, tenantID, `SELECT tenant_id::text, issuer_domain, set_by, set_at
			FROM tenant_acme_caa_policy WHERE tenant_id = $1`, []any{tenantID}, func(row pgx.Row) error {
		err := row.Scan(&out.TenantID, &out.IssuerDomain, &out.SetBy, &out.SetAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		return nil
	})
	return out, found, err
}
