// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// SingleOperatorPolicy is a tenant's single-operator setting: whether the only
// operator of the tenant may approve their own requests.
type SingleOperatorPolicy struct {
	TenantID string
	Enabled  bool
	SetBy    string
	SetAt    time.Time
}

// ApplySingleOperatorSetTx projects tenant.single_operator.set. The latest
// setting stands.
func (s *Store) ApplySingleOperatorSetTx(ctx context.Context, tx pgx.Tx, p SingleOperatorPolicy) error {
	if p.TenantID == "" {
		return errors.New("store: a single-operator setting needs a tenant")
	}
	_, err := tx.Exec(ctx, `INSERT INTO tenant_single_operator (tenant_id, enabled, set_by, set_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (tenant_id) DO UPDATE SET enabled = EXCLUDED.enabled,
		  set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at`,
		p.TenantID, p.Enabled, p.SetBy, p.SetAt.UTC())
	return err
}

// SingleOperatorPolicyFor reads the tenant's single-operator setting;
// found=false means the tenant never made one, which reads as off.
func (s *Store) SingleOperatorPolicyFor(ctx context.Context, tenantID string) (SingleOperatorPolicy, bool, error) {
	var out SingleOperatorPolicy
	found := false
	err := s.tenantQueryRow(ctx, tenantID, `SELECT tenant_id::text, enabled, set_by, set_at
			FROM tenant_single_operator WHERE tenant_id = $1`, []any{tenantID}, func(row pgx.Row) error {
		err := row.Scan(&out.TenantID, &out.Enabled, &out.SetBy, &out.SetAt)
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
