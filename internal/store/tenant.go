// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrTenantRegistrationConflict means a tenant UUID already names a different
// live registration. Registration is create-or-exact-replay; changing a live
// tenant requires a separate event, and reusing the UUID requires completed
// offboarding first.
var ErrTenantRegistrationConflict = errors.New("store: tenant UUID already has a different live registration")

// Tenant is the tenant read model (the Tenant entity).
type Tenant struct {
	TenantID  string
	Name      string
	CreatedAt time.Time
	EventSeq  uint64
	// Managed and ProviderTenantID (A92): the tenant was provisioned through
	// the managed offering by that Provider tenant. The licensed tenant band
	// counts these rows.
	Managed          bool
	ProviderTenantID string
}

// UpsertTenant inserts one tenant registration or accepts its exact replay. It is
// a legacy direct projection helper, so it takes the same exclusive lifecycle
// xact fence as live event registration before touching the row.
func (s *Store) UpsertTenant(ctx context.Context, t Tenant) error {
	if t.TenantID == "" {
		return fmt.Errorf("store: tenant registration requires a tenant id")
	}
	return s.WithTenantRegistrationFence(ctx, t.TenantID, func(tx pgx.Tx) error {
		return s.UpsertTenantTx(ctx, tx, t)
	})
}

// ListTenants returns all tenants ordered by id. It is a system operation.
func (s *Store) ListTenants(ctx context.Context) ([]Tenant, error) {
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — cross-tenant by design: enumerates the tenant registry (no tenant predicate); runs on the pool, not under RLS (AN-1 exemption).
		"SELECT tenant_id::text, name, created_at, event_seq, managed_offering, coalesce(provider_tenant_id::text, '') FROM tenants ORDER BY tenant_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Tenant
	for rows.Next() {
		var (
			t   Tenant
			seq int64
		)
		if err := rows.Scan(&t.TenantID, &t.Name, &t.CreatedAt, &seq, &t.Managed, &t.ProviderTenantID); err != nil {
			return nil, err
		}
		t.EventSeq = uint64(seq) // #nosec G115 -- event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190)
		out = append(out, t)
	}
	return out, rows.Err()
}

// TenantCountUpToTwo answers the issuer's single- versus multi-tenant trust
// boundary without loading tenant names or an unbounded tenant list. A return
// value of two means at least two tenants exist.
func (s *Store) TenantCountUpToTwo(ctx context.Context) (int, error) {
	var count int
	//trstctl:system-query — this cross-tenant system read tells the issuer whether its CA spans tenants before admitting a CSR; LIMIT 2 returns only a count, never tenant_id or tenant data.
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM (SELECT tenant_id FROM tenants LIMIT 2) AS sample`).Scan(&count)
	return count, err
}

// GetTenant returns a tenant in its own tenant context (RLS-enforced). It exists
// to show tenant-scoped reads filter on tenant_id under RLS.
func (s *Store) GetTenant(ctx context.Context, tenantID string) (Tenant, error) {
	var (
		t   Tenant
		seq int64
	)
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			"SELECT tenant_id::text, name, created_at, event_seq, managed_offering, coalesce(provider_tenant_id::text, '') FROM tenants WHERE tenant_id = $1",
			tenantID).Scan(&t.TenantID, &t.Name, &t.CreatedAt, &seq, &t.Managed, &t.ProviderTenantID)
	})
	t.EventSeq = uint64(seq) // #nosec G115 -- event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190)
	return t, err
}

// CountManagedTenants counts each live customer once across core managed
// registrations and the Provider customer registry. Core-only deployments have
// no Provider registry, so the same query falls back to core registrations.
func (s *Store) CountManagedTenants(ctx context.Context) (int, error) {
	var n int
	var providerRegistry bool
	//trstctl:system-query — this cross-tenant system metadata read checks only whether the deployment-wide Provider registry exists; it returns no tenant_id or tenant row.
	if err := s.pool.QueryRow(ctx, "SELECT to_regclass('provider_tenants') IS NOT NULL").Scan(&providerRegistry); err != nil {
		return 0, err
	}
	if !providerRegistry {
		//trstctl:system-query — this cross-tenant system read counts managed registrations across tenant_id values for the deployment-wide license; it returns only the count.
		err := s.pool.QueryRow(ctx, "SELECT count(*) FROM tenants WHERE managed_offering").Scan(&n)
		return n, err
	}
	//trstctl:system-query — this cross-tenant system read counts licensed tenant_id values across both registries; UNION removes duplicates and only the count is returned.
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM (
		SELECT tenant_id FROM tenants WHERE managed_offering
		UNION
		SELECT tenant_id FROM provider_tenants
		 WHERE status IN ('active','suspended','offboarding','offboard_failed')
	) AS licensed_customers`).Scan(&n)
	return n, err
}
