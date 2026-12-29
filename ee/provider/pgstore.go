// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	corestore "trstctl.com/trstctl/internal/store"
)

// Durable provider-plane registry (epic L3).
//
// The provider Store defaulted to MemStore, so a provider's customer list — the
// registry they run their business from — was lost on every deploy. This is the
// durable implementation, backed by the provider_tenants and
// provider_breakglass_grants tables (migration 0134).
//
// Reads and writes of the registry are CROSS-TENANT by nature — a provider
// lists all their customers — so they run through the store's system pool, the
// same RLS-bypassing path the core tenant registry uses. The one exception is
// DirectTenantSnapshot, which reads ONE customer's certificate inventory under
// THAT customer's RLS context (WithTenant), because a per-customer count is a
// per-tenant read and must be confined like any other.

// PGStore is the durable provider Store.
type PGStore struct {
	store *corestore.Store
	// agentHeartbeat is the control plane's agent interval (see CustomerCondition).
	agentHeartbeat time.Duration
}

// NewPGStore returns a durable provider registry over the core store.
func NewPGStore(s *corestore.Store) *PGStore {
	if s == nil {
		return nil
	}
	return &PGStore{store: s}
}

// RequireCustomerWorkQuiescent preserves remote claim evidence independently
// of the Provider edition. Call only while holding the customer service barrier.
func (p *PGStore) RequireCustomerWorkQuiescent(ctx context.Context, tenantID string) error {
	return p.store.RequireTenantAgentWorkQuiescent(ctx, tenantID)
}

func (p *PGStore) TenantOffboardPending(ctx context.Context, tenantID string) (bool, error) {
	return p.store.TenantOffboardPending(ctx, tenantID)
}

var _ Store = (*PGStore)(nil)

// WithLifecycleMutation serializes rare Provider status commands with each
// other and boot catch-up across replicas. The existing dedicated lock
// pool keeps waiting commands from consuming projection/query connections.
// The caller rechecks authority and current status while holding the fence,
// then appends and projects the event before releasing it.
func (p *PGStore) WithLifecycleMutation(ctx context.Context, fn func(context.Context) error) error {
	return withAuthorityFence(ctx, p.store, fn)
}

func (p *PGStore) WithCustomerServiceBarrier(ctx context.Context, tenantID string, fn func(context.Context) error) error {
	return p.store.WithTenantServiceBarrier(ctx, tenantID, fn)
}

func (p *PGStore) CountBillableTenants(ctx context.Context) (int, error) {
	return p.store.CountManagedTenants(ctx)
}

func (p *PGStore) ListTenants(ctx context.Context) ([]Tenant, error) {
	rows, err := p.store.SystemPool().Query(ctx,
		`SELECT t.tenant_id::text, t.slug, t.name,
		   CASE WHEN EXISTS (SELECT 1 FROM provider_suspend_commands AS c
		     WHERE c.tenant_id=t.tenant_id AND c.status='pending')
		     THEN 'suspension_pending' ELSE t.status END,
		   t.created_at, t.updated_at
		   FROM provider_tenants AS t ORDER BY t.slug`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Tenant
	for rows.Next() {
		t, err := scanProviderTenant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *PGStore) Tenant(ctx context.Context, id string) (Tenant, error) {
	row := p.store.SystemPool().QueryRow(ctx,
		`SELECT tenant_id::text, slug, name, status, created_at, updated_at
		   FROM provider_tenants WHERE tenant_id = $1`, id)
	t, err := scanProviderTenant(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Tenant{}, ErrNotFound
	}
	return t, err
}

// DirectTenantSnapshot reads ONE customer's certificate posture under that
// customer's RLS context — a per-tenant read, confined like any other. Health
// is derived from the tenant's registry status and its active-certificate
// count: a suspended tenant is degraded, an active tenant with certificates is
// healthy, and an active tenant with none is "no certificates" rather than
// silently healthy.
func (p *PGStore) DirectTenantSnapshot(ctx context.Context, tenantID string) (TenantSnapshot, error) {
	tenant, err := p.Tenant(ctx, tenantID)
	if err != nil {
		return TenantSnapshot{}, err
	}
	var active int
	var registration *int64
	var pendingSuspend bool
	if err := p.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT (SELECT event_seq FROM tenants WHERE tenant_id = $1),
			        (SELECT count(*) FROM certificates WHERE tenant_id = $1 AND status = 'active'),
			        EXISTS (SELECT 1 FROM provider_suspend_commands
			                WHERE tenant_id = $1 AND status = 'pending')`,
			tenantID).Scan(&registration, &active, &pendingSuspend)
	}); err != nil {
		return TenantSnapshot{}, err
	}
	// Read access and inventory in one RLS-confined statement, so a concurrent
	// registration or erase cannot combine two different database snapshots.
	// A malformed registration is unavailable, not a request to bootstrap over it.
	if registration != nil && *registration <= 0 {
		return TenantSnapshot{}, errors.New("provider: customer registration has no event sequence")
	}
	configured := registration != nil
	health := "healthy"
	switch {
	case pendingSuspend:
		health = "suspension_pending"
	case tenant.Status == TenantSuspended:
		health = "suspended"
	case tenant.Status == TenantOffboarding:
		health = "offboarding"
	case tenant.Status == TenantOffboardFailed:
		health = "offboard_failed"
	case tenant.Status == TenantOffboarded:
		health = "offboarded"
	case !configured:
		health = "setup_required"
	case active == 0:
		health = "no_certificates"
	}
	if health == "healthy" || health == "no_certificates" {
		condition, err := p.CustomerCondition(ctx, tenantID, time.Now().UTC())
		if err != nil {
			return TenantSnapshot{}, err
		}
		if condition.Severity() > 0 {
			health = "attention"
		}
	}
	return TenantSnapshot{TenantID: tenantID, Health: health, ActiveCertificates: active, WorkspaceInitialized: &configured}, nil
}

// TenantSnapshot is the break-glass telemetry reader twin. It deliberately
// shares the same tenant-confined implementation as the normal direct view.
func (p *PGStore) TenantSnapshot(ctx context.Context, tenantID string) (TenantSnapshot, error) {
	return p.DirectTenantSnapshot(ctx, tenantID)
}

func (p *PGStore) BreakGlassGrant(ctx context.Context, id string) (BreakGlassGrant, error) {
	row := p.store.SystemPool().QueryRow(ctx, breakGlassSelect+` WHERE id = $1`, id)
	g, err := scanBreakGlassGrant(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return BreakGlassGrant{}, ErrNotFound
	}
	return g, err
}

// ListBreakGlassGrants never performs a cross-customer registry scan. The
// cursor lookup is also bound to tenant_id, so another customer's grant ID
// cannot reveal its timestamp or shift this customer's page.
func (p *PGStore) ListBreakGlassGrants(ctx context.Context, tenantID string, limit int, before string) ([]BreakGlassGrant, error) {
	var cursorAt time.Time
	if before != "" {
		if err := p.store.SystemPool().QueryRow(ctx,
			`SELECT requested_at FROM provider_breakglass_grants WHERE tenant_id = $1 AND id = $2`, tenantID, before).Scan(&cursorAt); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, ErrNotFound
			}
			return nil, err
		}
	}
	var rows pgx.Rows
	var err error
	if before != "" {
		rows, err = p.store.SystemPool().Query(ctx,
			breakGlassSelect+` WHERE tenant_id = $1 AND (requested_at, id) < ($2, $3)
			ORDER BY requested_at DESC, id DESC LIMIT $4`, tenantID, cursorAt, before, limit)
	} else {
		rows, err = p.store.SystemPool().Query(ctx,
			breakGlassSelect+` WHERE tenant_id = $1 ORDER BY requested_at DESC, id DESC LIMIT $2`, tenantID, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]BreakGlassGrant, 0, limit)
	for rows.Next() {
		grant, err := scanBreakGlassGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, grant)
	}
	return out, rows.Err()
}

const breakGlassSelect = `SELECT id, tenant_id::text, operator_id, operator_email, reason,
	requested_at, expires_at, consented_at, consented_by, denied_at, denied_by, revoked_at, use_count,
	consented_at_2, COALESCE(consented_by_2, ''), consented_by_email, consented_by_2_email,
	tenant_consent_required, tenant_consent_approvals
	FROM provider_breakglass_grants`

func scanProviderTenant(row pgx.Row) (Tenant, error) {
	var t Tenant
	var status string
	if err := row.Scan(&t.ID, &t.Slug, &t.Name, &status, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return Tenant{}, err
	}
	t.Status = TenantStatus(status)
	return t, nil
}

func scanBreakGlassGrant(row pgx.Row) (BreakGlassGrant, error) {
	var g BreakGlassGrant
	var consentedAt, deniedAt, revokedAt, secondConsentedAt *time.Time
	if err := row.Scan(&g.ID, &g.TenantID, &g.OperatorID, &g.OperatorEmail, &g.Reason,
		&g.RequestedAt, &g.ExpiresAt, &consentedAt, &g.ConsentedBy, &deniedAt, &g.DeniedBy,
		&revokedAt, &g.UseCount, &secondConsentedAt, &g.SecondConsentedBy, &g.ConsentedByEmail, &g.SecondConsentedByEmail,
		&g.PolicyConsentRequired, &g.PolicyConsentApprovals); err != nil {
		return BreakGlassGrant{}, err
	}
	if consentedAt != nil {
		g.ConsentedAt = *consentedAt
	}
	if secondConsentedAt != nil {
		g.SecondConsentedAt = *secondConsentedAt
	}
	if deniedAt != nil {
		g.DeniedAt = *deniedAt
	}
	if revokedAt != nil {
		g.RevokedAt = *revokedAt
	}
	return g, nil
}

// TenantConsentPolicy implements TenantConsentReader (A95) over the customer's
// own read model, under the customer's RLS.
func (p *PGStore) TenantConsentPolicy(ctx context.Context, tenantID string) (TenantConsentPolicy, error) {
	policy, found, err := p.store.ProviderAccessPolicyFor(ctx, tenantID)
	if err != nil || !found {
		return TenantConsentPolicy{}, err
	}
	return TenantConsentPolicy{RequireTenantConsent: policy.RequireTenantConsent, Approvals: policy.Approvals}, nil
}

// TenantConsentDecisions implements TenantConsentReader (A95).
func (p *PGStore) TenantConsentDecisions(ctx context.Context, tenantID, grantID string) ([]TenantConsentDecision, error) {
	consents, err := p.store.ProviderAccessConsentsFor(ctx, tenantID, grantID)
	if err != nil {
		return nil, err
	}
	out := make([]TenantConsentDecision, 0, len(consents))
	for _, c := range consents {
		out = append(out, TenantConsentDecision{Subject: c.Subject, Approve: c.Approve, Reason: c.Reason, DecidedAt: c.DecidedAt})
	}
	return out, nil
}

// TenantProviderPermissions implements TenantPermissionReader over the
// customer's own read model, under the customer's RLS. The core resolves the
// tenant's defaults once, so the provider and the tenant API cannot disagree.
func (p *PGStore) TenantProviderPermissions(ctx context.Context, tenantID string) (map[string]string, error) {
	modes, _, err := p.store.EffectiveProviderPermissions(ctx, tenantID)
	return modes, err
}
