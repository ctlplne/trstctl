// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// The classes of provider action a tenant can allow or refuse.
const (
	ProviderClassRead      = "read"
	ProviderClassConfigure = "configure"
	ProviderClassBrand     = "brand"
	ProviderClassExport    = "export"
	ProviderClassEnroll    = "enroll"
	ProviderClassSuspend   = "suspend"
	ProviderClassOffboard  = "offboard"
	ProviderClassRelease   = "release"
)

// The two modes of a class.
const (
	ProviderModeAllow  = "allow"
	ProviderModeRefuse = "refuse"
)

// ProviderPermissionClasses lists every class, in display order.
var ProviderPermissionClasses = []string{
	ProviderClassRead, ProviderClassConfigure, ProviderClassBrand, ProviderClassExport,
	ProviderClassEnroll, ProviderClassSuspend, ProviderClassOffboard, ProviderClassRelease,
}

// claimedProviderDefaults is each class's value for a claimed tenant that has
// made no explicit choice for it.
var claimedProviderDefaults = map[string]string{
	ProviderClassRead:      ProviderModeAllow,
	ProviderClassConfigure: ProviderModeAllow,
	ProviderClassBrand:     ProviderModeAllow,
	ProviderClassSuspend:   ProviderModeAllow,
	ProviderClassExport:    ProviderModeRefuse,
	ProviderClassEnroll:    ProviderModeRefuse,
	ProviderClassOffboard:  ProviderModeRefuse,
	ProviderClassRelease:   ProviderModeRefuse,
}

// ValidProviderPermissionClass reports whether class is one of the eight.
func ValidProviderPermissionClass(class string) bool {
	_, ok := claimedProviderDefaults[class]
	return ok
}

// ValidProviderPermissionMode reports whether mode is allow or refuse.
func ValidProviderPermissionMode(mode string) bool {
	return mode == ProviderModeAllow || mode == ProviderModeRefuse
}

// ProviderPermissions is a tenant's own provider permissions: only the classes
// the tenant has set.
type ProviderPermissions struct {
	TenantID   string
	Operations map[string]string
	SetBy      string
	SetAt      time.Time
	// ByHost marks a change made with a token of the deployment host. It does
	// not count as the tenant's own people taking the tenant.
	ByHost bool
}

// ApplyProviderPermissionsSetTx projects tenant.provider_permissions.set. A
// set merges into the tenant's earlier choices: a class the event does not
// name keeps its value.
func (s *Store) ApplyProviderPermissionsSetTx(ctx context.Context, tx pgx.Tx, p ProviderPermissions) error {
	if p.TenantID == "" {
		return errors.New("store: provider permissions need a tenant")
	}
	for class, mode := range p.Operations {
		if !ValidProviderPermissionClass(class) || !ValidProviderPermissionMode(mode) {
			return errors.New("store: provider permissions name an unknown class or mode")
		}
	}
	raw, err := json.Marshal(p.Operations)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO tenant_provider_permissions (tenant_id, operations, set_by, set_at, set_by_tenant)
		VALUES ($1, $2::jsonb, $3, $4, $5)
		ON CONFLICT (tenant_id) DO UPDATE SET
		  operations = tenant_provider_permissions.operations || EXCLUDED.operations,
		  set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at,
		  set_by_tenant = tenant_provider_permissions.set_by_tenant IS TRUE OR EXCLUDED.set_by_tenant`,
		p.TenantID, string(raw), p.SetBy, p.SetAt.UTC(), !p.ByHost)
	return err
}

// ProviderPermissionsFor reads the tenant's own choices; found=false means it
// never made one.
func (s *Store) ProviderPermissionsFor(ctx context.Context, tenantID string) (ProviderPermissions, bool, error) {
	var out ProviderPermissions
	found := false
	err := s.tenantQueryRow(ctx, tenantID, `SELECT tenant_id::text, operations, set_by, set_at
			FROM tenant_provider_permissions WHERE tenant_id = $1`, []any{tenantID}, func(row pgx.Row) error {
		var raw []byte
		err := row.Scan(&out.TenantID, &raw, &out.SetBy, &out.SetAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out.Operations = map[string]string{}
		if err := json.Unmarshal(raw, &out.Operations); err != nil {
			return err
		}
		found = true
		return nil
	})
	return out, found, err
}

// tenantClaimed reports whether the tenant's own people hold it: it has a
// member who has not been offboarded, somebody has signed in with an
// administrative right by any way of signing in, or somebody has set what a
// provider may do.
func (s *Store) tenantClaimed(ctx context.Context, tenantID string) (bool, error) {
	claimed := false
	err := s.tenantQueryRow(ctx, tenantID, `SELECT EXISTS (SELECT 1 FROM tenant_members
				WHERE tenant_id = $1 AND status <> 'offboarded')
			OR EXISTS (SELECT 1 FROM sso_people WHERE tenant_id = $1 AND admin_since IS NOT NULL)
			OR EXISTS (SELECT 1 FROM tenant_provider_permissions WHERE tenant_id = $1 AND set_by_tenant IS NOT FALSE)`,
		[]any{tenantID}, func(row pgx.Row) error { return row.Scan(&claimed) })
	return claimed, err
}

// TenantClaimed reports whether the tenant's own people hold it (see
// tenantClaimed). It is the line between a tenant a provider is still setting up
// and one its own people now hold: the provider-permission defaults, the
// host-token limits and the trust switches all turn on it.
func (s *Store) TenantClaimed(ctx context.Context, tenantID string) (bool, error) {
	return s.tenantClaimed(ctx, tenantID)
}

// ProviderCustomer reports whether a provider keeps this tenant as one of its
// customers.
func (s *Store) ProviderCustomer(ctx context.Context, tenantID string) (bool, error) {
	customer := false
	err := s.tenantQueryRow(ctx, tenantID, `SELECT EXISTS (SELECT 1 FROM provider_tenants WHERE tenant_id = $1)`,
		[]any{tenantID}, func(row pgx.Row) error { return row.Scan(&customer) })
	return customer, err
}

// EffectiveProviderPermissions resolves every class to allow or refuse. An
// unclaimed tenant (its own people have not taken it yet) allows everything so the provider
// can set it up; a claimed tenant takes its explicit value for a class, else
// the class default. It is the one resolution used by the tenant API and the
// provider-side reader.
func (s *Store) EffectiveProviderPermissions(ctx context.Context, tenantID string) (map[string]string, bool, error) {
	claimed, err := s.tenantClaimed(ctx, tenantID)
	if err != nil {
		return nil, false, err
	}
	own, _, err := s.ProviderPermissionsFor(ctx, tenantID)
	if err != nil {
		return nil, false, err
	}
	return ResolveProviderPermissions(claimed, own.Operations), claimed, nil
}

// ResolveProviderPermissions is the pure half of EffectiveProviderPermissions.
// An explicit value wins whether or not the tenant is claimed.
func ResolveProviderPermissions(claimed bool, explicit map[string]string) map[string]string {
	out := make(map[string]string, len(ProviderPermissionClasses))
	for _, class := range ProviderPermissionClasses {
		mode := ProviderModeAllow
		if claimed {
			mode = claimedProviderDefaults[class]
		}
		if v, ok := explicit[class]; ok && ValidProviderPermissionMode(v) {
			mode = v
		}
		out[class] = mode
	}
	return out
}
