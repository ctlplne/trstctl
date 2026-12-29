// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	corestore "trstctl.com/trstctl/internal/store"
)

// providerAuthorityTenant is the RLS partition for Provider-global operator
// identities. It is not a customer tenant and is never accepted from HTTP.
const providerAuthorityTenant = corestore.ZeroUUID

// OperatorIdentity is the durable IdP/SCIM lifecycle of one Provider operator.
// A cryptographically valid OIDC token or SAML session is still refused when
// this row is inactive: identity proof says who presented the credential;
// lifecycle authority says whether that person still works here.
type OperatorIdentity struct {
	ID              string       `json:"id"`
	ExternalID      string       `json:"external_id"`
	UserName        string       `json:"user_name"`
	Email           string       `json:"email,omitempty"`
	DisplayName     string       `json:"display_name,omitempty"`
	Role            OperatorRole `json:"role"`
	Active          bool         `json:"active"`
	Source          string       `json:"source"`
	CreatedAt       time.Time    `json:"created_at"`
	UpdatedAt       time.Time    `json:"updated_at"`
	DeprovisionedAt time.Time    `json:"deprovisioned_at,omitzero"`
	// RevisionEventID is projected from the immutable authority event. It is
	// local read-model metadata, never caller-provided event payload.
	RevisionEventID string `json:"-"`
}

// DelegationRecord is the inventory form of one exact authority row. Revoked
// rows remain readable; only the active projection is used for authorization.
type DelegationRecord struct {
	GrantEventID string    `json:"grant_event_id"`
	OperatorID   string    `json:"operator_id"`
	CustomerID   string    `json:"customer_id"`
	Operation    Operation `json:"operation"`
	Source       string    `json:"source"`
	GrantedBy    string    `json:"granted_by,omitempty"`
	GrantedAt    time.Time `json:"granted_at"`
	ExpiresAt    time.Time `json:"expires_at,omitzero"`
	LastUsedAt   time.Time `json:"last_used_at,omitzero"`
	RevokedAt    time.Time `json:"revoked_at,omitzero"`
	RevokedBy    string    `json:"revoked_by,omitempty"`
}

// OperatorAccess is the Provider-console row: lifecycle plus every current and
// historical per-customer grant.
type OperatorAccess struct {
	Identity    OperatorIdentity   `json:"identity"`
	Delegations []DelegationRecord `json:"delegations"`
}

// OperatorDirectory is the request-time lifecycle gate shared by OIDC and
// SAML. Federation subjects bind only to SCIM externalId; administrative
// references may use aliases only when the reference names exactly one row.
type OperatorDirectory interface {
	ResolveOperator(context.Context, string) (OperatorIdentity, error)
	ResolveOperatorByExternalID(context.Context, string) (OperatorIdentity, error)
}

var ErrOperatorIdentityAmbiguous = errors.New("provider: operator reference matches multiple identities")

// OperatorAccessStore adds the admin inventory to the lifecycle lookup.
type OperatorAccessStore interface {
	OperatorDirectory
	ListOperatorAccess(context.Context) ([]OperatorAccess, error)
}

// PGAccessStore reads the event-projected Provider authority views.
type PGAccessStore struct{ store *corestore.Store }

func NewPGAccessStore(store *corestore.Store) *PGAccessStore {
	if store == nil {
		return nil
	}
	return &PGAccessStore{store: store}
}

func (p *PGAccessStore) ResolveOperator(ctx context.Context, subject string) (OperatorIdentity, error) {
	return p.resolveOperator(ctx, subject, false)
}

func (p *PGAccessStore) ResolveOperatorByExternalID(ctx context.Context, subject string) (OperatorIdentity, error) {
	return p.resolveOperator(ctx, subject, true)
}

// HoldsDelegations reports whether the operator identifier holds a customer delegation that has
// not been revoked.
func (p *PGAccessStore) HoldsDelegations(ctx context.Context, operatorID string) (bool, error) {
	if p == nil || p.store == nil {
		return false, nil
	}
	held := false
	//trstctl:system-query — Provider-global authority is read before a customer tenant is selected: cross-tenant by design, over the Provider's own grant table.
	err := p.store.SystemPool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM provider_operator_delegations
		WHERE operator_id = $1 AND revoked_at IS NULL)`, operatorID).Scan(&held)
	return held, err
}

func (p *PGAccessStore) resolveOperator(ctx context.Context, subject string, externalOnly bool) (OperatorIdentity, error) {
	if p == nil || p.store == nil || strings.TrimSpace(subject) == "" {
		return OperatorIdentity{}, ErrNotFound
	}
	subject = strings.TrimSpace(subject)
	//trstctl:system-query — Provider-global authority is read before a customer tenant is selected; the fixed tenant_id is still explicit and the table is FORCE RLS.
	rows, err := p.store.SystemPool().Query(ctx, `SELECT id, external_id, user_name, email, display_name,
		role, active, source, created_at, updated_at, deprovisioned_at, revision_event_id
		FROM provider_operators
		WHERE tenant_id = $1 AND (id = $2 OR external_id = $2 OR user_name = $2)
		LIMIT 2`, providerAuthorityTenant, subject)
	if err != nil {
		return OperatorIdentity{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return OperatorIdentity{}, err
		}
		return OperatorIdentity{}, ErrNotFound
	}
	identity, err := scanOperatorIdentity(rows)
	if err != nil {
		return OperatorIdentity{}, err
	}
	if rows.Next() {
		return OperatorIdentity{}, ErrOperatorIdentityAmbiguous
	}
	if err := rows.Err(); err != nil {
		return OperatorIdentity{}, err
	}
	if externalOnly && identity.ExternalID != subject {
		return OperatorIdentity{}, ErrNotFound
	}
	return identity, nil
}

func (p *PGAccessStore) ListOperatorAccess(ctx context.Context) ([]OperatorAccess, error) {
	if p == nil || p.store == nil {
		return nil, errors.New("provider: operator access store is not configured")
	}
	//trstctl:system-query — Provider admins list the fixed Provider authority partition, never a caller-selected customer tenant.
	rows, err := p.store.SystemPool().Query(ctx, `SELECT id, external_id, user_name, email, display_name,
		role, active, source, created_at, updated_at, deprovisioned_at, revision_event_id
		FROM provider_operators WHERE tenant_id = $1 ORDER BY user_name, id`, providerAuthorityTenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byID := map[string]*OperatorAccess{}
	var order []string
	for rows.Next() {
		identity, scanErr := scanOperatorIdentity(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		access := &OperatorAccess{Identity: identity, Delegations: []DelegationRecord{}}
		byID[identity.ID] = access
		order = append(order, identity.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	//trstctl:system-query — operator-visible event-projected episodes retain prior revoked grants after the same tuple is regranted.
	grantRows, err := p.store.SystemPool().Query(ctx, `SELECT grant_event_id, operator_id, customer_tenant_id, operation,
		source, granted_by, granted_at, expires_at, last_used_at, revoked_at, revoked_by
		FROM provider_operator_grant_episodes WHERE tenant_id = $1
		ORDER BY operator_id, customer_tenant_id, operation, granted_at, grant_event_id`, providerAuthorityTenant)
	if err != nil {
		return nil, err
	}
	defer grantRows.Close()
	for grantRows.Next() {
		delegation, scanErr := scanDelegationRecord(grantRows)
		if scanErr != nil {
			return nil, scanErr
		}
		if access := byID[delegation.OperatorID]; access != nil {
			access.Delegations = append(access.Delegations, delegation)
		}
	}
	if err := grantRows.Err(); err != nil {
		return nil, err
	}
	out := make([]OperatorAccess, 0, len(order))
	for _, id := range order {
		out = append(out, *byID[id])
	}
	return out, nil
}

func scanOperatorIdentity(row pgx.Row) (OperatorIdentity, error) {
	var identity OperatorIdentity
	var role string
	var deprovisionedAt *time.Time
	if err := row.Scan(&identity.ID, &identity.ExternalID, &identity.UserName, &identity.Email,
		&identity.DisplayName, &role, &identity.Active, &identity.Source, &identity.CreatedAt,
		&identity.UpdatedAt, &deprovisionedAt, &identity.RevisionEventID); err != nil {
		return OperatorIdentity{}, err
	}
	identity.Role = OperatorRole(role)
	if deprovisionedAt != nil {
		identity.DeprovisionedAt = deprovisionedAt.UTC()
	}
	return identity, nil
}

func scanDelegationRecord(row pgx.Row) (DelegationRecord, error) {
	var delegation DelegationRecord
	var expiresAt, lastUsedAt, revokedAt *time.Time
	if err := row.Scan(&delegation.GrantEventID, &delegation.OperatorID, &delegation.CustomerID, &delegation.Operation,
		&delegation.Source, &delegation.GrantedBy, &delegation.GrantedAt, &expiresAt,
		&lastUsedAt, &revokedAt, &delegation.RevokedBy); err != nil {
		return DelegationRecord{}, err
	}
	if expiresAt != nil {
		delegation.ExpiresAt = expiresAt.UTC()
	}
	if lastUsedAt != nil {
		delegation.LastUsedAt = lastUsedAt.UTC()
	}
	if revokedAt != nil {
		delegation.RevokedAt = revokedAt.UTC()
	}
	return delegation, nil
}

func validOperatorRole(role OperatorRole) bool {
	return role == OperatorAdmin || role == OperatorOperator
}

func lesserRole(a, b OperatorRole) OperatorRole {
	if !validOperatorRole(a) || !validOperatorRole(b) {
		return ""
	}
	if a == OperatorOperator || b == OperatorOperator {
		return OperatorOperator
	}
	return OperatorAdmin
}

func normalizeOperations(operations []Operation) ([]Operation, error) {
	known := map[Operation]bool{}
	for _, operation := range Operations {
		known[operation] = true
	}
	seen := map[Operation]bool{}
	out := make([]Operation, 0, len(operations))
	for _, operation := range operations {
		operation = Operation(strings.TrimSpace(string(operation)))
		if !known[operation] {
			return nil, operatorInput(errors.New("provider: delegation contains an unknown operation"))
		}
		if !seen[operation] {
			seen[operation] = true
			out = append(out, operation)
		}
	}
	if len(out) == 0 {
		return nil, operatorInput(errors.New("provider: at least one delegation operation is required"))
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// ListRoles reads the projected custom Provider roles (A90).
func (p *PGAccessStore) ListRoles(ctx context.Context) ([]ProviderRole, error) {
	if p == nil || p.store == nil {
		return nil, errors.New("provider: operator access store is not configured")
	}
	//trstctl:system-query — Provider-global role catalog is read before a customer tenant is selected; the fixed tenant_id is explicit and the table is FORCE RLS.
	rows, err := p.store.SystemPool().Query(ctx, `SELECT name, description, permissions, created_by, created_at, updated_at
		FROM provider_roles WHERE tenant_id = $1 ORDER BY name`, providerAuthorityTenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProviderRole{}
	for rows.Next() {
		var role ProviderRole
		var perms []string
		if err := rows.Scan(&role.Name, &role.Description, &perms, &role.CreatedBy, &role.CreatedAt, &role.UpdatedAt); err != nil {
			return nil, err
		}
		for _, p := range perms {
			role.Permissions = append(role.Permissions, Permission(p))
		}
		out = append(out, role)
	}
	return out, rows.Err()
}
