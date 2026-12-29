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
	// WorkRoles are the roles a provider's staff may work with under their own names; none
	// until the tenant names one. A nil slice in a change keeps the tenant's earlier choice.
	WorkRoles []string
	// MaxHostTokenHours is the longest a token made on the deployment host for this tenant may
	// live once its own people hold it; 0 is the default. A nil change keeps the earlier choice.
	MaxHostTokenHours *int
	// Work lists the newest work sessions of the provider's staff.
	Work []ProviderWork
}

// DefaultHostTokenHours is the longest a token of the deployment host lives in a tenant its own
// people hold, unless they allow longer.
const DefaultHostTokenHours = 24

// maxProviderWorkKept bounds the sessions the read model keeps; the history keeps them all.
const maxProviderWorkKept = 100

// ProviderWork is one limited time in which a provider's operator works in a tenant.
type ProviderWork struct {
	ID         string     `json:"id"`
	OperatorID string     `json:"operator_id"`
	Operator   string     `json:"operator"`
	Role       string     `json:"role"`
	Reason     string     `json:"reason"`
	OpenedAt   time.Time  `json:"opened_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	EndedAt    *time.Time `json:"ended_at,omitempty"`
	EndedBy    string     `json:"ended_by,omitempty"`
	// Made is what was changed or made in the session, newest last.
	Made []ProviderWorkAction `json:"made,omitempty"`
}

// ProviderWorkAction is one change made in a work session.
type ProviderWorkAction struct {
	At     time.Time `json:"at"`
	Action string    `json:"action"`
	Path   string    `json:"path"`
}

// maxProviderWorkActionsKept bounds the changes the read model keeps for one session; the
// history keeps them all.
const maxProviderWorkActionsKept = 50

// Open reports whether the session still admits its operator at now.
func (w ProviderWork) Open(now time.Time) bool { return w.EndedAt == nil && now.Before(w.ExpiresAt) }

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
	var roles any
	if p.WorkRoles != nil {
		encoded, err := json.Marshal(p.WorkRoles)
		if err != nil {
			return err
		}
		roles = string(encoded)
	}
	_, err = tx.Exec(ctx, `INSERT INTO tenant_provider_permissions (tenant_id, operations, set_by, set_at, set_by_tenant, work_roles, max_host_token_hours)
		VALUES ($1, $2::jsonb, $3, $4, $5, COALESCE($6::jsonb, '[]'::jsonb), COALESCE($7::integer, 0))
		ON CONFLICT (tenant_id) DO UPDATE SET
		  operations = tenant_provider_permissions.operations || EXCLUDED.operations,
		  work_roles = COALESCE($6::jsonb, tenant_provider_permissions.work_roles),
		  max_host_token_hours = COALESCE($7::integer, tenant_provider_permissions.max_host_token_hours),
		  set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at,
		  set_by_tenant = tenant_provider_permissions.set_by_tenant IS TRUE OR EXCLUDED.set_by_tenant`,
		p.TenantID, string(raw), p.SetBy, p.SetAt.UTC(), !p.ByHost, roles, p.MaxHostTokenHours)
	return err
}

// ApplyProviderWorkOpenedTx projects tenant.provider_work.opened. A session needs a role the
// tenant allowed, so the tenant's row exists; replaying the event adds it once.
func (s *Store) ApplyProviderWorkOpenedTx(ctx context.Context, tx pgx.Tx, tenantID string, w ProviderWork) error {
	raw, err := json.Marshal(w)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE tenant_provider_permissions SET work = (
			SELECT COALESCE(jsonb_agg(entry ORDER BY n), '[]'::jsonb) FROM (
				SELECT entry, n FROM jsonb_array_elements(work || jsonb_build_array($3::jsonb)) WITH ORDINALITY AS t(entry, n)
				WHERE entry->>'id' <> $2 OR n > jsonb_array_length(work)
				ORDER BY n DESC LIMIT $4) newest)
		WHERE tenant_id = $1`, tenantID, w.ID, string(raw), maxProviderWorkKept)
	return err
}

// ApplyProviderWorkEndedTx projects tenant.provider_work.ended. The first end of a session stands.
func (s *Store) ApplyProviderWorkEndedTx(ctx context.Context, tx pgx.Tx, tenantID, id, by string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE tenant_provider_permissions SET work = (
			SELECT COALESCE(jsonb_agg(CASE WHEN entry->>'id' = $2 AND entry->>'ended_at' IS NULL
				THEN entry || jsonb_build_object('ended_at', $3::timestamptz, 'ended_by', $4::text) ELSE entry END ORDER BY n), '[]'::jsonb)
			FROM jsonb_array_elements(work) WITH ORDINALITY AS t(entry, n))
		WHERE tenant_id = $1`, tenantID, id, at.UTC(), by)
	return err
}

// ProviderPermissionsFor reads the tenant's own choices; found=false means it
// never made one.
func (s *Store) ProviderPermissionsFor(ctx context.Context, tenantID string) (ProviderPermissions, bool, error) {
	var out ProviderPermissions
	found := false
	err := s.tenantQueryRow(ctx, tenantID, `SELECT tenant_id::text, operations, set_by, set_at, work_roles, max_host_token_hours, work
			FROM tenant_provider_permissions WHERE tenant_id = $1`, []any{tenantID}, func(row pgx.Row) error {
		var raw, roles, work []byte
		var hours int
		err := row.Scan(&out.TenantID, &raw, &out.SetBy, &out.SetAt, &roles, &hours, &work)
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
		if err := json.Unmarshal(roles, &out.WorkRoles); err != nil {
			return err
		}
		if err := json.Unmarshal(work, &out.Work); err != nil {
			return err
		}
		out.MaxHostTokenHours = &hours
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

// ApplyProviderWorkActionTx projects tenant.provider_work.action onto its session and into the
// list of every change. sequence is the event's position, which orders the list.
func (s *Store) ApplyProviderWorkActionTx(ctx context.Context, tx pgx.Tx, tenantID, id string, sequence uint64, action ProviderWorkAction) error {
	if _, err := tx.Exec(ctx, `INSERT INTO tenant_provider_work_changes (tenant_id, work_id, sequence, at, action, path)
		VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (tenant_id, work_id, sequence) DO NOTHING`,
		tenantID, id, int64(sequence), action.At.UTC(), action.Action, action.Path); err != nil { // #nosec G115 -- a log sequence fits a bigint (CWE-190)
		return err
	}
	raw, err := json.Marshal(action)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE tenant_provider_permissions SET work = (
			SELECT COALESCE(jsonb_agg(CASE WHEN entry->>'id' = $2
				AND jsonb_array_length(COALESCE(entry->'made', '[]'::jsonb)) < $4
				AND NOT COALESCE(entry->'made', '[]'::jsonb) @> jsonb_build_array($3::jsonb)
				THEN jsonb_set(entry, '{made}', COALESCE(entry->'made', '[]'::jsonb) || jsonb_build_array($3::jsonb))
				ELSE entry END ORDER BY n), '[]'::jsonb)
			FROM jsonb_array_elements(work) WITH ORDINALITY AS t(entry, n))
		WHERE tenant_id = $1`, tenantID, id, string(raw), maxProviderWorkActionsKept)
	return err
}

// ProviderWorkChange is one change of a work session with its place in the list.
type ProviderWorkChange struct {
	Sequence uint64
	ProviderWorkAction
}

// ListProviderWorkChanges reads the changes of one work session that follow the given place,
// oldest first.
func (s *Store) ListProviderWorkChanges(ctx context.Context, tenantID, workID string, after uint64, limit int) ([]ProviderWorkChange, error) {
	out := []ProviderWorkChange{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT sequence, at, action, path FROM tenant_provider_work_changes
			WHERE tenant_id = $1 AND work_id = $2 AND sequence > $3 ORDER BY sequence LIMIT $4`,
			tenantID, workID, int64(after), limit) // #nosec G115 -- a log sequence fits a bigint (CWE-190)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var change ProviderWorkChange
			var sequence int64
			if err := rows.Scan(&sequence, &change.At, &change.Action, &change.Path); err != nil {
				return err
			}
			change.Sequence = uint64(sequence) // #nosec G115 -- written from an unsigned sequence (CWE-190)
			out = append(out, change)
		}
		return rows.Err()
	})
	return out, err
}
