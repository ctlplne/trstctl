// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/privacy"
)

// SCIMIdentity preserves provisioning identifiers separately from the authenticated
// principal. SubjectAttribute is an explicit trusted deployment mapping, never
// inferred from an email address or an arbitrary externalId.
type SCIMIdentity struct {
	UserName         string `json:"user_name"`
	ExternalID       string `json:"external_id,omitempty"`
	SubjectAttribute string `json:"subject_attribute"`
}

// TenantMember is a governed principal record for one tenant. It is a read model
// projected from tenant.member.* events, not a side table handlers mutate
// directly.
type TenantMember struct {
	SCIM           *SCIMIdentity
	TenantID       string
	Subject        string
	DisplayName    string
	Email          string
	Roles          []string
	Source         string
	Status         string
	CreatedAt      time.Time
	UpdatedAt      time.Time
	OffboardedAt   *time.Time
	OffboardedBy   string
	OffboardReason string
	EventSequence  uint64
	// NameBySelf says that the member made this change of the record themselves.
	NameBySelf bool
}

// ShouldApplyTenantMemberEventTx locks the member projection and rejects an
// older duplicate source event before it can revoke a newer rehire's tokens.
func (s *Store) ShouldApplyTenantMemberEventTx(ctx context.Context, tx pgx.Tx, tenantID, subject string, sequence uint64) (bool, error) {
	if sequence > 1<<63-1 {
		return false, fmt.Errorf("store: invalid tenant member event sequence")
	}
	want, err := strconv.ParseInt(strconv.FormatUint(sequence, 10), 10, 64)
	if err != nil {
		return false, err
	}
	if err := lockTenantMemberProjection(ctx, tx, tenantID, subject); err != nil {
		return false, err
	}
	var last *int64
	err = tx.QueryRow(ctx, `SELECT max(last_event_sequence) FROM tenant_members
		WHERE tenant_id = $1 AND (subject = $2 OR subject_ref = $3)`,
		tenantID, subject, privacy.SubjectRef(tenantID, subject)).Scan(&last)
	if err != nil {
		return false, err
	}
	if last == nil {
		return true, nil
	}
	if *last < 0 {
		return false, fmt.Errorf("store: negative tenant member source sequence")
	}
	if sequence == 0 {
		return *last == 0, nil
	} // In-memory legacy test events only.
	return *last < want, nil
}

// ApplyTenantMemberUpsertedTx projects a tenant.member.upserted event.
func (s *Store) ApplyTenantMemberUpsertedTx(ctx context.Context, tx pgx.Tx, m TenantMember) error {
	if err := lockTenantMemberProjection(ctx, tx, m.TenantID, m.Subject); err != nil {
		return err
	}
	if m.EventSequence > 0 {
		// A fresh, post-erasure rehire replaces the old pseudonymous
		// authority tombstone under the full subject reference. Old browser
		// sessions were revoked by erasure and cannot inherit the new grant.
		if _, err := tx.Exec(ctx, `DELETE FROM tenant_members
			WHERE tenant_id = $1 AND subject_ref = $2 AND subject <> $3
			  AND status = 'offboarded' AND last_event_sequence < $4::bigint`,
			m.TenantID, privacy.SubjectRef(m.TenantID, m.Subject), m.Subject, strconv.FormatUint(m.EventSequence, 10)); err != nil {
			return err
		}
	}
	roles := m.Roles
	if roles == nil {
		roles = []string{}
	}
	_, err := tx.Exec(ctx,
		`INSERT INTO tenant_members
		        (tenant_id, subject, subject_ref, display_name, email, roles, source, status, created_at, updated_at, scim_identity, last_event_sequence, name_by_self)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $9, $10, $11::bigint, $12)
		 ON CONFLICT (tenant_id, subject) DO UPDATE
		    SET subject_ref = EXCLUDED.subject_ref,
		        -- Whoever last changed the name or the address wrote it.
		        name_by_self = CASE WHEN tenant_members.display_name = EXCLUDED.display_name AND tenant_members.email = EXCLUDED.email
		          THEN tenant_members.name_by_self ELSE EXCLUDED.name_by_self END,
		        display_name = EXCLUDED.display_name,
		        email = EXCLUDED.email,
		        roles = EXCLUDED.roles,
		        source = EXCLUDED.source,
		        scim_identity = COALESCE(EXCLUDED.scim_identity, tenant_members.scim_identity),
		        status = 'active',
		        updated_at = EXCLUDED.updated_at,
		        offboarded_at = NULL,
		        offboarded_by = '',
		        offboard_reason = '',
		        last_event_sequence = EXCLUDED.last_event_sequence
		  WHERE tenant_members.last_event_sequence < EXCLUDED.last_event_sequence
		     OR (tenant_members.last_event_sequence = 0 AND EXCLUDED.last_event_sequence = 0)`,
		m.TenantID, m.Subject, privacy.SubjectRef(m.TenantID, m.Subject), m.DisplayName, m.Email, roles, m.Source, m.CreatedAt, m.UpdatedAt, m.SCIM, strconv.FormatUint(m.EventSequence, 10), m.NameBySelf)
	return err
}

// ApplyTenantMemberOffboardedTx projects a tenant.member.offboarded event. If
// the subject was never explicitly onboarded, it creates a tombstone so the audit
// and console still show that access for the subject was retired. A tombstone
// carrying a SCIM binding remains SCIM-owned for explicit later activation.
func (s *Store) ApplyTenantMemberOffboardedTx(ctx context.Context, tx pgx.Tx, m TenantMember) error {
	if err := lockTenantMemberProjection(ctx, tx, m.TenantID, m.Subject); err != nil {
		return err
	}
	_, err := tx.Exec(ctx,
		`INSERT INTO tenant_members
		        (tenant_id, subject, subject_ref, display_name, email, roles, source, status,
		         created_at, updated_at, offboarded_at, offboarded_by, offboard_reason, scim_identity, last_event_sequence)
	 VALUES ($1, $2, $3, '', '', '{}', CASE WHEN $7::jsonb IS NULL THEN 'offboard' ELSE 'scim' END,
	         'offboarded', $4, $4, $4, $5, $6, $7, $8::bigint)
		 ON CONFLICT (tenant_id, subject) DO UPDATE
		    SET subject_ref = EXCLUDED.subject_ref,
		        status = 'offboarded',
		        login_source = NULL,
		        scim_identity = COALESCE(EXCLUDED.scim_identity, tenant_members.scim_identity),
		        updated_at = EXCLUDED.updated_at,
		        offboarded_at = COALESCE(tenant_members.offboarded_at, EXCLUDED.offboarded_at),
		        offboarded_by = CASE WHEN tenant_members.offboarded_by = '' THEN EXCLUDED.offboarded_by ELSE tenant_members.offboarded_by END,
		        offboard_reason = CASE WHEN tenant_members.offboard_reason = '' THEN EXCLUDED.offboard_reason ELSE tenant_members.offboard_reason END,
		        last_event_sequence = EXCLUDED.last_event_sequence
		  WHERE tenant_members.last_event_sequence < EXCLUDED.last_event_sequence
		     OR (tenant_members.last_event_sequence = 0 AND EXCLUDED.last_event_sequence = 0)`,
		m.TenantID, m.Subject, privacy.SubjectRef(m.TenantID, m.Subject), m.UpdatedAt, m.OffboardedBy, m.OffboardReason, m.SCIM, strconv.FormatUint(m.EventSequence, 10))
	if err != nil || m.EventSequence == 0 {
		return err
	}
	// Retire keys that predate this event even when a newer membership has already projected.
	return s.RevokeLocalPasskeysTx(ctx, tx, m.TenantID, privacy.SubjectRef(m.TenantID, m.Subject), m.EventSequence)
}

// ValidMemberLoginSource reports a browser login source a member record can
// be bound to (auth.LoginSource's range).
func ValidMemberLoginSource(source string) bool {
	switch source {
	case "oidc", "saml", "ldap", "windows", "local":
		return true
	}
	return false
}

// BindTenantMemberLoginSourceTx binds an active member record to the browser
// login source of a sign-in (C0065). It binds an unbound record, or moves a
// record from previous when the caller established that previous is no longer
// an enabled login method. Any other state is left as it is.
func (s *Store) BindTenantMemberLoginSourceTx(ctx context.Context, tx pgx.Tx, tenantID, subject, source, previous string) error {
	if !ValidMemberLoginSource(source) || (previous != "" && !ValidMemberLoginSource(previous)) {
		return fmt.Errorf("store: invalid member login source")
	}
	if err := lockTenantMemberProjection(ctx, tx, tenantID, subject); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE tenant_members SET login_source = $3
		 WHERE tenant_id = $1 AND subject = $2 AND status = 'active'
		   AND (login_source IS NULL OR login_source = NULLIF($4, ''))`,
		tenantID, subject, source, previous)
	return err
}

// GetTenantMember loads a member in the tenant context.
func (s *Store) GetTenantMember(ctx context.Context, tenantID, subject string) (TenantMember, error) {
	var m TenantMember
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT tenant_id::text, subject, display_name, email, roles, source, status,
			        created_at, updated_at, offboarded_at, offboarded_by, offboard_reason, scim_identity
			   FROM tenant_members WHERE tenant_id = $1 AND subject = $2`,
			tenantID, subject).Scan(&m.TenantID, &m.Subject, &m.DisplayName, &m.Email, &m.Roles, &m.Source, &m.Status, &m.CreatedAt, &m.UpdatedAt, &m.OffboardedAt, &m.OffboardedBy, &m.OffboardReason, &m.SCIM)
	})
	return m, err
}

// TenantMemberSubjectSpelling returns the recorded member subject that equals
// subject when letter case is ignored, and whether one exists. A directory
// account name is case-insensitive while a member's subject is matched byte
// for byte, so a sign-in path whose directory may hand over any spelling
// resolves to the recorded one. With several recorded spellings an offboarded
// one wins, so the offboard still refuses the account; then the exact
// spelling; then the first in subject order.
func (s *Store) TenantMemberSubjectSpelling(ctx context.Context, tenantID, subject string) (string, bool, error) {
	var recorded string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT subject FROM tenant_members
			  WHERE tenant_id = $1 AND lower(subject) = lower($2)
			  ORDER BY (status = 'offboarded') DESC, (subject = $2) DESC, subject
			  LIMIT 1`, tenantID, subject).Scan(&recorded)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return recorded, true, nil
}

// ListTenantMembersPage returns tenant members in subject order.
func (s *Store) ListTenantMembersPage(ctx context.Context, tenantID, afterSubject string, includeOffboarded bool, limit int) ([]TenantMember, error) {
	var out []TenantMember
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT tenant_id::text, subject, display_name, email, roles, source, status,
			        created_at, updated_at, offboarded_at, offboarded_by, offboard_reason, scim_identity
			   FROM tenant_members
			  WHERE tenant_id = $1
			    AND subject > $2
			    AND ($3 OR status <> 'offboarded')
			  ORDER BY subject LIMIT $4`,
			tenantID, afterSubject, includeOffboarded, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m TenantMember
			if err := rows.Scan(&m.TenantID, &m.Subject, &m.DisplayName, &m.Email, &m.Roles, &m.Source, &m.Status, &m.CreatedAt, &m.UpdatedAt, &m.OffboardedAt, &m.OffboardedBy, &m.OffboardReason, &m.SCIM); err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

// ListTenantMembersByRole returns active tenant members carrying role. SCIM group
// membership maps onto this roles array, so the query stays tenant-filtered and
// bounded while the event log remains the source of truth for writes.
func (s *Store) ListTenantMembersByRole(ctx context.Context, tenantID, role string) ([]TenantMember, error) {
	var out []TenantMember
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT tenant_id::text, subject, display_name, email, roles, source, status,
			        created_at, updated_at, offboarded_at, offboarded_by, offboard_reason, scim_identity
			   FROM tenant_members
			  WHERE tenant_id = $1
			    AND status <> 'offboarded'
			    AND $2 = ANY(roles)
			  ORDER BY subject LIMIT 10000`,
			tenantID, role)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m TenantMember
			if err := rows.Scan(&m.TenantID, &m.Subject, &m.DisplayName, &m.Email, &m.Roles, &m.Source, &m.Status, &m.CreatedAt, &m.UpdatedAt, &m.OffboardedAt, &m.OffboardedBy, &m.OffboardReason, &m.SCIM); err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

// SCIMDeletedReason is the offboarding reason of a person whom the directory deleted,
// rather than deactivated. Their user name is free for another person: someone who is
// hired again can come back from the directory with a new login subject.
const SCIMDeletedReason = "scim delete"

// TenantMemberSCIMUserNameExists checks a provisioning alias before its event is
// appended. SCIM writers hold the cross-replica projection lock across this check
// and append; a database constraint independently protects the projection.
func (s *Store) TenantMemberSCIMUserNameExists(ctx context.Context, tenantID, userName, exceptSubject string) (bool, error) {
	var exists bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tenant_members WHERE tenant_id = $1 AND subject <> $3 AND scim_identity IS NOT NULL AND offboard_reason <> '`+SCIMDeletedReason+`' AND lower(scim_identity->>'user_name') = lower($2))`, tenantID, userName, exceptSubject).Scan(&exists)
	})
	return exists, err
}

// Inline application and the durable event tail can project the same principal
// concurrently. Serialize their INSERTs on the primary-key identity so the SCIM
// username index cannot reject an identical speculative insert. Distinct
// principals still use the unique alias constraint to reject real collisions.
func lockTenantMemberProjection(ctx context.Context, tx pgx.Tx, tenantID, subject string) error {
	// The two-int lock form has a distinct PostgreSQL key space from the
	// single-bigint fences. Hash both identity parts through the crypto boundary.
	key := crypto.SHA256Sum([]byte("tenant-member-projection\x1f" + tenantID + "\x1f" + subject))
	class := int32(key[0])<<24 | int32(key[1])<<16 | int32(key[2])<<8 | int32(key[3])
	object := int32(key[4])<<24 | int32(key[5])<<16 | int32(key[6])<<8 | int32(key[7])
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1::int, $2::int)`, class, object)
	if err != nil {
		return fmt.Errorf("store: lock tenant member projection: %w", err)
	}
	return nil
}

// TenantMemberDirectoryOwnedTx reports whether the member carries a SCIM
// identity, which marks it as provisioned by the directory (A73).
func (s *Store) TenantMemberDirectoryOwnedTx(ctx context.Context, tx pgx.Tx, tenantID, subject string) (bool, error) {
	var owned bool
	err := tx.QueryRow(ctx,
		`SELECT scim_identity IS NOT NULL FROM tenant_members WHERE tenant_id = $1 AND subject = $2`,
		tenantID, subject).Scan(&owned)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return owned, err
}

// RecentlyOffboardedMember names one offboarded member of one tenant.
type RecentlyOffboardedMember struct {
	TenantID     string
	Subject      string
	OffboardedBy string
}

// ListRecentlyOffboardedMembers returns members offboarded since the cut,
// newest first. The offboarding sweep reads it before any request tenant
// exists and finishes ending what a stopped offboarding left open.
func (s *Store) ListRecentlyOffboardedMembers(ctx context.Context, since time.Time, limit int) ([]RecentlyOffboardedMember, error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — cross-tenant by design: the offboarding sweep has no request tenant; it returns only tenant and subject, and every follow-up read and event is tenant-scoped.
		`SELECT tenant_id::text, subject, offboarded_by
		   FROM tenant_members
		  WHERE status = 'offboarded' AND offboarded_at >= $1
		  ORDER BY offboarded_at DESC, tenant_id, subject
		  LIMIT $2`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RecentlyOffboardedMember
	for rows.Next() {
		var m RecentlyOffboardedMember
		if err := rows.Scan(&m.TenantID, &m.Subject, &m.OffboardedBy); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
