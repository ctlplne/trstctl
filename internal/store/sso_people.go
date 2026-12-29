// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
)

// SSOPerson is a person who signed in through an identity provider or a
// directory, as of the last completed sign-in.
type SSOPerson struct {
	Subject         string
	DisplayName     string
	Email           string
	Method          string
	Roles           []string
	RolesFrom       string
	FirstSignedInAt time.Time
	LastSignedInAt  time.Time
	HasOpenSession  bool
	AccessRemoved   bool
}

// ApplySSOSignInTx records one completed sign-in. An older event never
// replaces a newer one.
func (s *Store) ApplySSOSignInTx(ctx context.Context, tx pgx.Tx, tenantID, subjectRef, subject, displayName, email, method string, roles []string, rolesFrom string, at time.Time, sequence uint64) error {
	if roles == nil {
		roles = []string{}
	}
	_, err := tx.Exec(ctx, `INSERT INTO sso_people
		(tenant_id, subject, subject_ref, display_name, email, method, roles, roles_from,
		 first_signed_in_at, last_signed_in_at, last_event_sequence, admin_since)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9, $10,
		  CASE WHEN $7::text[] && $11::text[] OR EXISTS (SELECT 1 FROM tenant_custom_roles r
		         WHERE r.tenant_id = $1 AND r.deleted_at IS NULL AND r.name = ANY ($7::text[])
		           AND r.permissions && ARRAY['*', 'access:write'])
		       THEN $9::timestamptz END)
		ON CONFLICT (tenant_id, subject) DO UPDATE SET
		  display_name = EXCLUDED.display_name, email = EXCLUDED.email, method = EXCLUDED.method,
		  roles = EXCLUDED.roles, roles_from = EXCLUDED.roles_from,
		  first_signed_in_at = LEAST(sso_people.first_signed_in_at, EXCLUDED.first_signed_in_at),
		  last_signed_in_at = EXCLUDED.last_signed_in_at, last_event_sequence = EXCLUDED.last_event_sequence,
		  admin_since = COALESCE(sso_people.admin_since, EXCLUDED.admin_since)
		WHERE sso_people.last_event_sequence < EXCLUDED.last_event_sequence`,
		tenantID, subject, subjectRef, displayName, email, method, roles, rolesFrom, at, int64(sequence), // #nosec G115 -- an event sequence fits a bigint
		administratorRoles())
	return err
}

// ListSSOPeople returns people most recently signed in first. afterAt and
// afterSubject continue a previous page; a zero afterAt starts at the top.
func (s *Store) ListSSOPeople(ctx context.Context, tenantID string, afterAt time.Time, afterSubject string, limit int) ([]SSOPerson, error) {
	var out []SSOPerson
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT p.subject, p.display_name, p.email, p.method, p.roles, p.roles_from,
			p.first_signed_in_at, p.last_signed_in_at,
			EXISTS (SELECT 1 FROM browser_sessions b WHERE b.tenant_id = p.tenant_id AND b.subject_hash = p.subject_ref
			        AND b.revoked_at IS NULL AND b.expires_at > statement_timestamp()),
			EXISTS (SELECT 1 FROM tenant_members m WHERE m.tenant_id = p.tenant_id AND m.subject = p.subject
			        AND m.status = 'offboarded')
			FROM sso_people p
			WHERE p.tenant_id = $1
			  AND ($2::timestamptz IS NULL OR (p.last_signed_in_at, p.subject) < ($2, $3))
			ORDER BY p.last_signed_in_at DESC, p.subject DESC LIMIT $4`,
			tenantID, nullTime(afterAt), afterSubject, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p SSOPerson
			if err := rows.Scan(&p.Subject, &p.DisplayName, &p.Email, &p.Method, &p.Roles, &p.RolesFrom,
				&p.FirstSignedInAt, &p.LastSignedInAt, &p.HasOpenSession, &p.AccessRemoved); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

func nullTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// SSOPersonKnown reports whether the person has a recorded sign-in.
func (s *Store) SSOPersonKnown(ctx context.Context, tenantID, subject string) (bool, error) {
	var known bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sso_people WHERE tenant_id = $1 AND subject = $2)`,
			tenantID, subject).Scan(&known)
	})
	return known, err
}

// SSOSignInRoles returns the roles of the person's last sign-in through an identity
// provider, and none for a person who never signed in that way.
func (s *Store) SSOSignInRoles(ctx context.Context, tenantID, subject string) ([]string, error) {
	var roles []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		roles, err = s.SSOSignInRolesTx(ctx, tx, tenantID, subject)
		return err
	})
	return roles, err
}

// SSOSignInRolesTx is SSOSignInRoles inside a tenant transaction.
func (s *Store) SSOSignInRolesTx(ctx context.Context, tx pgx.Tx, tenantID, subject string) ([]string, error) {
	var roles []string
	err := tx.QueryRow(ctx, `SELECT roles FROM sso_people WHERE tenant_id = $1 AND subject = $2`, tenantID, subject).Scan(&roles)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return roles, err
}

// administratorRoles names the built-in roles that manage who gets into a tenant.
func administratorRoles() []string {
	var out []string
	for name, role := range authz.BuiltinRoles() {
		if role.Allows(authz.AccessWrite) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// SubjectNames returns "name <address>" for each of these subjects that has a known name, in
// one query, cleaned and bounded. What the sign-in brought wins over the member record. A
// name that the member entered themselves says so. An erased person has neither row any more.
func (s *Store) SubjectNames(ctx context.Context, tenantID string, subjects []string) (map[string]string, error) {
	out := map[string]string{}
	err := s.tenantQuery(ctx, tenantID, `SELECT DISTINCT ON (subject) subject, display_name, email, by_self FROM (
		  SELECT subject, display_name, email, false AS by_self, 0 AS source FROM sso_people WHERE tenant_id = $1 AND subject = ANY($2)
		  UNION ALL
		  SELECT subject, display_name, email, coalesce(name_by_self, false), 1 FROM tenant_members WHERE tenant_id = $1 AND subject = ANY($2)
		) known
		WHERE display_name NOT IN ('', subject) OR email NOT IN ('', subject)
		ORDER BY subject, source`, []any{tenantID, subjects}, func(rows pgx.Rows) error {
		for rows.Next() {
			var subject, name, email string
			var bySelf bool
			if err := rows.Scan(&subject, &name, &email, &bySelf); err != nil {
				return err
			}
			if name == subject {
				name = ""
			}
			name, email = cleanName(name, personNameLimit), cleanName(email, personAddressLimit)
			switch {
			case name != "" && email != "" && name != email:
				name += " <" + email + ">"
			case name == "":
				name = email
			}
			if name != "" && bySelf {
				name += NameSetBySelf
			}
			if name != "" {
				out[subject] = name
			}
		}
		return rows.Err()
	})
	return out, err
}
