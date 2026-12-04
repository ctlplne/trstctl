// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// BrowserSession is the pseudonymous operational record shared by browser-auth
// replicas. SessionHash and SubjectHash are one-way SHA-256 digests; raw session
// IDs, names, email addresses, and role claims are never stored in this table.
type BrowserSession struct {
	TenantID              string
	SessionHash           string
	SubjectHash           string
	ExpiresAt             time.Time
	CreatedAt             time.Time
	LastSeenAt            time.Time
	RevokedAt             *time.Time
	AuthMethod            string
	OIDCProviderHash      string
	OIDCGlobalSubjectHash string
	OIDCSIDHash           string
	OIDCIDTokenIat        int64
	// SAMLSessionIndexHash is the tenant-scoped digest of the SAML SessionIndex
	// the session was signed in under (M0042); empty when there is none.
	SAMLSessionIndexHash string
}

// CreateBrowserSession records a newly issued session and removes already-expired
// rows for the same tenant. Both statements execute under the tenant's RLS scope.
func (s *Store) CreateBrowserSession(ctx context.Context, session BrowserSession) error {
	if session.TenantID == oidcAuthPartition {
		return ErrOIDCAuthPartitionTenant
	}
	if session.AuthMethod == "" {
		session.AuthMethod = "other"
	}
	return s.WithTenant(ctx, session.TenantID, func(tx pgx.Tx) error {
		if session.AuthMethod == "oidc" {
			if err := s.prepareOIDCBrowserCreateTx(ctx, tx, session); err != nil {
				return err
			}
		}
		if err := lockUpsertArbiterTx(ctx, tx, "tenant_member_offboard_commands", session.TenantID, session.SubjectHash); err != nil {
			return err
		}
		var denied bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
		 SELECT 1 FROM tenant_member_offboard_commands AS c
		 LEFT JOIN tenant_members AS m ON m.tenant_id = c.tenant_id AND m.subject_ref = c.subject_ref
		 WHERE c.tenant_id = $1 AND c.subject_ref = $2
			   AND (c.status = 'pending' OR m.status IS DISTINCT FROM 'active'))
			 OR EXISTS (SELECT 1 FROM tenant_members AS m
		            WHERE m.tenant_id = $1 AND m.subject_ref = $2 AND m.status = 'offboarded')
			 OR EXISTS (SELECT 1 FROM privacy_subject_erasure_preparations AS p
		            WHERE p.tenant_id = $1 AND p.subject_ref = $2)`,
			session.TenantID, session.SubjectHash).Scan(&denied); err != nil {
			return err
		}
		if denied {
			return ErrTenantMemberOffboarded
		}
		if _, err := tx.Exec(ctx,
			`DELETE FROM browser_sessions WHERE tenant_id = $1 AND expires_at <= $2`,
			session.TenantID, session.CreatedAt); err != nil {
			return err
		}
		_, err := tx.Exec(ctx,
			`INSERT INTO browser_sessions
			        (tenant_id, session_hash, subject_hash, expires_at, created_at, last_seen_at, revoked_at,
			         auth_method, oidc_provider_hash, oidc_sid_hash, oidc_id_token_iat, oidc_locator_generation, saml_session_index_hash)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''), NULLIF($10, ''), NULLIF($11, 0),
			         CASE WHEN $8 = 'oidc' THEN 1 ELSE 0 END, $12)`,
			session.TenantID, session.SessionHash, session.SubjectHash, session.ExpiresAt,
			session.CreatedAt, session.LastSeenAt, session.RevokedAt, session.AuthMethod,
			session.OIDCProviderHash, session.OIDCSIDHash, session.OIDCIDTokenIat, session.SAMLSessionIndexHash)
		if err != nil {
			return err
		}
		if session.AuthMethod == "oidc" {
			return insertOIDCBrowserLocatorTx(ctx, tx, session)
		}
		return nil
	})
}

// GetBrowserSession returns one exact tenant-scoped session record.
func (s *Store) GetBrowserSession(ctx context.Context, tenantID, sessionHash string) (BrowserSession, error) {
	var session BrowserSession
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT tenant_id::text, session_hash, subject_hash, expires_at, created_at, last_seen_at, revoked_at, auth_method
			   FROM browser_sessions
			  WHERE tenant_id = $1 AND session_hash = $2
			    AND (auth_method <> 'oidc' OR oidc_locator_generation = 1)`,
			tenantID, sessionHash).Scan(
			&session.TenantID, &session.SessionHash, &session.SubjectHash, &session.ExpiresAt,
			&session.CreatedAt, &session.LastSeenAt, &session.RevokedAt, &session.AuthMethod)
	})
	if err == nil && session.AuthMethod == "legacy" {
		return BrowserSession{}, pgx.ErrNoRows
	}
	return session, err
}

// RevokeBrowserOIDCSessions restricts IdP logout to the exact provider and
// verified subject/sid intersection. A SAML or LDAP cookie with the same
// subject is never a target. Both digest predicates are tenant-scoped.
func (s *Store) RevokeBrowserOIDCSessions(ctx context.Context, tenantID, providerHash, subjectHash, sidHash string, revokedAt time.Time) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE browser_sessions
		    SET revoked_at = coalesce(revoked_at, $5)
		  WHERE tenant_id = $1 AND auth_method = 'oidc' AND oidc_provider_hash = $2
		    AND ($3 = '' OR subject_hash = $3)
		    AND ($4 = '' OR oidc_sid_hash = $4)
		    AND revoked_at IS NULL`, tenantID, providerHash, subjectHash, sidHash, revokedAt)
		return err
	})
}

// TouchBrowserSession advances the idle-time authority for one exact session.
func (s *Store) TouchBrowserSession(ctx context.Context, tenantID, sessionHash string, seenAt time.Time) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`UPDATE browser_sessions
			    SET last_seen_at = $3
			  WHERE tenant_id = $1 AND session_hash = $2`,
			tenantID, sessionHash, seenAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// RevokeBrowserSession invalidates one session and remains idempotent for an
// already-revoked row. Missing rows are reported so callers can distinguish them.
func (s *Store) RevokeBrowserSession(ctx context.Context, tenantID, sessionHash string, revokedAt time.Time) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`UPDATE browser_sessions
			    SET revoked_at = coalesce(revoked_at, $3)
			  WHERE tenant_id = $1 AND session_hash = $2`,
			tenantID, sessionHash, revokedAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// RevokeBrowserSessionsBySubject invalidates every live session for one
// pseudonymous subject inside one tenant. It never scans another tenant.
func (s *Store) RevokeBrowserSessionsBySubject(ctx context.Context, tenantID, subjectHash string, revokedAt time.Time) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return s.RevokeBrowserSessionsBySubjectTx(ctx, tx, tenantID, subjectHash, revokedAt)
	})
}

// RevokeBrowserSessionsBySubjectCreatedBefore revokes the subject's sessions
// created at or before createdBefore, leaving later ones alone (M0042). A
// non-empty sessionIndexHash narrows it to the session signed in under that
// SAML SessionIndex; sessions with no recorded index (created before the
// column, or without one) are still ended, as before.
func (s *Store) RevokeBrowserSessionsBySubjectCreatedBefore(ctx context.Context, tenantID, subjectHash, sessionIndexHash string, createdBefore, revokedAt time.Time) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`UPDATE browser_sessions
				    SET revoked_at = coalesce(revoked_at, $3)
				  WHERE tenant_id = $1 AND subject_hash = $2 AND created_at <= $4
				    AND ($5 = '' OR saml_session_index_hash = '' OR saml_session_index_hash = $5)`,
			tenantID, subjectHash, revokedAt, createdBefore, sessionIndexHash)
		return err
	})
}

// RevokeBrowserSessionsBySubjectTx joins member retirement in the projector's
// transaction so an event cannot commit half of its authority removal.
func (s *Store) RevokeBrowserSessionsBySubjectTx(ctx context.Context, tx pgx.Tx, tenantID, subjectHash string, revokedAt time.Time) error {
	_, err := tx.Exec(ctx,
		`UPDATE browser_sessions
			    SET revoked_at = coalesce(revoked_at, $3)
			  WHERE tenant_id = $1 AND subject_hash = $2`,
		tenantID, subjectHash, revokedAt)
	if err != nil {
		return err
	}
	// Subject retirement and privacy erasure must also remove the bounded
	// global lookup. The browser row remains revoked in its customer partition;
	// the locator contains only digests but should not outlive that authority.
	if err := setOIDCAuthScopeTx(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM oidc_session_locators
	    WHERE tenant_id = $1 AND browser_tenant_id = $2 AND browser_subject_hash = $3`,
		oidcAuthPartition, tenantID, subjectHash); err != nil {
		return err
	}
	return setOIDCCustomerScopeTx(ctx, tx, tenantID)
}
