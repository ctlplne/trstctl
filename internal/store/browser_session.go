// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/privacy"
)

// LocalBrowserProof identifies the credential, policy and optional passkey used at sign-in.
type LocalBrowserProof struct {
	Subject, Revision, PolicyID, RegistrationID string
}

// BrowserSession is the pseudonymous operational record shared by browser-auth
// replicas. SessionHash and SubjectHash are one-way SHA-256 digests.
type BrowserSession struct {
	// LocalProof is checked only at creation, under the same lock as recovery.
	LocalProof            *LocalBrowserProof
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
	// SAMLProviderHash, SAMLNameHash and SAMLLocatorIndexHash are digests of
	// the IdP, its NameID for the person and the SessionIndex (C0216). They
	// go on the cross-tenant locator, so an IdP-initiated logout, which names
	// no tenant, finds the session. Empty when the sign-in was not SAML.
	SAMLProviderHash     string
	SAMLNameHash         string
	SAMLLocatorIndexHash string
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
		if p := session.LocalProof; p != nil {
			if err := s.requireLocalBrowserProofTx(ctx, tx, session.TenantID, session.SubjectHash, *p, session.CreatedAt); err != nil {
				return err
			}
		}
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
		if session.SAMLProviderHash != "" && session.SAMLNameHash != "" {
			return insertSAMLBrowserLocatorTx(ctx, tx, session)
		}
		return nil
	})
}

// requireLocalBrowserProofTx orders the durable session insert against reset
// and passphrase replacement. Recovery either revokes this row or its newer
// revision makes this transaction refuse the old proof.
func (s *Store) requireLocalBrowserProofTx(ctx context.Context, tx pgx.Tx, tenant, ref string, p LocalBrowserProof, now time.Time) error {
	policy, err := s.LockLocalSigninPolicyTx(ctx, tx, tenant)
	if err != nil {
		return err
	}
	if !policy.Enabled || policy.LastDisabledID != p.PolicyID {
		return ErrLocalSigninDisabled
	}
	if err := s.LockInstallClaimTx(ctx, tx, tenant); err != nil {
		return err
	}
	current, err := s.LocalCredentialRevisionTx(ctx, tx, tenant, ref)
	if err != nil {
		return err
	}
	if current == "" || current != p.Revision {
		return ErrLocalCredentialChanged
	}
	allowed, err := s.LocalBrowserAuthorityTx(ctx, tx, tenant, p.Subject, p.PolicyID, p.RegistrationID)
	if err != nil {
		return err
	}
	if !allowed || ref != privacy.SubjectRef(tenant, p.Subject) {
		return ErrLocalCredentialChanged
	}
	// An older binary may have stopped after committing the change. Finish its
	// pending cleanup before a new session can belong to the recovered account.
	return s.FinishLocalCredentialRecoveryTx(ctx, tx, tenant, ref, current, true, now)
}

// LocalBrowserAuthority requires the completed installation claim or an accepted
// invitation. Older writers could stop after recording membership and a verifier.
// An incomplete claim from that history must never become a browser identity.
func (s *Store) LocalBrowserAuthority(ctx context.Context, tenant, subject, policyID, registration string) (bool, error) {
	var allowed bool
	err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		var err error
		allowed, err = s.LocalBrowserAuthorityTx(ctx, tx, tenant, subject, policyID, registration)
		return err
	})
	return allowed, err
}

func (s *Store) LocalBrowserAuthorityTx(ctx context.Context, tx pgx.Tx, tenant, subject, policyID, registration string) (bool, error) {
	var allowed bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM tenant_members m
		JOIN local_credentials c ON c.tenant_id=m.tenant_id AND c.subject_ref=m.subject_ref
		LEFT JOIN install_state i ON i.tenant_id=m.tenant_id AND i.state='claimed'
		LEFT JOIN tenant_local_signin_policy p ON p.tenant_id=m.tenant_id
		WHERE m.tenant_id=$1 AND m.subject_ref=$3 AND m.status='active' AND m.login_source='local'
		AND COALESCE(p.enabled,true) AND COALESCE(p.last_disabled_id,'')=$4
		AND (i.claimed_by=$2 OR EXISTS(SELECT 1 FROM administrator_invitations a
			WHERE a.tenant_id=m.tenant_id AND a.subject_ref=m.subject_ref AND a.accepted_at IS NOT NULL))
		AND (i.tenant_id IS NOT NULL OR EXISTS(SELECT 1 FROM administrator_invitations a
			WHERE a.tenant_id=m.tenant_id AND starts_with(a.issuer_ref,$6)))
		AND ($5='' OR EXISTS(SELECT 1 FROM local_passkeys k
			WHERE k.tenant_id=m.tenant_id AND k.subject_ref=m.subject_ref AND k.source_event_id=$5)))`,
		tenant, subject, privacy.SubjectRef(tenant, subject), policyID, registration, ProviderInvitationIssuer).Scan(&allowed)
	return allowed, err
}

// insertSAMLBrowserLocatorTx records where a SAML-born session is, keyed by
// digests of its IdP and NameID. It shares the OIDC locator table: the
// provider digest is made from a SAML-only prefix, so neither logout path
// finds the other's rows, and the rows end with the session, the member and
// the tenant exactly as an OIDC locator does.
func insertSAMLBrowserLocatorTx(ctx context.Context, tx pgx.Tx, session BrowserSession) error {
	if err := setOIDCAuthScopeTx(ctx, tx); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO oidc_session_locators
	    (tenant_id, browser_tenant_id, session_hash, provider_hash,
	     global_subject_hash, browser_subject_hash, sid_hash, id_token_iat, expires_at)
	    VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, ''), $8, $9)`,
		oidcAuthPartition, session.TenantID, session.SessionHash,
		session.SAMLProviderHash, session.SAMLNameHash, session.SubjectHash,
		session.SAMLLocatorIndexHash, max(session.CreatedAt.Unix(), 1), session.ExpiresAt)
	if err != nil {
		return fmt.Errorf("store: insert SAML browser locator: %w", err)
	}
	return nil
}

// RevokeSAMLLocatedSessions ends the SAML-born sessions of one IdP and NameID
// created at or before createdBefore, in every tenant that holds one (C0216).
// A non-empty indexHash narrows it to the session signed in under that
// SessionIndex and to sessions with none recorded. It reports how many
// sessions are on record for the IdP and NameID, ended or not, and their
// tenants in order.
func (s *Store) RevokeSAMLLocatedSessions(ctx context.Context, providerHash, nameHash, indexHash string, createdBefore, revokedAt time.Time) (int, []string, error) {
	if providerHash == "" || nameHash == "" {
		return 0, nil, errors.New("store: SAML provider and name are required")
	}
	known := 0
	var tenants []string
	err := s.WithTenant(ctx, oidcAuthPartition, func(tx pgx.Tx) error {
		known, tenants = 0, nil
		if err := setOIDCAuthScopeTx(ctx, tx); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT browser_tenant_id::text, session_hash,
		        (id_token_iat <= $4 AND ($5 = '' OR sid_hash IS NULL OR sid_hash = $5)) AS named
		   FROM oidc_session_locators
		  WHERE tenant_id = $1 AND provider_hash = $2 AND global_subject_hash = $3
		  ORDER BY browser_tenant_id, session_hash`,
			oidcAuthPartition, providerHash, nameHash, createdBefore.Unix(), indexHash)
		if err != nil {
			return fmt.Errorf("store: locate SAML browser sessions: %w", err)
		}
		type located struct{ tenantID, sessionHash string }
		var named []located
		for rows.Next() {
			var rec located
			var isNamed bool
			if err := rows.Scan(&rec.tenantID, &rec.sessionHash, &isNamed); err != nil {
				rows.Close()
				return err
			}
			known++
			if len(tenants) == 0 || tenants[len(tenants)-1] != rec.tenantID {
				tenants = append(tenants, rec.tenantID)
			}
			if isNamed {
				named = append(named, rec)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("store: iterate SAML browser locators: %w", err)
		}
		for _, rec := range named {
			if err := setOIDCCustomerScopeTx(ctx, tx, rec.tenantID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE browser_sessions
			    SET revoked_at = coalesce(revoked_at, $3)
			  WHERE tenant_id = $1 AND session_hash = $2 AND auth_method <> 'oidc'
			    AND created_at <= $4 AND revoked_at IS NULL`,
				rec.tenantID, rec.sessionHash, revokedAt, createdBefore); err != nil {
				return fmt.Errorf("store: revoke located SAML browser session: %w", err)
			}
		}
		return nil
	})
	return known, tenants, err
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
		_, err = tx.Exec(ctx, `DELETE FROM sign_in_tokens WHERE tenant_id = $1 AND session_hash = $2`, tenantID, sessionHash)
		return err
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
	if _, err := tx.Exec(ctx, `DELETE FROM sign_in_tokens WHERE tenant_id = $1 AND subject_ref = $2`, tenantID, subjectHash); err != nil {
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
