// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"time"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/store"
)

// postgresBrowserSessionStore adapts the tenant-scoped PostgreSQL repository to
// the authentication package without making auth depend on the datastore layer.
// Only one-way digests cross into browser_sessions; display claims remain solely
// in the signed HttpOnly cookie.
type postgresBrowserSessionStore struct {
	store *store.Store
}

func newBrowserSessionIssuer(secret []byte, ttl time.Duration, st *store.Store) *auth.SessionIssuer {
	if st == nil {
		// Unit-only builders may intentionally omit the assembled datastore. The
		// real control-plane composition always supplies it through buildBrowserAuth.
		return auth.NewSessionIssuer(secret, ttl)
	}
	return auth.NewSessionIssuerWithStore(secret, ttl, ttl, postgresBrowserSessionStore{store: st})
}

func (s postgresBrowserSessionStore) Create(ctx context.Context, rec auth.SessionRecord) error {
	method := "other"
	providerHash, sidHash := "", ""
	issuedAt := int64(0)
	if rec.OIDC != nil {
		method = "oidc"
		providerHash = oidcProviderHash(rec.OIDC.Issuer, rec.OIDC.ClientID)
		if rec.OIDC.SID != "" {
			sidHash = oidcSIDHash(providerHash, rec.OIDC.SID)
		}
		issuedAt = rec.OIDC.IssuedAt
	}
	var local *store.LocalBrowserProof
	if rec.Source == "local" {
		local = &store.LocalBrowserProof{Subject: rec.Subject, Revision: rec.LocalCredentialRevision, PolicyID: rec.LocalPolicyID, RegistrationID: rec.LocalPasskeyID}
	}
	err := s.store.CreateBrowserSession(ctx, store.BrowserSession{
		LocalProof:  local,
		TenantID:    rec.TenantID,
		SessionHash: rec.ID,
		SubjectHash: browserSessionSubjectHash(rec.TenantID, rec.Subject),
		ExpiresAt:   time.Unix(rec.ExpiresAt, 0),
		CreatedAt:   rec.CreatedAt,
		LastSeenAt:  rec.LastSeenAt,
		RevokedAt:   rec.RevokedAt,
		AuthMethod:  method, OIDCProviderHash: providerHash,
		OIDCGlobalSubjectHash: oidcGlobalSubjectHash(providerHash, rec.Subject),
		OIDCSIDHash:           sidHash, OIDCIDTokenIat: issuedAt,
		SAMLSessionIndexHash: samlSessionIndexHash(rec.TenantID, rec.SAMLSessionIndex),
		SAMLProviderHash:     samlProviderHash(rec.SAMLIssuer, rec.SAMLNameID),
		SAMLNameHash:         samlNameHash(rec.SAMLIssuer, rec.SAMLNameID),
		SAMLLocatorIndexHash: samlLocatorIndexHash(rec.SAMLIssuer, rec.SAMLSessionIndex),
	})
	if errors.Is(err, store.ErrOIDCLoginLoggedOut) {
		return auth.ErrOIDCSessionLoggedOut
	}
	return err
}

func (s postgresBrowserSessionStore) Get(ctx context.Context, tenantID, id string) (auth.SessionRecord, error) {
	rec, err := s.store.GetBrowserSession(ctx, tenantID, id)
	if err != nil {
		if store.IsNotFound(err) {
			return auth.SessionRecord{}, auth.ErrSessionNotFound
		}
		return auth.SessionRecord{}, err
	}
	return auth.SessionRecord{
		Session: auth.Session{
			ID: rec.SessionHash, TenantID: rec.TenantID, ExpiresAt: rec.ExpiresAt.Unix(),
		},
		CreatedAt: rec.CreatedAt, LastSeenAt: rec.LastSeenAt, RevokedAt: rec.RevokedAt,
	}, nil
}

func (s postgresBrowserSessionStore) Revoke(ctx context.Context, tenantID, id string, revokedAt time.Time) error {
	err := s.store.RevokeBrowserSession(ctx, tenantID, id, revokedAt)
	if store.IsNotFound(err) {
		return auth.ErrSessionNotFound
	}
	return err
}

func (s postgresBrowserSessionStore) RevokeSubject(ctx context.Context, tenantID, subject string, revokedAt time.Time) error {
	return s.store.RevokeBrowserSessionsBySubject(ctx, tenantID, browserSessionSubjectHash(tenantID, subject), revokedAt)
}

func (s postgresBrowserSessionStore) RevokeSubjectCreatedBefore(ctx context.Context, tenantID, subject, sessionIndex string, createdBefore, revokedAt time.Time) error {
	return s.store.RevokeBrowserSessionsBySubjectCreatedBefore(ctx, tenantID, browserSessionSubjectHash(tenantID, subject),
		samlSessionIndexHash(tenantID, sessionIndex), createdBefore, revokedAt)
}

// RevokeSAMLBinding ends the sessions a SAML sign-in from issuer for nameID
// created, in whichever tenants the sign-ins mapped to (C0216).
func (s postgresBrowserSessionStore) RevokeSAMLBinding(ctx context.Context, issuer, nameID, sessionIndex string, createdBefore, revokedAt time.Time) (auth.SAMLLogoutOutcome, error) {
	known, tenants, err := s.store.RevokeSAMLLocatedSessions(ctx, samlProviderHash(issuer, nameID), samlNameHash(issuer, nameID),
		samlLocatorIndexHash(issuer, sessionIndex), createdBefore, revokedAt)
	return auth.SAMLLogoutOutcome{Known: known, Tenants: tenants}, err
}

// The SAML locator digests. The provider digest starts with a prefix no OIDC
// provider digest is made from, so an OIDC logout never finds a SAML row. A
// sign-in with no IdP or NameID has none.
func samlProviderHash(issuer, nameID string) string {
	if issuer == "" || nameID == "" {
		return ""
	}
	return crypto.SHA256Hex([]byte("saml-idp\x00" + issuer))
}

func samlNameHash(issuer, nameID string) string {
	if issuer == "" || nameID == "" {
		return ""
	}
	return crypto.SHA256Hex([]byte("saml-idp\x00" + issuer + "\x00name\x00" + nameID))
}

func samlLocatorIndexHash(issuer, sessionIndex string) string {
	if issuer == "" || sessionIndex == "" {
		return ""
	}
	return crypto.SHA256Hex([]byte("saml-idp\x00" + issuer + "\x00index\x00" + sessionIndex))
}

// samlSessionIndexHash digests a SAML SessionIndex for browser_sessions; the
// empty index has no digest.
func samlSessionIndexHash(tenantID, sessionIndex string) string {
	if sessionIndex == "" {
		return ""
	}
	return crypto.SHA256Hex([]byte(tenantID + "\x00saml-session-index\x00" + sessionIndex))
}

func (s postgresBrowserSessionStore) RevokeOIDC(ctx context.Context, tenantID string, claims auth.LogoutTokenClaims, revokedAt time.Time) error {
	providerHash := oidcProviderHash(claims.Issuer, claims.ClientID)
	subjectHash, sidHash := "", ""
	if claims.Subject != "" {
		subjectHash = browserSessionSubjectHash(tenantID, claims.Subject)
	}
	if claims.SID != "" {
		sidHash = oidcSIDHash(providerHash, claims.SID)
	}
	return s.store.RevokeBrowserOIDCSessions(ctx, tenantID, providerHash, subjectHash, sidHash, revokedAt)
}

func (s postgresBrowserSessionStore) LogoutOIDC(ctx context.Context, claims auth.LogoutTokenClaims, assertionHash string, revokedAt time.Time) error {
	providerHash := oidcProviderHash(claims.Issuer, claims.ClientID)
	globalSubjectHash, sidHash := "", ""
	if claims.Subject != "" {
		globalSubjectHash = oidcGlobalSubjectHash(providerHash, claims.Subject)
	}
	if claims.SID != "" {
		sidHash = oidcSIDHash(providerHash, claims.SID)
	}
	err := s.store.ApplyOIDCBackchannelLogout(ctx, store.OIDCBackchannelLogout{
		ProviderHash: providerHash, GlobalSubjectHash: globalSubjectHash,
		SIDHash: sidHash, JTIHash: crypto.SHA256Hex([]byte(providerHash + "\x00" + claims.JTI)),
		AssertionHash: assertionHash, IssuedAt: claims.IssuedAt,
		ExpiresAt: claims.ExpiresAt, CompletedAt: revokedAt,
	})
	if errors.Is(err, store.ErrOIDCLogoutJTIConflict) {
		return auth.ErrLogoutTokenReplay
	}
	return err
}

func (s postgresBrowserSessionStore) Touch(ctx context.Context, tenantID, id string, seenAt time.Time) error {
	err := s.store.TouchBrowserSession(ctx, tenantID, id, seenAt)
	if store.IsNotFound(err) {
		return auth.ErrSessionNotFound
	}
	return err
}

func browserSessionSubjectHash(tenantID, subject string) string {
	// The same reference the projection revokes sessions by (N0220).
	return privacyref.SubjectRef(tenantID, subject)
}

func oidcProviderHash(issuer, clientID string) string {
	return crypto.SHA256Hex([]byte(issuer + "\x00" + clientID))
}

func oidcSIDHash(providerHash, sid string) string {
	return crypto.SHA256Hex([]byte(providerHash + "\x00" + sid))
}

func oidcGlobalSubjectHash(providerHash, subject string) string {
	return crypto.SHA256Hex([]byte(providerHash + "\x00" + subject))
}
