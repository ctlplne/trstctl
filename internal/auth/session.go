// SPDX-License-Identifier: BUSL-1.1

package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/secret"
)

var (
	ErrSessionNotFound = errors.New("auth: session not found")
	ErrSessionRevoked  = errors.New("auth: session revoked")
	// ErrPasswordChangeRequired is returned by a directory login whose
	// credential is correct but expired or flagged "must change at next
	// logon" (A81); the caller offers the password-change flow.
	ErrPasswordChangeRequired = errors.New("auth: password change required")
	ErrSessionExpired         = errors.New("auth: session has expired")
	ErrSessionInvalid         = errors.New("auth: invalid signed session")
	ErrOIDCSessionLoggedOut   = errors.New("auth: OIDC session was signed out by its identity provider")
)

// Session is the authenticated session minted after a successful login. Roles
// are the RBAC role names the logged-in user holds; the API's principal resolver
// maps them to grants so a session authorizes API calls (not just /auth/me).
type Session struct {
	ID        string   `json:"sid"`
	Subject   string   `json:"sub"`
	TenantID  string   `json:"tenant"`
	Email     string   `json:"email,omitempty"`
	Roles     []string `json:"roles,omitempty"`
	ExpiresAt int64    `json:"exp"`
	// SAMLNameID and SAMLSessionIndex are the IdP's handle on a SAML-born
	// session (A78): a sign-out from trstctl then carries them to the IdP's
	// single logout service so the IdP session ends too. Empty on every other
	// login path. They ride the signed cookie; the row stores no copy.
	SAMLNameID       string `json:"saml_name_id,omitempty"`
	SAMLSessionIndex string `json:"saml_session_index,omitempty"`
	// AuthTime (A277) is when the person last authenticated, as the sign-in
	// proved it (Unix seconds; 0 when the sign-in path cannot say). It rides
	// the signed cookie, so a fresh-sign-in check reads what was verified.
	AuthTime int64 `json:"auth_time,omitempty"`
	// Source is the login source that vouched for Subject (C0065); see
	// LoginSource. Empty on a session minted before sources were recorded.
	Source string `json:"src,omitempty"`
	// LocalPolicyID binds a local session to the most recent disable event.
	LocalPolicyID string `json:"local_policy,omitempty"`
	// LocalPasskeyID binds a session to the exact registration used for sign-in.
	LocalPasskeyID string `json:"local_passkey,omitempty"`
	// ProviderWorkID binds a session of a provider's operator to the work session that opened it.
	ProviderWorkID string `json:"provider_work,omitempty"`
}

// LoginSource maps a browser login method to the identity source a member
// record is bound to. Kerberos and NTLM both authenticate the same Windows
// directory account, so they are one source. "local" is the passphrase kept in
// this control plane (first-administrator claim and local sign-in). An unknown
// method has no source.
func LoginSource(method string) string {
	switch method {
	case "oidc", "saml", "ldap", "local":
		return method
	case "kerberos", "ntlm":
		return "windows"
	}
	return ""
}

// SignIn is a verified sign-in to mint a browser session from (A277).
type SignIn struct {
	Subject, TenantID, Email string
	Roles                    []string
	// AuthTime is when the person last presented a credential, as the
	// sign-in proved it: an OIDC id_token's auth_time, or the moment a
	// directory password was verified. Zero when the sign-in path cannot
	// say; such a session never counts as a fresh sign-in.
	AuthTime time.Time
	// ProviderWorkID is set for a provider's work session, which also ends at ExpiresAt.
	ProviderWorkID string
	ExpiresAt      time.Time
	// Source is LoginSource of the method that verified the sign-in (C0065).
	Source                  string
	LocalPolicyID           string
	LocalPasskeyID          string
	LocalCredentialRevision string
	OIDC                    *OIDCSessionBinding
	SAML                    *SAMLSessionBinding
}

// SAMLSessionBinding is the IdP-side identity of a SAML login (A78).
type SAMLSessionBinding struct {
	NameID       string
	SessionIndex string
	// Issuer is the IdP's entity ID (C0216): with the NameID it is how an
	// IdP-initiated logout finds the session, whatever subject and tenant the
	// sign-in mapped to.
	Issuer string
}

// SAMLLogoutOutcome is what an IdP-initiated logout found by the IdP's own
// handle on the sessions (C0216): Known counts the sessions on record for the
// IdP and NameID, ended or not, and Tenants names where they are.
type SAMLLogoutOutcome struct {
	Known   int
	Tenants []string
}

// SAMLLogoutRequest is a verified IdP-initiated LogoutRequest (A78): the
// session(s) the IdP wants closed, named the way the IdP knows them.
type SAMLLogoutRequest struct {
	ID           string
	Issuer       string
	NameID       string
	SessionIndex string
	// IssueInstant is when the IdP issued the request (M0042). Only sessions
	// created at or before it are ended, so a replayed request cannot end a
	// session the user opened afterwards.
	IssueInstant time.Time
}

type sessionCookie struct {
	Session
}

type SessionRecord struct {
	Session
	LocalCredentialRevision string
	CreatedAt               time.Time
	LastSeenAt              time.Time
	RevokedAt               *time.Time
	// OIDC is present only for a browser session established from a verified
	// OIDC ID token. SAML and LDAP sessions must never match an IdP logout.
	OIDC *OIDCSessionBinding
	// SAMLSessionIndex is the SessionIndex the SAML sign-in carried (M0042);
	// empty on every other sign-in.
	SAMLSessionIndex string
	// SAMLIssuer and SAMLNameID are the IdP and its name for the person
	// (C0216); empty on every other sign-in.
	SAMLIssuer string
	SAMLNameID string
}

type OIDCSessionBinding struct {
	Issuer   string
	ClientID string
	SID      string
	IssuedAt int64
}

type SessionStore interface {
	Create(context.Context, SessionRecord) error
	Get(context.Context, string, string) (SessionRecord, error)
	Revoke(context.Context, string, string, time.Time) error
	RevokeSubject(context.Context, string, string, time.Time) error
	RevokeOIDC(context.Context, string, LogoutTokenClaims, time.Time) error
	LogoutOIDC(context.Context, LogoutTokenClaims, string, time.Time) error
	Touch(context.Context, string, string, time.Time) error
}

type MemorySessionStore struct {
	mu      sync.Mutex
	rows    map[string]SessionRecord
	logouts map[string]memoryOIDCLogout
}

type memoryOIDCLogout struct {
	claims        LogoutTokenClaims
	assertionHash string
}

func NewMemorySessionStore() *MemorySessionStore {
	return &MemorySessionStore{rows: map[string]SessionRecord{}, logouts: map[string]memoryOIDCLogout{}}
}

func sessionStoreKey(tenantID, id string) string { return tenantID + "\x00" + id }

func (s *MemorySessionStore) Create(_ context.Context, rec SessionRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.OIDC != nil {
		for _, logout := range s.logouts {
			if oidcLogoutMatchesRecord(logout.claims, rec) {
				return ErrOIDCSessionLoggedOut
			}
		}
	}
	rec.Roles = append([]string(nil), rec.Roles...)
	s.rows[sessionStoreKey(rec.TenantID, rec.ID)] = rec
	return nil
}

// LogoutOIDC is the in-memory test counterpart of the PostgreSQL authority
// transaction. Production uses the durable, indexed PostgreSQL receiver.
func (s *MemorySessionStore) LogoutOIDC(_ context.Context, claims LogoutTokenClaims, assertionHash string, revokedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := claims.Issuer + "\x00" + claims.ClientID + "\x00" + claims.JTI
	if prior, ok := s.logouts[key]; ok {
		if prior.assertionHash == assertionHash {
			return nil
		}
		return ErrLogoutTokenReplay
	}
	for id, rec := range s.rows {
		if rec.RevokedAt != nil || !oidcLogoutMatchesRecord(claims, rec) {
			continue
		}
		rec.RevokedAt = &revokedAt
		s.rows[id] = rec
	}
	s.logouts[key] = memoryOIDCLogout{claims: claims, assertionHash: assertionHash}
	return nil
}

func oidcLogoutMatchesRecord(claims LogoutTokenClaims, rec SessionRecord) bool {
	binding := rec.OIDC
	return binding != nil && binding.Issuer == claims.Issuer && binding.ClientID == claims.ClientID &&
		(claims.Subject == "" || rec.Subject == claims.Subject) &&
		(claims.SID == "" || binding.SID == claims.SID) &&
		(claims.SID != "" || binding.IssuedAt <= claims.IssuedAt)
}

func (s *MemorySessionStore) Get(_ context.Context, tenantID, id string) (SessionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.rows[sessionStoreKey(tenantID, id)]
	if !ok {
		return SessionRecord{}, ErrSessionNotFound
	}
	rec.Roles = append([]string(nil), rec.Roles...)
	return rec, nil
}

func (s *MemorySessionStore) Revoke(_ context.Context, tenantID, id string, revokedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := sessionStoreKey(tenantID, id)
	rec, ok := s.rows[key]
	if !ok {
		return ErrSessionNotFound
	}
	rec.RevokedAt = &revokedAt
	s.rows[key] = rec
	return nil
}

func (s *MemorySessionStore) RevokeSubject(_ context.Context, tenantID, subject string, revokedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, rec := range s.rows {
		if rec.TenantID == tenantID && rec.Subject == subject && rec.RevokedAt == nil {
			rec.RevokedAt = &revokedAt
			s.rows[id] = rec
		}
	}
	return nil
}

// RevokeSubjectCreatedBefore ends the subject's sessions created at or before
// createdBefore. A non-empty sessionIndex narrows it to sessions signed in
// under that SAML SessionIndex; sessions with none recorded are still ended.
func (s *MemorySessionStore) RevokeSubjectCreatedBefore(_ context.Context, tenantID, subject, sessionIndex string, createdBefore, revokedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, rec := range s.rows {
		if rec.TenantID == tenantID && rec.Subject == subject && rec.RevokedAt == nil && !rec.CreatedAt.After(createdBefore) &&
			(sessionIndex == "" || rec.SAMLSessionIndex == "" || rec.SAMLSessionIndex == sessionIndex) {
			rec.RevokedAt = &revokedAt
			s.rows[id] = rec
		}
	}
	return nil
}

// RevokeSAMLBinding ends the sessions signed in from issuer for nameID at or
// before createdBefore, in every tenant.
func (s *MemorySessionStore) RevokeSAMLBinding(_ context.Context, issuer, nameID, sessionIndex string, createdBefore, revokedAt time.Time) (SAMLLogoutOutcome, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out SAMLLogoutOutcome
	for id, rec := range s.rows {
		if rec.SAMLIssuer != issuer || rec.SAMLNameID != nameID {
			continue
		}
		out.Known++
		if !slices.Contains(out.Tenants, rec.TenantID) {
			out.Tenants = append(out.Tenants, rec.TenantID)
		}
		if rec.RevokedAt == nil && (createdBefore.IsZero() || !rec.CreatedAt.After(createdBefore)) &&
			(sessionIndex == "" || rec.SAMLSessionIndex == "" || rec.SAMLSessionIndex == sessionIndex) {
			rec.RevokedAt = &revokedAt
			s.rows[id] = rec
		}
	}
	slices.Sort(out.Tenants)
	return out, nil
}

func (s *MemorySessionStore) RevokeOIDC(_ context.Context, tenantID string, claims LogoutTokenClaims, revokedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, rec := range s.rows {
		binding := rec.OIDC
		if rec.TenantID != tenantID || binding == nil || rec.RevokedAt != nil ||
			binding.Issuer != claims.Issuer || binding.ClientID != claims.ClientID ||
			(claims.Subject != "" && rec.Subject != claims.Subject) ||
			(claims.SID != "" && binding.SID != claims.SID) {
			continue
		}
		rec.RevokedAt = &revokedAt
		s.rows[id] = rec
	}
	return nil
}

func (s *MemorySessionStore) Touch(_ context.Context, tenantID, id string, seenAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := sessionStoreKey(tenantID, id)
	rec, ok := s.rows[key]
	if !ok {
		return ErrSessionNotFound
	}
	rec.LastSeenAt = seenAt
	s.rows[key] = rec
	return nil
}

// SessionIssuer mints and verifies HMAC-signed opaque session-id cookies backed by
// a server-side session store.
type SessionIssuer struct {
	secret      []byte
	ttl         time.Duration
	idleTimeout time.Duration
	store       SessionStore
	Now         func() time.Time
}

// NewSessionIssuer returns an issuer that signs sessions with secret and gives
// them a lifetime of ttl.
func NewSessionIssuer(secret []byte, ttl time.Duration) *SessionIssuer {
	return NewSessionIssuerWithStore(secret, ttl, ttl, NewMemorySessionStore())
}

func NewSessionIssuerWithStore(secret []byte, ttl, idleTimeout time.Duration, store SessionStore) *SessionIssuer {
	if store == nil {
		store = NewMemorySessionStore()
	}
	return &SessionIssuer{secret: secret, ttl: ttl, idleTimeout: idleTimeout, store: store}
}

func (s *SessionIssuer) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Issue mints a signed session token for the subject in a tenant, carrying the
// RBAC role names the user holds.
func (s *SessionIssuer) Issue(subject, tenantID, email string, roles []string) (string, error) {
	return s.IssueContext(context.Background(), subject, tenantID, email, roles)
}

// IssueContext mints a signed, opaque-ID cookie and records only a digest of its
// random ID in the shared session store.
func (s *SessionIssuer) IssueContext(ctx context.Context, subject, tenantID, email string, roles []string) (string, error) {
	return s.issueContext(ctx, subject, tenantID, email, roles, nil)
}

// IssueOIDCContext keeps the verified provider and IdP session binding with
// the browser-session authority. A backchannel logout must use these bindings
// rather than equating an IdP sid with trstctl's independent cookie ID.
func (s *SessionIssuer) IssueOIDCContext(ctx context.Context, subject, tenantID, email string, roles []string, binding OIDCSessionBinding) (string, error) {
	if binding.Issuer == "" || binding.ClientID == "" || binding.IssuedAt <= 0 || subject == "" {
		return "", ErrSessionInvalid
	}
	return s.issueContext(ctx, subject, tenantID, email, roles, &binding)
}

// IssueSignIn mints the browser session for a verified sign-in, remembering
// its identity-provider binding and when the person authenticated (A277).
func (s *SessionIssuer) IssueSignIn(ctx context.Context, in SignIn) (string, error) {
	switch {
	case in.OIDC != nil && (in.OIDC.Issuer == "" || in.OIDC.ClientID == "" || in.OIDC.IssuedAt <= 0 || in.Subject == ""):
		return "", ErrSessionInvalid
	case in.SAML != nil && (in.SAML.NameID == "" || in.Subject == ""):
		return "", ErrSessionInvalid
	}
	return s.issueContextFull(ctx, in)
}

// IssueSAMLContext mints a session that remembers the IdP's NameID and
// SessionIndex (A78), so a later sign-out can propagate to the IdP.
func (s *SessionIssuer) IssueSAMLContext(ctx context.Context, subject, tenantID, email string, roles []string, binding SAMLSessionBinding) (string, error) {
	if binding.NameID == "" || subject == "" {
		return "", ErrSessionInvalid
	}
	return s.issueContextWithSAML(ctx, subject, tenantID, email, roles, &binding)
}

func (s *SessionIssuer) issueContext(ctx context.Context, subject, tenantID, email string, roles []string, binding *OIDCSessionBinding) (string, error) {
	return s.issueContextFull(ctx, SignIn{Subject: subject, TenantID: tenantID, Email: email, Roles: roles, OIDC: binding})
}

func (s *SessionIssuer) issueContextWithSAML(ctx context.Context, subject, tenantID, email string, roles []string, saml *SAMLSessionBinding) (string, error) {
	return s.issueContextFull(ctx, SignIn{Subject: subject, TenantID: tenantID, Email: email, Roles: roles, SAML: saml})
}

func (s *SessionIssuer) issueContextFull(ctx context.Context, in SignIn) (string, error) {
	now := s.now()
	id, err := randomSessionID()
	if err != nil {
		return "", err
	}
	expiresAt := now.Add(s.ttl)
	if !in.ExpiresAt.IsZero() && in.ExpiresAt.Before(expiresAt) {
		expiresAt = in.ExpiresAt
	}
	storedID := crypto.SHA256Hex([]byte(id))
	session := Session{
		ID: id, Subject: in.Subject, TenantID: in.TenantID, Email: in.Email, Roles: append([]string(nil), in.Roles...),
		ExpiresAt: expiresAt.Unix(), ProviderWorkID: in.ProviderWorkID, Source: in.Source, LocalPolicyID: in.LocalPolicyID, LocalPasskeyID: in.LocalPasskeyID,
	}
	if in.SAML != nil {
		session.SAMLNameID, session.SAMLSessionIndex = in.SAML.NameID, in.SAML.SessionIndex
	}
	if !in.AuthTime.IsZero() {
		// A provider's clock may run a little ahead (the verifier allows its
		// leeway); a session never claims a sign-in later than its own birth.
		session.AuthTime = min(in.AuthTime.Unix(), now.Unix())
	}
	stored := session
	stored.ID = storedID
	if err := s.store.Create(ctx, SessionRecord{
		Session: stored, LocalCredentialRevision: in.LocalCredentialRevision,
		CreatedAt: now, LastSeenAt: now, OIDC: in.OIDC, SAMLSessionIndex: session.SAMLSessionIndex,
		SAMLIssuer: samlIssuer(in.SAML), SAMLNameID: session.SAMLNameID,
	}); err != nil {
		return "", err
	}
	b, err := json.Marshal(sessionCookie{Session: session})
	if err != nil {
		return "", err
	}
	return jose.SignHS256(s.secret, b), nil
}

// Verify validates a session token's signature and expiry and returns the
// session.
func (s *SessionIssuer) Verify(token string) (Session, error) {
	return s.VerifyContext(context.Background(), token)
}

func (s *SessionIssuer) VerifyContext(ctx context.Context, token string) (Session, error) {
	rec, err := s.verifySignedRecord(ctx, token)
	if err != nil {
		return Session{}, err
	}
	now := s.now()
	if rec.RevokedAt != nil {
		return Session{}, ErrSessionRevoked
	}
	if s.idleTimeout > 0 && !rec.LastSeenAt.IsZero() && !rec.LastSeenAt.Add(s.idleTimeout).After(now) {
		return Session{}, ErrSessionExpired
	}
	_ = s.store.Touch(ctx, rec.TenantID, crypto.SHA256Hex([]byte(rec.ID)), now)
	return rec.Session, nil
}

// VerifyForLogout authenticates the signed, unexpired cookie but deliberately
// returns an already-revoked record. This narrow seam lets an exact logout
// transport retry reach its completed idempotency receipt after the first call
// revoked the session. It does not refresh last-seen time and must never be
// used to authorize any operation other than logout.
func (s *SessionIssuer) VerifyForLogout(token string) (Session, error) {
	return s.VerifyForLogoutContext(context.Background(), token)
}

func (s *SessionIssuer) VerifyForLogoutContext(ctx context.Context, token string) (Session, error) {
	rec, err := s.verifySignedRecord(ctx, token)
	if err != nil {
		return Session{}, err
	}
	return rec.Session, nil
}

func (s *SessionIssuer) verifySignedRecord(ctx context.Context, token string) (SessionRecord, error) {
	b, err := jose.VerifyHS256(s.secret, token)
	if err != nil {
		return SessionRecord{}, ErrSessionInvalid
	}
	var cookie sessionCookie
	if err := json.Unmarshal(b, &cookie); err != nil {
		return SessionRecord{}, ErrSessionInvalid
	}
	now := s.now()
	if cookie.ID == "" || cookie.Subject == "" || cookie.TenantID == "" || cookie.ExpiresAt <= now.Unix() {
		return SessionRecord{}, ErrSessionExpired
	}
	storedID := crypto.SHA256Hex([]byte(cookie.ID))
	rec, err := s.store.Get(ctx, cookie.TenantID, storedID)
	if err != nil {
		return SessionRecord{}, err
	}
	if rec.ExpiresAt <= now.Unix() {
		return SessionRecord{}, ErrSessionExpired
	}
	// The server-side row is revocation/idle authority; the signed cookie carries
	// the authenticated display claims. Restore the raw ID only after both agree.
	rec.Session = cookie.Session
	return rec, nil
}

func (s *SessionIssuer) Revoke(id string) error {
	return errors.New("auth: tenant id is required to revoke a browser session")
}

func (s *SessionIssuer) RevokeContext(ctx context.Context, tenantID, id string) error {
	return s.store.Revoke(ctx, tenantID, crypto.SHA256Hex([]byte(id)), s.now())
}

func (s *SessionIssuer) RevokeSubject(subject string) error {
	return errors.New("auth: tenant id is required to revoke browser sessions by subject")
}

func (s *SessionIssuer) RevokeSubjectContext(ctx context.Context, tenantID, subject string) error {
	return s.store.RevokeSubject(ctx, tenantID, subject, s.now())
}

// subjectBeforeRevoker is a session store that can end a subject's sessions
// created at or before a time.
type subjectBeforeRevoker interface {
	RevokeSubjectCreatedBefore(ctx context.Context, tenantID, subject, sessionIndex string, createdBefore, revokedAt time.Time) error
}

// RevokeSubjectCreatedBeforeContext ends the subject's sessions created at or
// before createdBefore (M0042: a SAML LogoutRequest names the sessions that
// existed when the IdP issued it, and sessionIndex, when set, the one session).
// A store without that support ends them all.
func (s *SessionIssuer) RevokeSubjectCreatedBeforeContext(ctx context.Context, tenantID, subject, sessionIndex string, createdBefore time.Time) error {
	if r, ok := s.store.(subjectBeforeRevoker); ok && !createdBefore.IsZero() {
		return r.RevokeSubjectCreatedBefore(ctx, tenantID, subject, sessionIndex, createdBefore, s.now())
	}
	return s.store.RevokeSubject(ctx, tenantID, subject, s.now())
}

func samlIssuer(saml *SAMLSessionBinding) string {
	if saml == nil {
		return ""
	}
	return saml.Issuer
}

// samlBindingRevoker is a session store that can end sessions by the IdP's
// own handle on them, across tenants.
type samlBindingRevoker interface {
	RevokeSAMLBinding(ctx context.Context, issuer, nameID, sessionIndex string, createdBefore, revokedAt time.Time) (SAMLLogoutOutcome, error)
}

// RevokeSAMLBindingContext ends the sessions a SAML sign-in from issuer for
// nameID created at or before createdBefore, in whichever tenants they are
// (C0216). A LogoutRequest carries only the NameID, so the sessions are found
// by it, not by the subject and tenant the sign-in mapped to. sessionIndex,
// when set, narrows it to the session signed in under it and to sessions with
// none recorded. A store without that support reports nothing known.
func (s *SessionIssuer) RevokeSAMLBindingContext(ctx context.Context, issuer, nameID, sessionIndex string, createdBefore time.Time) (SAMLLogoutOutcome, error) {
	r, ok := s.store.(samlBindingRevoker)
	if !ok || issuer == "" || nameID == "" {
		return SAMLLogoutOutcome{}, nil
	}
	return r.RevokeSAMLBinding(ctx, issuer, nameID, sessionIndex, createdBefore, s.now())
}

func (s *SessionIssuer) RevokeOIDCContext(ctx context.Context, tenantID string, claims LogoutTokenClaims) error {
	return s.store.RevokeOIDC(ctx, tenantID, claims, s.now())
}

func (s *SessionIssuer) LogoutOIDCContext(ctx context.Context, claims LogoutTokenClaims, assertionHash string) error {
	return s.store.LogoutOIDC(ctx, claims, assertionHash, s.now())
}

func randomSessionID() (string, error) {
	b, err := crypto.RandomBytes(32)
	if err != nil {
		return "", err
	}
	defer secret.Wipe(b)
	return base64.RawURLEncoding.EncodeToString(b), nil
}
