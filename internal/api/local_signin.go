// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"errors"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/firstrun"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// OtherOrganizationSignInAdvice says how the people of a further organization
// get a console sign-in: local sign-in belongs to the installation's first
// organization, and the others use an identity provider that maps people to them.
const OtherOrganizationSignInAdvice = "People of an organization other than the installation's first one sign in through an identity provider (OIDC, SAML or LDAP), not with a local user name and passphrase. " +
	"How to map the provider's group to that organization and its administrator role: docs/journeys/onboard-a-team.md, \"A second organization, from its first token to its first administrator in the console\"."

// This file serves the first-administrator claim (POST /setup/claim) and the
// local sign-in (POST /auth/local/login). Both are public, pre-session routes
// registered outside the route registry, like /auth/*. They are the only way a
// person gets a session without an identity provider, so they are deliberately
// small: every failure of a credential answers the same generic 401, failures
// are counted in the database (never one event each), and the memory-hard hash
// is bounded.

const (
	// localClaimSourceLimit is the failed-claim budget per source network in one
	// localThrottleWindow. There is no install-wide budget: it could only ever
	// deny the real claim, and a 130-bit code needs no help against guessing.
	localClaimSourceLimit = 10
	// localLoginSourceLimit is the failed-sign-in budget per source network.
	localLoginSourceLimit = 30
	localThrottleWindow   = 10 * time.Minute
	// localVerifyHold is how long a started verification reserves its account and
	// source network, so parallel requests of one network verify once. The outcome
	// replaces it at once; this only bounds a crash.
	localVerifyHold = 10 * time.Second
	// localSummaryEvery is how often failures are summarized into one event.
	localSummaryEvery = time.Hour
	// localStepUpWindow is how recent a sign-in must be to change the passphrase.
	localStepUpWindow = 15 * time.Minute

	// DefaultLocalMaxConcurrentHashes bounds concurrent Argon2id hashing: each
	// hash holds 64 MiB, so this is a memory ceiling, not a throughput knob.
	DefaultLocalMaxConcurrentHashes = 4

	minPassphraseRunes = 12
	maxPassphraseBytes = 512
	maxIdempotencyKey  = 200

	// claimDigestDomain separates the claim retry digest from every other SHA-256 use.
	claimDigestDomain  = "trstctl/install/claim-digest/v1\x00"
	changeDigestDomain = "trstctl/local/passphrase-change/v1\x00"

	localLoginFailureDetail = "invalid username or passphrase"
	localClaimFailureDetail = "the setup code was not accepted; it may be wrong, expired or already used. Restart the service to get a new link."
)

// LocalSignInConfig configures the claim and the local sign-in.
type LocalSignInConfig struct {
	// MaxConcurrentHashes bounds concurrent Argon2id hashing (zero uses
	// DefaultLocalMaxConcurrentHashes). Over the bound a request answers 429
	// at once instead of queueing.
	MaxConcurrentHashes int
	// HashParams are the Argon2id parameters for new hashes (zero values use
	// the crypto package defaults). Tests lower them.
	HashParams crypto.Argon2idParams
	// LinkFile is the setup link file the claim removes once the install is
	// claimed (setup.link_file). Empty skips it.
	LinkFile string
	// Seal and Open protect the stored Argon2id hash under the tenant's key
	// (the deployment's key custody, through internal/crypto); the event and the
	// read model hold only the sealed bytes. Both are required.
	Seal func(ctx context.Context, tenantID string, plaintext, aad []byte) ([]byte, error)
	Open func(ctx context.Context, tenantID string, sealed, aad []byte) ([]byte, error)
	// PublicOrigin is server.public_origin (scheme://host[:port]). When set, the
	// two public POSTs accept only that Origin and that Host.
	PublicOrigin string
	// ClaimLoopbackOnly is setup.claim_loopback_only: the claim is accepted only
	// when the TCP peer is a loopback address and the request carries no
	// forwarding header. The proxy must exclude this route if it strips forwarding headers.
	ClaimLoopbackOnly bool
	// DeviceKey is the MAC key of the device cookie (DeriveLocalDeviceKey of the
	// session secret). Empty turns device cookies off: every sign-in then shares
	// the cookieless budget.
	DeviceKey []byte
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// OnDummyVerify, when set, is called each time a sign-in does the stand-in
	// verification a request for an unknown or backed-off account costs. It is a
	// test hook that proves timing parity by counting, not by timing.
	OnDummyVerify func()
}

// WithLocalSignIn mounts POST /auth/local/login and, with WithSetupStatus,
// POST /setup/claim. It needs sessions (WithAuth), a store and an orchestrator.
func WithLocalSignIn(cfg LocalSignInConfig) Option {
	return func(c *config) { c.localSignIn = &cfg }
}

// localSignIn is the runtime state of the feature: the hashing bound and the
// stand-in hash that unknown accounts are verified against.
type localSignIn struct {
	cfg   LocalSignInConfig
	sem   chan struct{}
	dummy []byte
	// failed is set when the stand-in hash could not be made: every sign-in then
	// fails closed, because answering unknown users without hashing would make the
	// user name an oracle.
	failed bool

	// standIn is the stand-in hash sealed under the sign-in tenant's key, so a
	// sign-in for an unknown name opens a sealed value (the same key-custody work)
	// before it hashes, exactly as a known name does.
	standInMu     sync.Mutex
	standInTenant string
	standInSealed []byte
}

func newLocalSignIn(cfg *LocalSignInConfig) *localSignIn {
	if cfg == nil {
		return nil
	}
	l := &localSignIn{cfg: *cfg}
	n := l.cfg.MaxConcurrentHashes
	if n <= 0 {
		n = DefaultLocalMaxConcurrentHashes
	}
	l.sem = make(chan struct{}, n)
	// The stand-in is hashed with the same parameters as a real credential, so
	// verifying against it costs what verifying a real one costs.
	seed, err := crypto.RandomBytes(24)
	if err != nil {
		l.failed = true
		return l
	}
	l.dummy, err = crypto.HashArgon2id(seed, l.cfg.HashParams)
	secret.Wipe(seed)
	if err != nil || len(l.dummy) == 0 {
		l.failed = true
	}
	return l
}

func (l *localSignIn) now() time.Time {
	if l.cfg.Now != nil {
		return l.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

// acquire takes a hashing slot or reports that none is free. It never waits.
func (l *localSignIn) acquire() bool {
	select {
	case l.sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (l *localSignIn) release() { <-l.sem }

// withSlot runs fn holding one hashing slot and reports false, without running
// it, when none is free. The slot is released by defer, so it is returned on
// every path, a panic included.
func (l *localSignIn) withSlot(fn func()) bool {
	if !l.acquire() {
		return false
	}
	defer l.release()
	fn()
	return true
}

// localSecret carries a passphrase or setup code as wiped bytes, decoded
// without a Go string (see SignInPassword).
type localSecret = SignInPassword

type setupClaimRequest struct {
	Code       localSecret `json:"code"`
	Username   string      `json:"username"`
	Passphrase localSecret `json:"passphrase"`
	// Email is where notices that name the first administrator go. It may be left out.
	Email string `json:"email,omitempty"`
}

type localLoginRequest struct {
	// Organization names a tenant whose provider made its first administrator's link.
	Organization string      `json:"organization"`
	Username     string      `json:"username"`
	Passphrase   localSecret `json:"passphrase"`
}

type localSignInResponse struct {
	Status string `json:"status"`
}

// requireSameOriginJSON is the pre-session CSRF defense for the public POSTs,
// which have no session cookie to double-submit against. A cross-site form or
// script cannot make a request that is JSON, carries this server's own Origin,
// and (when the browser says) is Sec-Fetch-Site same-origin. The Host must also
// be one this server answers to: server.public_origin when set, otherwise (over
// plain HTTP) only a loopback name, so a DNS-rebinding page cannot pass by
// pointing its own name at this server.
func (a *API) requireSameOriginJSON(w http.ResponseWriter, r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		a.writeProblem(w, problem.New(http.StatusUnsupportedMediaType, "content type must be application/json"))
		return false
	}
	if detail := a.preSessionHostRefusal(r); detail != "" {
		a.writeProblem(w, problem.New(http.StatusForbidden, detail))
		return false
	}
	if !a.sameOrigin(r) {
		a.writeProblem(w, problem.New(http.StatusForbidden, "this request must come from this server's own page"))
		return false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		a.writeProblem(w, problem.New(http.StatusForbidden, "this request must come from this server's own page"))
		return false
	}
	return true
}

// publicOrigin is the parsed server.public_origin; ok is false when none is set.
func (a *API) publicOrigin() (scheme, host string, ok bool) {
	if a.localSignIn == nil || strings.TrimSpace(a.localSignIn.cfg.PublicOrigin) == "" {
		return "", "", false
	}
	u, err := url.Parse(strings.TrimSpace(a.localSignIn.cfg.PublicOrigin))
	if err != nil || u.Host == "" {
		return "", "", false
	}
	return strings.ToLower(u.Scheme), strings.ToLower(u.Host), true
}

// canonicalHostPort lowercases host and drops the scheme's default port.
func canonicalHostPort(host, scheme string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	def := ":80"
	if scheme == "https" {
		def = ":443"
	}
	return strings.TrimSuffix(host, def)
}

// preSessionHostRefusal explains why the request's Host is not one the public
// POSTs answer to, or returns "" when it is.
func (a *API) preSessionHostRefusal(r *http.Request) string {
	if scheme, host, ok := a.publicOrigin(); ok {
		if canonicalHostPort(r.Host, scheme) != canonicalHostPort(host, scheme) {
			return "this server is reached at its public origin (server.public_origin); use that address"
		}
		return ""
	}
	if a.auth != nil && a.auth.Secure {
		return ""
	}
	hostname := r.Host
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		hostname = h
	}
	hostname = strings.Trim(strings.ToLower(hostname), "[]")
	if ip := net.ParseIP(hostname); hostname == "localhost" || strings.HasSuffix(hostname, ".localhost") || (ip != nil && ip.IsLoopback()) {
		return ""
	}
	return "sign-in over plain HTTP is accepted only at a loopback address unless server.public_origin names this server's address"
}

// sameOrigin reports whether the Origin header names exactly this server's own
// origin: server.public_origin when set, otherwise the scheme the deployment
// serves (https under TLS) and the request's Host. A missing, "null" or
// different Origin is not the same origin.
func (a *API) sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || origin == "null" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if scheme, host, ok := a.publicOrigin(); ok {
		return strings.EqualFold(u.Scheme, scheme) &&
			canonicalHostPort(u.Host, scheme) == canonicalHostPort(host, scheme)
	}
	scheme := "http"
	if a.auth != nil && a.auth.Secure {
		scheme = "https"
	}
	return strings.EqualFold(u.Scheme, scheme) && strings.EqualFold(u.Host, r.Host)
}

func localUsername(raw string) (string, bool) { return auth.NormalizeLocalUsername(raw) }

// checkPassphrase applies the passphrase policy: valid UTF-8, at least 12
// characters, not blank, not the user name. There is no breached-password list
// in this repository, so none is consulted.
func checkPassphrase(pass []byte, username string) error {
	switch {
	case len(pass) > maxPassphraseBytes:
		return errors.New("the passphrase is too long")
	case !utf8.Valid(pass):
		return errors.New("the passphrase must be valid text")
	case utf8.RuneCount(pass) < minPassphraseRunes:
		return errors.New("the passphrase must be at least 12 characters")
	case len(bytes.TrimSpace(pass)) == 0:
		return errors.New("the passphrase must not be blank")
	case username != "" && bytes.EqualFold(pass, []byte(username)):
		return errors.New("the passphrase must not be the user name")
	}
	return nil
}

func idempotencyKeyOK(key string) bool {
	if key == "" || len(key) > maxIdempotencyKey {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e {
			return false
		}
	}
	return true
}

// claimDigest recognizes a claim's own retry: the Idempotency-Key, the user
// name and the setup secret's hash. It holds neither secret and cannot be used
// to search for a passphrase.
func claimDigest(key, username string, code []byte) string {
	canonical, ok := firstrun.Normalize(code)
	if !ok {
		canonical = make([]byte, firstrun.SecretSymbols)
	}
	defer secret.Wipe(canonical)
	buf := []byte(claimDigestDomain + key + "\x00" + username + "\x00" + firstrun.Hash(canonical))
	defer secret.Wipe(buf)
	return crypto.SHA256Hex(buf)
}

func changeDigest(key, subject string) string {
	return crypto.SHA256Hex([]byte(changeDigestDomain + subject + "\x00" + key))
}

// hashAndSealPassphrase hashes the passphrase within a hashing slot (busy when
// none is free) and seals the encoded hash under the tenant's key, bound to the
// tenant and subject. Only the sealed bytes leave this function.
func (a *API) hashAndSealPassphrase(ctx context.Context, tenantID, subject string, pass []byte) (prepared orchestrator.PreparedLocalCredential, busy bool, err error) {
	return a.hashAndSealPassphraseForEvent(ctx, tenantID, subject, pass, projections.LocalCredentialSetEventBoundSchemaVersion, events.NewID())
}

func (a *API) hashAndSealPassphraseForEvent(ctx context.Context, tenantID, subject string, pass []byte, format int, eventID string) (prepared orchestrator.PreparedLocalCredential, busy bool, err error) {
	l := a.localSignIn
	if l.cfg.Seal == nil {
		return prepared, false, errors.New("api: local sign-in has no key custody to seal the credential")
	}
	var encoded []byte
	var hashErr error
	if !l.withSlot(func() { encoded, hashErr = crypto.HashArgon2id(pass, l.cfg.HashParams) }) {
		return prepared, true, nil
	}
	defer secret.Wipe(encoded)
	if hashErr != nil {
		return prepared, false, hashErr
	}
	prepared.EventID = eventID
	aad, err := projections.LocalCredentialSealAAD(tenantID, subject, format, prepared.EventID)
	if err != nil {
		return prepared, false, err
	}
	prepared.SealedHash, err = l.cfg.Seal(ctx, tenantID, encoded, aad)
	return prepared, false, err
}

// credentialHash returns the Argon2id hash of a stored credential, opened from
// its sealed form (or read directly from a schema 1 record). The caller wipes it.
func (a *API) credentialHash(ctx context.Context, tenantID, subject string, cred store.LocalCredential) ([]byte, error) {
	if !cred.ValidSource() {
		return nil, errors.New("api: invalid local credential source")
	}
	if cred.SourceSchema == 1 {
		return []byte(cred.Hash), nil
	}
	if a.localSignIn.cfg.Open == nil {
		return nil, errors.New("api: local sign-in has no key custody to open the credential")
	}
	aad, err := projections.LocalCredentialSealAAD(tenantID, subject, cred.SourceSchema, cred.SourceEventID)
	if err != nil {
		return nil, err
	}
	return a.localSignIn.cfg.Open(ctx, tenantID, cred.SealedHash, aad)
}

func (a *API) writeHashBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	a.writeProblem(w, problem.New(http.StatusTooManyRequests, "too many sign-ins are being checked right now; try again in a moment"))
}

func (a *API) writeThrottled(w http.ResponseWriter, until, now time.Time) {
	wait := until.Sub(now)
	if wait < time.Second {
		wait = time.Second
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(wait.Round(time.Second)/time.Second)))
	a.writeProblem(w, problem.New(http.StatusTooManyRequests, "too many failed attempts; try again later"))
}

// blockedUntil is the latest end of the blocks on the given counters.
func (a *API) localBlockedUntil(ctx context.Context, tenantID string, now time.Time, counters ...[2]string) (time.Time, error) {
	var latest time.Time
	for _, c := range counters {
		until, err := a.store.LocalSigninBlockedUntil(ctx, tenantID, c[0], c[1], now)
		if err != nil {
			return time.Time{}, err
		}
		if until.After(latest) {
			latest = until
		}
	}
	return latest, nil
}

// noteFailureSummary counts a failure toward the hourly summary and appends the
// summary event when it is due. A failure is never an event on its own. It runs
// on the accounting context, and its error is the caller's to answer.
func (a *API) noteFailureSummary(ctx context.Context, tenantID, kind string, now time.Time) error {
	scope := store.LocalScopeSummaryLogin
	if kind == "claim" {
		scope = store.LocalScopeSummaryClaim
	}
	count, since, due, err := a.store.TakeLocalSigninFailureSummary(ctx, tenantID, scope, now, localSummaryEvery)
	if err != nil {
		return err
	}
	if !due {
		return nil
	}
	return a.orch.RecordLocalSignInFailuresSummary(ctx, tenantID, kind, count, since, now)
}

// accountingContext detaches bookkeeping from the request: a client that
// disconnects while a hash is being checked still has its attempt recorded.
func accountingContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), localAccountingTimeout)
}

// claimPeerIsLoopback is the judge of setup.claim_loopback_only: the TCP peer
// is a loopback address and the request carries no forwarding header. A header
// is never trusted as the peer address. A local proxy that strips every such
// header must exclude this route because its TCP peer also appears local.
func claimPeerIsLoopback(r *http.Request) bool {
	for _, h := range []string{"X-Forwarded-For", "Forwarded", "X-Real-IP", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		if len(r.Header.Values(h)) > 0 {
			return false
		}
	}
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && addr.Unmap().IsLoopback()
}

// setupClaim serves POST /setup/claim: the one-time setup code, a user name and
// a passphrase make the first administrator and sign them in.
//
// The code is verified first (one SHA-256 and a constant-time compare), so a
// correct code always proceeds whatever the throttles say. Only failures are
// counted, per source network, and a source over its budget gets 429 for a wrong
// code. There is no install-wide budget: it could only deny the real claim.
func (a *API) setupClaim(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.requireSameOriginJSON(w, r) {
		return
	}
	ctx, l := r.Context(), a.localSignIn
	now := l.now()
	// setup.claim_loopback_only is judged first and costs no one a budget: a
	// refused remote request never counts against the real claim.
	if l.cfg.ClaimLoopbackOnly && !claimPeerIsLoopback(r) {
		a.writeProblem(w, problem.New(http.StatusForbidden, "setup is accepted only from this machine (setup.claim_loopback_only); open the setup link on the host itself, not through a proxy"))
		return
	}
	// Only the per-source budgets can refuse a request here. The global ceiling is
	// applied after a code is found wrong, so a correct code is never refused by
	// other sources' traffic.
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{SourceOnly: true}) {
		return
	}
	if l.failed {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "setup is unavailable"))
		return
	}
	state, err := a.setupStatus(ctx)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "setup is unavailable"))
		return
	}
	if state != "unclaimed" && state != "claimed" {
		a.writeProblem(w, problem.New(http.StatusNotFound, "no such resource"))
		return
	}
	source := specialRouteSource(requestClientIP(r))
	tenantID, count, err := a.store.SoleTenantID(ctx)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "setup is unavailable"))
		return
	}
	var req setupClaimRequest
	if err := DecodeSignInBody(w, r, &req); err != nil {
		req.Code.Wipe()
		req.Passphrase.Wipe()
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid setup request: it takes code, username, passphrase and, if you want, email, and nothing else"))
		return
	}
	defer req.Code.Wipe()
	defer req.Passphrase.Wipe()
	idemKey := r.Header.Get("Idempotency-Key")
	if !idempotencyKeyOK(idemKey) {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required"))
		return
	}
	username, ok := localUsername(req.Username)
	if !ok {
		a.writeError(w, errStatus(http.StatusUnprocessableEntity, "the user name must be 3 to 64 letters, digits or . _ @ -"))
		return
	}
	if err := checkPassphrase(req.Passphrase, username); err != nil {
		a.writeError(w, errStatusFrom(http.StatusUnprocessableEntity, err))
		return
	}
	email := strings.TrimSpace(req.Email)
	if !invitationEmailOK(email) {
		a.writeError(w, errStatus(http.StatusUnprocessableEntity, "that is not one mail address; correct it or leave the field empty"))
		return
	}
	if count != 1 {
		// No install is waiting yet: indistinguishable from a wrong code.
		a.writeProblem(w, problem.New(http.StatusUnauthorized, localClaimFailureDetail))
		return
	}
	digest := claimDigest(idemKey, username, req.Code)
	failed := func() { a.refuseClaimCode(ctx, w, r, tenantID, store.LocalScopeClaimSource, source, now) }
	if state == "claimed" {
		a.claimOnClaimedInstall(ctx, w, tenantID, digest, failed)
		return
	}
	if _, ok, err := a.store.VerifySetupSecret(ctx, tenantID, req.Code, now); err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "setup is unavailable"))
		return
	} else if !ok {
		failed()
		return
	}
	sealed, busy, err := a.hashAndSealPassphraseForEvent(ctx, tenantID, username, req.Passphrase, projections.LocalCredentialGrantSchemaVersion, projections.InstallClaimEventID(tenantID))
	switch {
	case busy:
		a.writeHashBusy(w)
		return
	case err != nil:
		a.writeError(w, err)
		return
	}
	defer secret.Wipe(sealed.SealedHash)
	err = a.orch.ClaimInstall(ctx, orchestrator.ClaimInstallInput{
		TenantID: tenantID, Username: username, Email: email, Presented: req.Code,
		Credential: sealed, ClaimDigest: digest, Now: l.now,
	})
	switch {
	case errors.Is(err, orchestrator.ErrClaimRefused):
		failed()
		return
	case errors.Is(err, orchestrator.ErrInstallAlreadyClaimed):
		a.claimOnClaimedInstall(ctx, w, tenantID, digest, failed)
		return
	case errors.Is(err, orchestrator.ErrClaimUserNameTaken):
		a.writeError(w, errStatus(http.StatusConflict, "that user name is already in use"))
		return
	case err != nil:
		a.writeError(w, err)
		return
	}
	if l.cfg.LinkFile != "" {
		_ = firstrun.MarkClaimed(l.cfg.LinkFile)
	}
	if err := a.issueLocalSession(w, r, tenantID, username, []string{"admin"}, now, "", sealed.EventID); err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, localSignInResponse{Status: "claimed"})
}

// refuseClaimCode answers a code that was not accepted: 429 while the source
// network is over its failure budget, otherwise the one generic 401 and the
// failure counted. The two never reveal why the code failed.
func (a *API) refuseClaimCode(ctx context.Context, w http.ResponseWriter, r *http.Request, tenantID, scope, source string, now time.Time) {
	a.refuseClaimCodeWith(ctx, w, r, tenantID, scope, source, now, localClaimFailureDetail)
}

func (a *API) refuseClaimCodeWith(ctx context.Context, w http.ResponseWriter, r *http.Request, tenantID, scope, source string, now time.Time, detail string) {
	// A wrong code is the only request the process-protecting global ceiling may
	// refuse; it is checked before any database write.
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{GlobalOnly: true}) {
		return
	}
	until, err := a.store.LocalSigninBlockedUntil(ctx, tenantID, scope, source, now)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "setup is unavailable"))
		return
	}
	if until.After(now) {
		a.writeThrottled(w, until, now)
		return
	}
	acct, cancel := accountingContext(ctx)
	defer cancel()
	if _, err := a.store.NoteLocalSigninFailure(acct, tenantID, scope, source, now, localThrottleWindow, localClaimSourceLimit); err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "setup is unavailable"))
		return
	}
	if err := a.noteFailureSummary(acct, tenantID, "claim", now); err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "setup is unavailable"))
		return
	}
	a.writeProblem(w, problem.New(http.StatusUnauthorized, detail))
}

// claimOnClaimedInstall answers a claim that arrives after the install is
// claimed. The claim's own retry (same Idempotency-Key, user name and code) is
// told so and has no second effect; anything else gets the generic 401. Neither mints a session.
func (a *API) claimOnClaimedInstall(ctx context.Context, w http.ResponseWriter, tenantID, digest string, failed func()) {
	_, stored, found, err := a.store.InstallClaimState(ctx, tenantID)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "setup is unavailable"))
		return
	}
	if found && stored != "" && crypto.ConstantTimeEqual([]byte(stored), []byte(digest)) {
		a.writeJSON(w, http.StatusOK, localSignInResponse{Status: "already_set_up"})
		return
	}
	// Not the claim's own retry: the same body as a wrong, expired or consumed
	// code, so a caller learns nothing about which it was.
	failed()
}

// localReauthentication binds a fresh sign-in to the local principal already
// in the browser. An ordinary login has no prior identity constraint. Neither
// path gets a new session without completing credential verification.
func (a *API) localReauthentication(w http.ResponseWriter, r *http.Request, tenant, policyID string) (auth.Session, bool) {
	values := r.Header.Values("X-Trstctl-Reauthenticate")
	if len(values) == 0 {
		return auth.Session{}, true
	}
	if !a.enforceCSRFAnyMethod(w, r) {
		return auth.Session{}, false
	}
	session, ok := a.sessionFrom(r)
	if len(values) != 1 || values[0] != "1" || hasTokenAuthHeader(r) || !ok ||
		session.Source != "local" || session.Subject == "" || session.ID == "" ||
		session.TenantID != tenant || session.LocalPolicyID != policyID {
		a.writeProblem(w, problem.New(http.StatusUnauthorized, localLoginFailureDetail))
		return auth.Session{}, false
	}
	return session, true
}

// issueLocalSession mints the browser session of a verified local sign-in
// through the shared session issuer, and sets the session and CSRF cookies.
func (a *API) issueLocalSession(w http.ResponseWriter, r *http.Request, tenantID, subject string, roles []string, now time.Time, policyID, revision string) error {
	return a.issueLocalSessionForCredential(w, r, auth.SignIn{Subject: subject, TenantID: tenantID, Roles: roles, AuthTime: now, Source: "local", LocalPolicyID: policyID, LocalCredentialRevision: revision}, false)
}

func (a *API) issueLocalSessionForCredential(w http.ResponseWriter, r *http.Request, signIn auth.SignIn, recordLogin bool) error {
	csrf, err := auth.RandomState()
	if err != nil {
		return err
	}
	token, err := a.auth.Sessions.IssueSignIn(r.Context(), signIn)
	if errors.Is(err, store.ErrLocalCredentialChanged) || errors.Is(err, store.ErrLocalSigninDisabled) {
		return errStatus(http.StatusUnauthorized, localLoginFailureDetail)
	}
	if err != nil {
		return err
	}
	if recordLogin {
		if err := a.orch.RecordLocalSignIn(r.Context(), signIn.TenantID, signIn.Subject, signIn.AuthTime); err != nil {
			return err
		}
	}
	a.setSessionCookie(w, token)
	a.setCSRFCookie(w, csrf)
	a.setDeviceCookie(w, r, signIn.TenantID, signIn.Subject, signIn.LocalCredentialRevision, signIn.AuthTime)
	a.noteBrowserSignIn(r, signIn.TenantID, signIn.Subject)
	return nil
}

// invalidAccountSubject stands in for a user name that is not a valid name, so a
// malformed name costs the same database work as a well-formed one.
const invalidAccountSubject = "\x00invalid"

// standInOpen opens the stand-in hash from its sealed form under the tenant's
// key, sealing it first when the tenant has none yet (or when the kept blob no
// longer opens, after a key change). Every sign-in calls it before it branches on
// the name, so a known and an unknown name cost the same key-custody work. The
// caller wipes the result.
func (a *API) standInOpen(ctx context.Context, tenantID string) ([]byte, error) {
	l := a.localSignIn
	if l.cfg.Seal == nil || l.cfg.Open == nil {
		return nil, errors.New("api: local sign-in has no key custody")
	}
	aad := projections.LocalCredentialAAD(tenantID, invalidAccountSubject)
	l.standInMu.Lock()
	defer l.standInMu.Unlock()
	if l.standInTenant == tenantID && len(l.standInSealed) > 0 {
		if opened, err := l.cfg.Open(ctx, tenantID, l.standInSealed, aad); err == nil {
			return opened, nil
		}
	}
	sealed, err := l.cfg.Seal(ctx, tenantID, l.dummy, aad)
	if err != nil {
		return nil, err
	}
	opened, err := l.cfg.Open(ctx, tenantID, sealed, aad)
	if err != nil {
		return nil, err
	}
	l.standInTenant, l.standInSealed = tenantID, sealed
	return opened, nil
}

// authLocalLogin serves POST /auth/local/login. Every failure of the
// credential, whatever its cause, answers the same generic 401 and costs the
// same hashing, key-custody and database work, for a known name or not.
//
// A browser that has signed in before presents a device cookie; its attempts are
// judged by that device's own backoff (two free failures, then 1, 2, 4 ... up to
// 15 minutes) and are never refused because of anyone else's failures. Every
// attempt without a valid device cookie for the account shares one budget of real
// verifications across all networks (LocalCookielessLimit per
// LocalCookielessWindow); beyond it they get the generic 401 through the
// stand-in, a correct passphrase included. An install with no local credential
// answers 401 at once: nothing there can be signed in, and /auth/methods already
// says so.
func (a *API) authLocalLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.requireSameOriginJSON(w, r) {
		return
	}
	ctx, l := r.Context(), a.localSignIn
	now := l.now()
	// A device cookie with a valid MAC is judged by its own limiter key, so the
	// in-memory per-source and global budgets other clients spend never refuse it.
	// Whether it fits the account is checked once the user name is known.
	dev := a.presentedDeviceCookie(r, now)
	abuse := specialRouteAbuseRequest{}
	if dev != nil {
		abuse = specialRouteAbuseRequest{Family: "signin_device", Source: dev.ID}
	}
	if !a.allowSpecialRouteRequest(w, r, abuse) {
		return
	}
	if l.failed {
		// No stand-in hash: answering unknown users fast would reveal which exist.
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "sign-in is unavailable"))
		return
	}
	var req localLoginRequest
	if err := DecodeSignInBody(w, r, &req); err != nil {
		req.Passphrase.Wipe()
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid sign-in request"))
		return
	}
	defer req.Passphrase.Wipe()
	username, nameOK := localUsername(req.Username)
	tenantID, tenantOK, err := a.localAccountsTenant(ctx, a.namedOrganization(r, req.Organization))
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "sign-in is unavailable"))
		return
	}
	if !tenantOK {
		a.writeProblem(w, problem.New(http.StatusUnauthorized, localLoginFailureDetail))
		return
	}
	// A stopped organization refuses every passphrase, so say why before one is checked.
	if err := a.store.ProjectionTenantStopped(ctx, tenantID); err != nil {
		a.writeError(w, err)
		return
	}
	policy, err := a.store.LocalSigninPolicyFor(ctx, tenantID)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "sign-in is unavailable"))
		return
	}
	if !policy.Enabled {
		a.writeProblem(w, problem.New(http.StatusUnauthorized, localLoginFailureDetail))
		return
	}
	prior, allowed := a.localReauthentication(w, r, tenantID, policy.LastDisabledID)
	if !allowed {
		return
	}
	if prior.Subject != "" && (!nameOK || prior.Subject != username) {
		a.writeProblem(w, problem.New(http.StatusUnauthorized, localLoginFailureDetail))
		return
	}
	source := specialRouteSource(requestClientIP(r))
	lookupName := invalidAccountSubject
	if nameOK {
		lookupName = username
	}
	accountKey := privacy.SubjectRef(tenantID, lookupName)
	cred, haveCred, err := a.store.LocalCredentialFor(ctx, tenantID, lookupName)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "sign-in is unavailable"))
		return
	}
	device := nameOK && haveCred && dev.fits(accountKey, cred.Revision())
	pairKey := networkPairKey(accountKey, source)
	if device {
		pairKey = devicePairKey(accountKey, dev.ID)
	} else {
		until, err := a.localBlockedUntil(ctx, tenantID, now, [2]string{store.LocalScopeLoginSource, source})
		if err != nil {
			a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "sign-in is unavailable"))
			return
		}
		if until.After(now) {
			a.writeThrottled(w, until, now)
			return
		}
	}
	cookieless := !device

	// One hashing slot covers the reservation and the verification. Whether this
	// request verifies the real credential or the stand-in (an unknown name, a
	// malformed name, a pair in backoff, a spent cookieless budget and a parallel
	// request of the same pair all verify the stand-in) is decided atomically in
	// the database, so no two requests of one pair verify the real hash at once.
	// Either way the request opens one sealed value under the tenant's key first.
	var real, verified bool
	var beginErr, custodyErr error
	if !l.withSlot(func() {
		real, beginErr = a.store.BeginLocalVerification(ctx, tenantID, accountKey, pairKey, cookieless, now,
			localVerifyHold, LocalCookielessWindow, LocalCookielessLimit)
		if beginErr != nil {
			return
		}
		if real && haveCred && nameOK {
			stored, err := a.credentialHash(ctx, tenantID, username, cred)
			if err != nil {
				custodyErr = err
				return
			}
			verified, _ = crypto.VerifyArgon2id(stored, req.Passphrase)
			secret.Wipe(stored)
			return
		}
		stored, err := a.standInOpen(ctx, tenantID)
		if err != nil {
			custodyErr = err
			return
		}
		if l.cfg.OnDummyVerify != nil {
			l.cfg.OnDummyVerify()
		}
		_, _ = crypto.VerifyArgon2id(stored, req.Passphrase)
		secret.Wipe(stored)
	}) {
		a.writeHashBusy(w)
		return
	}
	// Accounting runs on a context detached from the request, so a client that
	// hangs up while the hash is being checked is still counted.
	acct, cancel := accountingContext(ctx)
	defer cancel()
	unavailable := func() { a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "sign-in is unavailable")) }
	if beginErr != nil {
		unavailable()
		return
	}
	if custodyErr != nil {
		// The check could not be made: nothing is counted, and the person is not
		// told their passphrase was wrong.
		if real {
			_ = a.store.FinishLocalVerification(acct, tenantID, accountKey, pairKey, cookieless, store.LocalVerifyAbandoned, now)
		}
		unavailable()
		return
	}

	var roles []string
	if verified {
		var ok bool
		if roles, ok = a.localMemberRoles(acct, tenantID, username); !ok {
			verified = false
		}
	}
	if real {
		outcome := store.LocalVerifyFailed
		if verified {
			outcome = store.LocalVerifySucceeded
		}
		if err := a.store.FinishLocalVerification(acct, tenantID, accountKey, pairKey, cookieless, outcome, now); err != nil {
			unavailable()
			return
		}
	}
	if !verified {
		if !device {
			if _, err := a.store.NoteLocalSigninFailure(acct, tenantID, store.LocalScopeLoginSource, source, now, localThrottleWindow, localLoginSourceLimit); err != nil {
				unavailable()
				return
			}
		}
		if err := a.noteFailureSummary(acct, tenantID, "login", now); err != nil {
			unavailable()
			return
		}
		a.writeProblem(w, problem.New(http.StatusUnauthorized, localLoginFailureDetail))
		return
	}
	signIn := auth.SignIn{Subject: username, TenantID: tenantID, Roles: roles, AuthTime: now, Source: "local",
		LocalPolicyID: policy.LastDisabledID, LocalCredentialRevision: cred.Revision()}
	if err := a.issueLocalSessionForCredential(w, r, signIn, true); err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, localSignInResponse{Status: "ok"})
}

// localMemberRoles reports whether username may sign in locally: an active
// member bound to the local source (never one that belongs to an identity
// provider, offboarded, or erased), and the roles the member record names.
func (a *API) localMemberRoles(ctx context.Context, tenantID, username string) ([]string, bool) {
	roles, status, bound, found, pending, err := a.store.MemberSessionAuthorityWithSource(ctx, tenantID, username)
	if err != nil || !found || pending || status != "active" || bound != "local" {
		return nil, false
	}
	if denied, err := a.store.MemberOffboardStatus(ctx, tenantID, username); err != nil || denied {
		return nil, false
	}
	return roles, true
}

// NormalizeLocalUsername is the user-name rule of the local sign-in (lower
// case, 3 to 64 letters, digits and . _ @ -), for host-side commands that name
// an account.
func NormalizeLocalUsername(raw string) (string, bool) { return localUsername(raw) }

// LocalChangeDigest is the digest a passphrase change with this Idempotency-Key
// records on the credential. Tests use it to stage a change that committed but
// did not finish; nothing else needs it.
func LocalChangeDigest(key, subject string) string { return changeDigest(key, subject) }
