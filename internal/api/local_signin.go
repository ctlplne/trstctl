// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/firstrun"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

// This file serves the first-administrator claim (POST /setup/claim) and the
// local sign-in (POST /auth/local/login). Both are public, pre-session routes
// registered outside the route registry, like /auth/*. They are the only way a
// person gets a session without an identity provider, so they are deliberately
// small: every failure of a credential answers the same generic 401, failures
// are counted in the database (never one event each), and the memory-hard hash
// is bounded.

const (
	// localClaimSourceLimit and localClaimGlobalLimit are the failed-claim
	// budgets per source network and per install in one localThrottleWindow.
	localClaimSourceLimit = 10
	localClaimGlobalLimit = 100
	// localLoginSourceLimit is the failed-sign-in budget per source network.
	localLoginSourceLimit = 30
	localThrottleWindow   = 10 * time.Minute
	// localSummaryEvery is how often failures are summarized into one event.
	localSummaryEvery = time.Hour
	// localStepUpWindow is how recent a sign-in must be to change the passphrase.
	localStepUpWindow = 15 * time.Minute

	// DefaultLocalMaxConcurrentHashes bounds concurrent Argon2id hashing: each
	// hash holds 64 MiB, so this is a memory ceiling, not a throughput knob.
	DefaultLocalMaxConcurrentHashes = 4

	minPassphraseRunes = 12
	maxPassphraseBytes = 512
	minUsernameRunes   = 3
	maxUsernameRunes   = 64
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
	if seed, err := crypto.RandomBytes(24); err == nil {
		l.dummy, _ = crypto.HashArgon2id(seed, l.cfg.HashParams)
		secret.Wipe(seed)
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

// localSecret carries a passphrase or setup code as wiped bytes, decoded
// without a Go string (see ldapPassword).
type localSecret = ldapPassword

type setupClaimRequest struct {
	Code       localSecret `json:"code"`
	Username   string      `json:"username"`
	Passphrase localSecret `json:"passphrase"`
}

type localLoginRequest struct {
	Username   string      `json:"username"`
	Passphrase localSecret `json:"passphrase"`
}

type localSignInResponse struct {
	Status string `json:"status"`
}

// requireSameOriginJSON is the pre-session CSRF defense for the two public
// POSTs, which have no session cookie to double-submit against. A cross-site
// form or script cannot make a request that is JSON, carries this server's own
// Origin, and (when the browser says) is Sec-Fetch-Site same-origin.
func (a *API) requireSameOriginJSON(w http.ResponseWriter, r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		a.writeProblem(w, problem.New(http.StatusUnsupportedMediaType, "content type must be application/json"))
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

// sameOrigin reports whether the Origin header names exactly this request's
// own origin: the scheme the deployment serves (https under TLS) and the
// request's Host. A missing, "null" or different Origin is not the same origin.
func (a *API) sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || origin == "null" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	scheme := "http"
	if a.auth != nil && a.auth.Secure {
		scheme = "https"
	}
	return strings.EqualFold(u.Scheme, scheme) && strings.EqualFold(u.Host, r.Host)
}

// localUsername normalizes a user name to the member subject it names: lower
// case, 3 to 64 characters of letters, digits and . _ @ -, never in the
// control plane's reserved namespace.
func localUsername(raw string) (string, bool) {
	name := strings.ToLower(strings.TrimSpace(raw))
	n := utf8.RuneCountInString(name)
	if n < minUsernameRunes || n > maxUsernameRunes || auth.ReservedSubject(name) {
		return "", false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '_', c == '@', c == '-':
		default:
			return "", false
		}
	}
	return name, true
}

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

// hashPassphrase hashes within a hashing slot, or reports that none is free.
func (a *API) hashPassphrase(pass []byte) (hash string, busy bool, err error) {
	if !a.localSignIn.acquire() {
		return "", true, nil
	}
	defer a.localSignIn.release()
	encoded, err := crypto.HashArgon2id(pass, a.localSignIn.cfg.HashParams)
	if err != nil {
		return "", false, err
	}
	defer secret.Wipe(encoded)
	return string(encoded), false, nil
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
// summary event when it is due. A failure is never an event on its own.
func (a *API) noteFailureSummary(ctx context.Context, tenantID, kind string, now time.Time) {
	scope := store.LocalScopeSummaryLogin
	if kind == "claim" {
		scope = store.LocalScopeSummaryClaim
	}
	count, since, due, err := a.store.TakeLocalSigninFailureSummary(ctx, tenantID, scope, now, localSummaryEvery)
	if err != nil || !due {
		return
	}
	_ = a.orch.RecordLocalSignInFailuresSummary(ctx, tenantID, kind, count, since, now)
}

// setupClaim serves POST /setup/claim: the one-time setup code, a user name and
// a passphrase make the first administrator and sign them in.
func (a *API) setupClaim(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{}) {
		return
	}
	if !a.requireSameOriginJSON(w, r) {
		return
	}
	ctx, l := r.Context(), a.localSignIn
	now := l.now()
	state, err := a.setupStatus(ctx)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "setup is unavailable"))
		return
	}
	if state != "unclaimed" && state != "claimed" {
		a.writeProblem(w, problem.New(http.StatusNotFound, "no such resource"))
		return
	}
	tenantID, count, err := a.store.SoleTenantID(ctx)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "setup is unavailable"))
		return
	}
	source := specialRouteSource(requestClientIP(r))
	if count == 1 {
		until, err := a.localBlockedUntil(ctx, tenantID, now,
			[2]string{store.LocalScopeClaimSource, source}, [2]string{store.LocalScopeClaimGlobal, ""})
		if err != nil {
			a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "setup is unavailable"))
			return
		}
		if until.After(now) {
			a.writeThrottled(w, until, now)
			return
		}
	}
	var req setupClaimRequest
	if err := decodeLDAPAuthBody(w, r, &req); err != nil {
		req.Code.wipe()
		req.Passphrase.wipe()
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid setup request"))
		return
	}
	defer req.Code.wipe()
	defer req.Passphrase.wipe()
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
		a.writeError(w, errStatus(http.StatusUnprocessableEntity, err.Error()))
		return
	}
	if count != 1 {
		// No install is waiting yet: indistinguishable from a wrong code.
		a.writeProblem(w, problem.New(http.StatusUnauthorized, localClaimFailureDetail))
		return
	}
	digest := claimDigest(idemKey, username, req.Code)
	failed := func() {
		a.noteClaimFailure(ctx, tenantID, source, now)
		a.writeProblem(w, problem.New(http.StatusUnauthorized, localClaimFailureDetail))
	}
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
	hash, busy, err := a.hashPassphrase(req.Passphrase)
	switch {
	case busy:
		a.writeHashBusy(w)
		return
	case err != nil:
		a.writeError(w, err)
		return
	}
	err = a.orch.ClaimInstall(ctx, orchestrator.ClaimInstallInput{
		TenantID: tenantID, Username: username, Presented: req.Code,
		PassphraseHash: hash, ClaimDigest: digest, Now: now,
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
	if err := a.issueLocalSession(w, r, tenantID, username, []string{"admin"}, now); err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, localSignInResponse{Status: "claimed"})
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

// noteClaimFailure counts one failed claim per source network and per install
// and toward the hourly summary. It never changes the setup secret.
func (a *API) noteClaimFailure(ctx context.Context, tenantID, source string, now time.Time) {
	_, _ = a.store.NoteLocalSigninFailure(ctx, tenantID, store.LocalScopeClaimSource, source, now, localThrottleWindow, localClaimSourceLimit)
	_, _ = a.store.NoteLocalSigninFailure(ctx, tenantID, store.LocalScopeClaimGlobal, "", now, localThrottleWindow, localClaimGlobalLimit)
	a.noteFailureSummary(ctx, tenantID, "claim", now)
}

// issueLocalSession mints the browser session of a verified local sign-in
// through the shared session issuer, and sets the session and CSRF cookies.
func (a *API) issueLocalSession(w http.ResponseWriter, r *http.Request, tenantID, subject string, roles []string, now time.Time) error {
	token, err := a.auth.Sessions.IssueSignIn(r.Context(), auth.SignIn{
		Subject: subject, TenantID: tenantID, Roles: roles, AuthTime: now, Source: auth.LoginSource("local"),
	})
	if err != nil {
		return err
	}
	a.setSessionCookie(w, token)
	csrf, err := auth.RandomState()
	if err != nil {
		return err
	}
	a.setCSRFCookie(w, csrf)
	a.noteBrowserSignIn(r, tenantID, subject)
	return nil
}

// authLocalLogin serves POST /auth/local/login. Every failure of the
// credential, whatever its cause, answers the same generic 401 and costs the
// same hashing work.
func (a *API) authLocalLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{}) {
		return
	}
	if !a.requireSameOriginJSON(w, r) {
		return
	}
	ctx, l := r.Context(), a.localSignIn
	now := l.now()
	var req localLoginRequest
	if err := decodeLDAPAuthBody(w, r, &req); err != nil {
		req.Passphrase.wipe()
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid sign-in request"))
		return
	}
	defer req.Passphrase.wipe()
	username, nameOK := localUsername(req.Username)
	tenantID, tenantOK, err := a.store.LocalSignInTenant(ctx)
	if err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "sign-in is unavailable"))
		return
	}
	source := specialRouteSource(requestClientIP(r))
	accountKey := ""
	if tenantOK && nameOK {
		accountKey = privacy.SubjectRef(tenantID, username)
	}
	if tenantOK {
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

	// Look the account up, and decide whether this request verifies a real
	// credential or the stand-in. An unknown account, a malformed user name and
	// an account in backoff all verify the stand-in, so they cost the same.
	var cred store.LocalCredential
	haveCred, inBackoff := false, false
	if tenantOK && nameOK {
		if cred, haveCred, err = a.store.LocalCredentialFor(ctx, tenantID, username); err != nil {
			a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "sign-in is unavailable"))
			return
		}
		if haveCred {
			until, err := a.localBlockedUntil(ctx, tenantID, now, [2]string{store.LocalScopeAccount, accountKey})
			if err != nil {
				a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "sign-in is unavailable"))
				return
			}
			inBackoff = until.After(now)
		}
	}
	if !l.acquire() {
		a.writeHashBusy(w)
		return
	}
	verified := false
	if haveCred && !inBackoff {
		verified, _ = crypto.VerifyArgon2id([]byte(cred.Hash), req.Passphrase)
	} else {
		if l.cfg.OnDummyVerify != nil {
			l.cfg.OnDummyVerify()
		}
		_, _ = crypto.VerifyArgon2id(l.dummy, req.Passphrase)
	}
	l.release()

	var roles []string
	if verified {
		var ok bool
		if roles, ok = a.localMemberRoles(ctx, tenantID, username); !ok {
			verified = false
		}
	}
	if !verified {
		if tenantOK {
			_, _ = a.store.NoteLocalSigninFailure(ctx, tenantID, store.LocalScopeLoginSource, source, now, localThrottleWindow, localLoginSourceLimit)
			if haveCred && !inBackoff {
				_, _ = a.store.NoteLocalAccountFailure(ctx, tenantID, accountKey, now)
			}
			a.noteFailureSummary(ctx, tenantID, "login", now)
		}
		a.writeProblem(w, problem.New(http.StatusUnauthorized, localLoginFailureDetail))
		return
	}
	if err := a.orch.RecordLocalSignIn(ctx, tenantID, username, now); err != nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "sign-in is unavailable"))
		return
	}
	_ = a.store.ClearLocalSigninFailures(ctx, tenantID, store.LocalScopeAccount, accountKey)
	if err := a.issueLocalSession(w, r, tenantID, username, roles, now); err != nil {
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
