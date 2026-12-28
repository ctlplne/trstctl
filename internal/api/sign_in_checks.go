// SPDX-License-Identifier: BUSL-1.1

// This file asks the source of a sign-in again about a person who is signed in.
// A "no" ends their sessions and rests their own keys; no answer is not a "no",
// and a session goes on for the time the organization set.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// SignInCheckConfig seals what a session keeps to ask its source again, under
// the tenant's key.
type SignInCheckConfig struct {
	Seal func(ctx context.Context, tenantID string, plaintext, aad []byte) ([]byte, error)
	Open func(ctx context.Context, tenantID string, sealed, aad []byte) ([]byte, error)
}

// WithSignInChecks turns on asking again. It needs sessions, a store and an
// orchestrator.
func WithSignInChecks(cfg SignInCheckConfig) Option {
	return func(c *config) { c.signInChecks = &cfg }
}

const (
	// signInClaimHold covers the slowest ask: two requests to a slow provider.
	signInClaimHold = time.Minute
	// signInAskTimeout bounds one ask.
	signInAskTimeout = 25 * time.Second
	// signInFreshAge is how old the last yes may be when a change is made.
	signInFreshAge = 10 * time.Second
	// signInRetry is how soon a source that gave no answer is asked again.
	signInRetry = 30 * time.Second
	// signInAskWorkers bounds the background asks that run at once.
	signInAskWorkers = 8
	signInAskBatch   = 200
)

var errProviderSilent = errors.New("api: the source of this sign-in gives no answer")

const providerSilentDetail = "Your identity provider has not answered for too long, so this session waits. " +
	"It goes on as soon as the provider answers again. Ask your administrator if this lasts."

// The sentences for a person whose session the source ended.
var providerEndedDetail = map[string]string{
	auth.AnswerNo: "Your identity provider ended your access: your account was removed or switched off there, " +
		"your session there was ended, or you are no longer in a group that gives access. Ask your administrator.",
	answerExpired: "Your sign-in at your identity provider ran out. Sign in again.",
}

// answerExpired: the source's own session reached its end; nothing says that the
// person lost access.
const answerExpired = "expired"

// signInSourceOf is how one method is asked, and how its groups become roles.
type signInSourceOf struct {
	ask     func(context.Context, *auth.ProviderHold) auth.ProviderAnswer
	resolve func(context.Context, auth.Claims) (string, []string, error)
}

func (a *API) signInSourceFor(ctx context.Context, tenantID, method string, hold *auth.ProviderHold) (signInSourceOf, bool) {
	if a.auth == nil {
		return signInSourceOf{}, false
	}
	if method == "oidc" {
		if !hold.Organization {
			return signInSourceOf{ask: a.auth.AskProvider, resolve: func(ctx context.Context, claims auth.Claims) (string, []string, error) {
				tenant, roles, _, err := a.resolveSharedLogin(ctx, claims)
				return tenant, roles, err
			}}, a.auth.AskProvider != nil
		}
		org, err := a.organizationAuth(ctx, tenantID, organizationSignInLive)
		if err != nil || org.cfg.AskProvider == nil {
			return signInSourceOf{}, false
		}
		return signInSourceOf{ask: org.cfg.AskProvider, resolve: func(_ context.Context, claims auth.Claims) (string, []string, error) {
			return a.resolveLoginTenantWith(claims, org.cfg.ResolveTenant)
		}}, true
	}
	for _, way := range a.auth.Ways {
		if way.Ask != nil && (way.Name == method || slices.Contains(way.AsksFor, method)) {
			return signInSourceOf{ask: way.Ask, resolve: func(_ context.Context, claims auth.Claims) (string, []string, error) {
				return a.resolveLoginTenantWith(claims, way.Resolve)
			}}, true
		}
	}
	return signInSourceOf{}, false
}

// directoryAnswersFor reports a directory that can be asked beside a way.
func (a *API) directoryAnswersFor(method string) bool {
	return a.auth != nil && slices.ContainsFunc(a.auth.Ways, func(way SignInWay) bool {
		return way.Ask != nil && slices.Contains(way.AsksFor, method)
	})
}

func signInTokenAAD(tenantID, sessionHash string) []byte {
	return []byte("sign-in-token\x00" + tenantID + "\x00" + sessionHash)
}

func (a *API) sealHold(ctx context.Context, tenantID, sessionHash string, hold *auth.ProviderHold) ([]byte, error) {
	plain, err := hold.Marshal()
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(plain)
	return a.signInChecks.Seal(ctx, tenantID, plain, signInTokenAAD(tenantID, sessionHash))
}

// trackSignIn asks the source once, right after the sign-in, and keeps what the
// session needs only if that works: a way that cannot be shown to work must not
// end anybody's session later.
func (a *API) trackSignIn(ctx context.Context, claims auth.Claims, tenantID string, roles []string, cookie string) {
	hold := claims.Hold
	if hold == nil && claims.Method != "oidc" && claims.Method != "local" && a.directoryAnswersFor(claims.Method) {
		hold = &auth.ProviderHold{Way: auth.WayDirectory}
	}
	defer hold.Wipe()
	if hold == nil || a.signInChecks == nil || a.store == nil {
		return
	}
	sess, err := a.auth.Sessions.VerifyForLogoutContext(ctx, cookie)
	if err != nil {
		return
	}
	hash := crypto.SHA256Hex([]byte(sess.ID))
	hold.Subject = claims.Subject
	note := store.SignInAnswer{SubjectRef: privacy.SubjectRef(tenantID, claims.Subject), Method: claims.Method,
		Way: hold.Way, Answer: auth.AnswerUnable}
	record := func() {
		note.AskedAt = time.Now()
		if err := a.store.RecordSignInAnswer(ctx, tenantID, note); err != nil {
			slog.Warn("api: the answer about a sign-in was not recorded", slog.String("tenant_id", tenantID), slog.Any("error", err))
		}
	}
	defer record()
	source, ok := a.signInSourceFor(ctx, tenantID, claims.Method, hold)
	if !ok || hold.Way == auth.WayNone {
		note.Way, note.Detail = auth.WayNone, "The identity provider gave nothing to ask it again with."
		return
	}
	askCtx, cancel := context.WithTimeout(ctx, signInAskTimeout)
	defer cancel()
	answer := source.ask(askCtx, hold)
	switch answer.Outcome {
	case auth.AnswerNo:
		note.Way, note.Detail = auth.WayNone, "Asked right after the sign-in, the source answered no, so this way is not used."
		return
	case auth.AnswerUnable:
		note.Way, note.Detail = auth.WayNone, answer.Detail
		return
	}
	setting, err := a.store.SignInCheckSettingFor(ctx, tenantID)
	if err != nil {
		note.Detail = "The session could not be kept for asking again."
		return
	}
	now := time.Now()
	token := store.SignInToken{TenantID: tenantID, SessionHash: hash, SubjectRef: note.SubjectRef, Method: claims.Method,
		Origin: tenantID, Way: hold.Way, Roles: roles, AnsweredAt: now, NextAskAt: now.Add(setting.Interval)}
	if !answer.Expires.IsZero() {
		token.ExpiresAt = &answer.Expires
	}
	// Groups are followed only where a fresh answer carries them: a source that
	// leaves them out must not empty anybody's roles.
	token.GroupsFollowed = answer.GroupsKnown
	if answer.Outcome == auth.AnswerSilent {
		token.NextAskAt, token.SilentSince = now.Add(signInRetry), &now
		note.Answer, note.Detail = auth.AnswerSilent, answer.Detail
	} else {
		note.Answer = auth.AnswerYes
	}
	if token.Sealed, err = a.sealHold(ctx, tenantID, hash, hold); err == nil {
		err = a.store.CreateSignInToken(ctx, token)
	}
	if err != nil {
		note.Answer, note.Detail = auth.AnswerUnable, "The session could not be kept for asking again."
		slog.Error("api: a sign-in token was not kept", slog.String("tenant_id", tenantID), slog.Any("error", err))
	}
}

// checkedSession applies what the source last said to a verified session, and
// asks it first when the time has come or a change is about to be made.
func (a *API) checkedSession(r *http.Request, sess auth.Session) (auth.Session, bool, error) {
	if a.signInChecks == nil || a.store == nil {
		return sess, true, nil
	}
	ctx := r.Context()
	hash := crypto.SHA256Hex([]byte(sess.ID))
	token, err := a.store.SignInTokenFor(ctx, sess.TenantID, hash)
	if err != nil || token == nil {
		return sess, err == nil, err
	}
	setting, err := a.store.SignInCheckSettingFor(ctx, sess.TenantID)
	if err != nil {
		return auth.Session{}, false, err
	}
	now := time.Now()
	change := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
	// A source that is not answering is left to the background asker, so that
	// its silence does not slow every request down.
	due := token.SilentSince == nil && (!now.Before(token.NextAskAt) ||
		now.Sub(token.AnsweredAt) >= setting.Interval || (change && now.Sub(token.AnsweredAt) > signInFreshAge))
	if due {
		// The asking goes on if the browser leaves: a replaced token must be kept.
		if token, err = a.askAndWait(context.WithoutCancel(ctx), sess.TenantID, hash); err != nil {
			return auth.Session{}, false, err
		}
		if token == nil {
			return auth.Session{}, false, nil
		}
	}
	if token.SilentSince != nil && !time.Now().Before(token.SilentSince.Add(setting.Silence)) {
		return auth.Session{}, false, errProviderSilent
	}
	sess.Roles = token.Roles
	return sess, true, nil
}

// askAndWait asks now, or waits for the replica that is asking.
func (a *API) askAndWait(ctx context.Context, tenantID, hash string) (*store.SignInToken, error) {
	asked, err := a.AskSignIn(ctx, tenantID, hash)
	if err != nil {
		return nil, err
	}
	for waited := 0; !asked && waited < 100; waited++ {
		time.Sleep(100 * time.Millisecond)
		token, err := a.store.SignInTokenFor(ctx, tenantID, hash)
		if err != nil || token == nil || !token.ClaimedUntil.After(time.Now()) {
			return token, err
		}
	}
	return a.store.SignInTokenFor(ctx, tenantID, hash)
}

// AskSignIn asks the source of one session and applies the answer. asked is false
// when another replica holds the token.
func (a *API) AskSignIn(ctx context.Context, tenantID, hash string) (asked bool, err error) {
	claim, err := auth.RandomState()
	if err != nil {
		return false, err
	}
	token, err := a.store.ClaimSignInToken(ctx, tenantID, hash, claim, time.Now(), signInClaimHold)
	if err != nil || token == nil {
		return false, err
	}
	setting, err := a.store.SignInCheckSettingFor(ctx, tenantID)
	if err != nil {
		return false, err
	}
	plain, err := a.signInChecks.Open(ctx, tenantID, token.Sealed, signInTokenAAD(tenantID, hash))
	if err != nil {
		return false, err
	}
	defer secret.Wipe(plain)
	var hold auth.ProviderHold
	defer hold.Wipe()
	if err := json.Unmarshal(plain, &hold); err != nil {
		return false, err
	}
	answer := auth.ProviderAnswer{Outcome: auth.AnswerSilent, Detail: "This sign-in way is not available now."}
	source, ok := a.signInSourceFor(ctx, tenantID, token.Method, &hold)
	if ok {
		askCtx, cancel := context.WithTimeout(ctx, signInAskTimeout)
		defer cancel()
		answer = source.ask(askCtx, &hold)
	}
	return true, a.applySignInAnswer(ctx, *token, &hold, source, answer, setting)
}

func (a *API) applySignInAnswer(ctx context.Context, token store.SignInToken, hold *auth.ProviderHold,
	source signInSourceOf, answer auth.ProviderAnswer, setting store.SignInCheckSetting) error {
	now := time.Now()
	note := store.SignInAnswer{SubjectRef: token.SubjectRef, Method: token.Method, Way: token.Way,
		Answer: answer.Outcome, Detail: answer.Detail, AskedAt: now}
	if answer.Outcome == auth.AnswerYes && token.GroupsFollowed && answer.GroupsKnown {
		claims := answer.Claims
		claims.Subject, claims.Method = hold.Subject, token.Method
		tenant, roles, err := source.resolve(ctx, claims)
		switch {
		case errors.Is(err, auth.ErrNoTenant) || (err == nil && tenant != token.TenantID):
			return a.refusePerson(ctx, token, hold.Subject, projections.SignInRefusedNoAccess, note)
		case err != nil:
			answer.Outcome, note.Answer = auth.AnswerSilent, auth.AnswerSilent
			note.Detail = "The roles of the fresh answer could not be worked out."
		case !sameRoles(roles, token.Roles):
			if err := a.orch.RecordProviderRoles(ctx, token.TenantID, projections.SSORolesChanged{
				Subject: hold.Subject, Method: token.Method, Roles: roles, At: now}); err != nil {
				return err
			}
			token.Roles = roles
		}
	}
	switch answer.Outcome {
	case auth.AnswerNo:
		if token.ExpiresAt != nil && !now.Before(*token.ExpiresAt) {
			note.Answer, note.Detail = answerExpired, "The sign-in at the identity provider reached its own end."
			if err := a.store.RevokeBrowserSession(ctx, token.TenantID, token.SessionHash, now); err != nil {
				return err
			}
			return a.store.RecordSignInAnswer(ctx, token.TenantID, note)
		}
		return a.refusePerson(ctx, token, hold.Subject, projections.SignInRefusedByProvider, note)
	case auth.AnswerUnable:
		if err := a.store.ForgetSignInToken(ctx, token.TenantID, token.SessionHash); err != nil {
			return err
		}
		return a.store.RecordSignInAnswer(ctx, token.TenantID, note)
	case auth.AnswerYes:
		token.AnsweredAt, token.SilentSince, token.NextAskAt = now, nil, now.Add(setting.Interval)
		if !answer.Expires.IsZero() {
			token.ExpiresAt = &answer.Expires
		}
	default:
		if token.SilentSince == nil {
			token.SilentSince = &now
		}
		token.NextAskAt = now.Add(min(signInRetry, setting.Interval))
	}
	sealed, err := a.sealHold(ctx, token.TenantID, token.SessionHash, hold)
	if err != nil {
		return err
	}
	token.Sealed = sealed
	if err := a.store.FinishSignInAsk(ctx, token); err != nil {
		return err
	}
	return a.store.RecordSignInAnswer(ctx, token.TenantID, note)
}

func (a *API) refusePerson(ctx context.Context, token store.SignInToken, subject, reason string, note store.SignInAnswer) error {
	note.Answer = auth.AnswerNo
	if err := a.store.RecordSignInAnswer(ctx, token.TenantID, note); err != nil {
		return err
	}
	return a.orch.RecordProviderRefusal(ctx, token.TenantID, projections.SSOProviderRefused{
		Subject: subject, Method: token.Method, Reason: reason, At: time.Now()})
}

func sameRoles(a, b []string) bool {
	x, y := slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b))
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

// AskDueSignIns asks about every session whose time has come, a bounded number
// at once.
func (a *API) AskDueSignIns(ctx context.Context) error {
	if a.signInChecks == nil || a.store == nil || a.orch == nil {
		return nil
	}
	tenants, err := a.store.TenantsWithSignInTokens(ctx)
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, signInAskWorkers)
	for _, tenantID := range tenants {
		due, err := a.store.DueSignInTokens(ctx, tenantID, time.Now(), signInAskBatch)
		if err != nil {
			slog.Warn("api: the due sign-in checks could not be read", slog.String("tenant_id", tenantID), slog.Any("error", err))
			continue
		}
		for _, hash := range due {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots }()
				if _, err := a.AskSignIn(ctx, tenantID, hash); err != nil {
					slog.Warn("api: a sign-in check did not finish", slog.String("tenant_id", tenantID), slog.Any("error", err))
				}
			}()
		}
	}
	return nil
}

// signInEnded answers a browser whose session the source ended, or holds, with a
// sentence that says why. It reports whether it answered.
func (a *API) signInEnded(w http.ResponseWriter, r *http.Request, lookupErr error) bool {
	if errors.Is(lookupErr, errProviderSilent) {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, providerSilentDetail).WithExtension("error", "provider_silent"))
		return true
	}
	if a.signInChecks == nil || a.store == nil {
		return false
	}
	cookie, err := r.Cookie(a.browserSessionCookieName())
	if err != nil {
		return false
	}
	sess, err := a.auth.Sessions.VerifyForLogoutContext(r.Context(), cookie.Value)
	if err != nil {
		return false
	}
	ref := privacy.SubjectRef(sess.TenantID, sess.Subject)
	answers, err := a.store.SignInAnswers(r.Context(), sess.TenantID, []string{ref})
	if err != nil {
		return false
	}
	detail, ended := providerEndedDetail[answers[ref].Answer]
	if !ended {
		return false
	}
	a.writeProblem(w, problem.New(http.StatusUnauthorized, detail).WithExtension("error", "provider_ended_sign_in"))
	return true
}
