// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/privacy"
)

// The limits of the two settings, in minutes.
const (
	minSignInCheckMinutes   = 1
	maxSignInCheckMinutes   = 12 * 60
	maxSignInSilenceMinutes = 12 * 60
)

type signInCheckSetting struct {
	IntervalMinutes int `json:"interval_minutes"`
	SilenceMinutes  int `json:"silence_minutes"`
}

// signInChecksResponse says what happens when somebody who signs in with the
// organization's identity provider leaves.
type signInChecksResponse struct {
	signInCheckSetting
	// AskedAgain is works, not_yet_known or not_possible: what the last sign-in
	// of this organization through OpenID Connect showed.
	AskedAgain string `json:"asked_again"`
	// Way is how: refresh, userinfo, introspection or none.
	Way    string     `json:"way,omitempty"`
	Detail string     `json:"detail,omitempty"`
	LastAt *time.Time `json:"last_asked_at,omitempty"`
	Last   string     `json:"last_answer,omitempty"`
	// WaitingSessions are open sessions whose source gives no answer now.
	WaitingSessions int `json:"waiting_sessions"`
	// Backchannel: the provider announces that it can tell this server of an
	// ended session. It still has to be given the address.
	BackchannelAnnounced bool   `json:"backchannel_announced"`
	BackchannelPath      string `json:"backchannel_path"`
	// SCIMMembers: at least one member was created through SCIM.
	SCIMMembers bool `json:"scim_members"`
}

type signInCheckTestResponse struct {
	Way    string `json:"way"`
	Answer string `json:"answer"`
	Detail string `json:"detail,omitempty"`
}

func (a *API) signInChecksView(ctx context.Context, tenantID string) (signInChecksResponse, error) {
	setting, err := a.store.SignInCheckSettingFor(ctx, tenantID)
	if err != nil {
		return signInChecksResponse{}, err
	}
	out := signInChecksResponse{
		signInCheckSetting: signInCheckSetting{IntervalMinutes: int(setting.Interval / time.Minute), SilenceMinutes: int(setting.Silence / time.Minute)},
		AskedAgain:         "not_yet_known", BackchannelPath: "/auth/oidc/back-channel-logout",
	}
	last, waiting, err := a.store.LatestSignInAnswer(ctx, tenantID, "oidc")
	if err != nil {
		return out, err
	}
	out.WaitingSessions = waiting
	if last != nil {
		asked := last.AskedAt.UTC()
		out.LastAt, out.Last, out.Way, out.Detail = &asked, last.Answer, last.Way, last.Detail
		out.AskedAgain = "works"
		if last.Way == auth.WayNone || last.Answer == auth.AnswerUnable {
			out.AskedAgain = "not_possible"
		}
	}
	if a.auth != nil && a.auth.ProviderBackchannel != nil {
		out.BackchannelAnnounced = a.auth.ProviderBackchannel(ctx)
	}
	if a.signInSource != nil {
		if org, err := a.organizationAuth(ctx, tenantID, organizationSignInLive); err == nil && org.cfg.ProviderBackchannel != nil {
			out.BackchannelAnnounced = org.cfg.ProviderBackchannel(ctx)
		}
	}
	out.SCIMMembers, err = a.store.HasSCIMMembers(ctx, tenantID)
	return out, err
}

func (a *API) getSignInChecks(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	out, err := a.signInChecksView(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

//trstctl:mutation
func (a *API) setSignInChecks(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		var req signInCheckSetting
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if req.IntervalMinutes < minSignInCheckMinutes || req.IntervalMinutes > maxSignInCheckMinutes {
			return 0, nil, errStatus(http.StatusBadRequest, "interval_minutes must be between 1 and 720")
		}
		if req.SilenceMinutes < 0 || req.SilenceMinutes > maxSignInSilenceMinutes {
			return 0, nil, errStatus(http.StatusBadRequest, "silence_minutes must be between 0 and 720")
		}
		principal, err := requestAuthzPrincipal(ctx)
		if err != nil {
			return 0, nil, err
		}
		if err := a.orch.SetSignInChecks(ctx, tenantID, time.Duration(req.IntervalMinutes)*time.Minute,
			time.Duration(req.SilenceMinutes)*time.Minute, principal.Subject); err != nil {
			return 0, nil, err
		}
		out, err := a.signInChecksView(ctx, tenantID)
		return http.StatusOK, out, err
	})
}

//trstctl:mutation
func (a *API) testSignInCheck(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		none := signInCheckTestResponse{Way: auth.WayNone, Answer: auth.AnswerUnable,
			Detail: "Sign in through the identity provider or the directory, then test: the test asks about your own session."}
		if a.auth == nil || a.auth.Sessions == nil || a.signInChecks == nil {
			return http.StatusOK, none, nil
		}
		cookie, err := r.Cookie(a.browserSessionCookieName())
		if err != nil {
			return http.StatusOK, none, nil
		}
		sess, err := a.auth.Sessions.VerifyForLogoutContext(ctx, cookie.Value)
		if err != nil || sess.TenantID != tenantID {
			return http.StatusOK, none, nil
		}
		hash := crypto.SHA256Hex([]byte(sess.ID))
		token, err := a.store.SignInTokenFor(ctx, tenantID, hash)
		if err != nil {
			return 0, nil, err
		}
		if token == nil {
			return http.StatusOK, a.lastSignInNote(ctx, tenantID, sess.Subject, none), nil
		}
		if _, err := a.askAndWait(context.WithoutCancel(ctx), tenantID, hash); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, a.lastSignInNote(ctx, tenantID, sess.Subject, signInCheckTestResponse{Way: token.Way}), nil
	})
}

func (a *API) lastSignInNote(ctx context.Context, tenantID, subject string, otherwise signInCheckTestResponse) signInCheckTestResponse {
	ref := privacy.SubjectRef(tenantID, subject)
	answers, err := a.store.SignInAnswers(ctx, tenantID, []string{ref})
	if note, ok := answers[ref]; err == nil && ok {
		return signInCheckTestResponse{Way: note.Way, Answer: note.Answer, Detail: note.Detail}
	}
	return otherwise
}
