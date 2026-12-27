// SPDX-License-Identifier: LicenseRef-trstctl-Commercial

package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// A Provider session must end soon after the identity provider disables the person. With a
// refresh token the session asks the identity provider again every accessCheckEvery and never
// lets an answer older than accessCheckMaxAge stand. Without one there is nothing to ask with,
// so the session itself lasts no longer than accessCheckMaxAge.
const (
	accessCheckEvery  = 10 * time.Minute
	accessCheckMaxAge = 15 * time.Minute

	providerCheckCookie = "trstctl_provider_check"
	checkCookieVersion  = 1
	// maxCheckedRefreshToken keeps the sealed check within what a browser stores in a cookie. A
	// longer token is left unused and the session stays short.
	maxCheckedRefreshToken = 2048
	// idpCheckedSession marks, in the signed session, that it lives only with a current check.
	idpCheckedSession = "idp-check"
)

// idpCheck is the sealed memory of one session's last answer from the identity provider. The
// browser holds it, so every replica can ask again without shared state; nobody can read or
// change it.
type idpCheck struct {
	At      time.Time `json:"at"`
	Refresh []byte    `json:"refresh"`
}

var errIdPRefused = errors.New("provider: the identity provider no longer accepts this session")

func (l *OIDCLogin) checkKey() []byte {
	return crypto.SHA256Sum(append(slices.Clone(l.cfg.SessionSecret), "provider-idp-check"...))
}

func (l *OIDCLogin) now() time.Time {
	if l.cfg.Verifier.Now != nil {
		return l.cfg.Verifier.Now()
	}
	return time.Now()
}

func (l *OIDCLogin) sealCheck(sessionID string, check idpCheck) (string, error) {
	plain, err := json.Marshal(check)
	if err != nil {
		return "", err
	}
	defer secret.Wipe(plain)
	key := l.checkKey()
	defer secret.Wipe(key)
	envelope, err := crypto.SealEnvelope(key, plain, []byte(sessionID))
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		return "", err
	}
	// The leading version byte keeps the value from looking like a signed token.
	return base64.RawURLEncoding.EncodeToString(append([]byte{checkCookieVersion}, raw...)), nil
}

// openCheck reads the check that belongs to this session, and no other.
func (l *OIDCLogin) openCheck(r *http.Request, sessionID string) (idpCheck, bool) {
	cookie, err := r.Cookie(providerCheckCookie)
	if err != nil {
		return idpCheck{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil || len(raw) == 0 || raw[0] != checkCookieVersion {
		return idpCheck{}, false
	}
	var envelope crypto.Envelope
	if json.Unmarshal(raw[1:], &envelope) != nil {
		return idpCheck{}, false
	}
	key := l.checkKey()
	defer secret.Wipe(key)
	plain, err := crypto.OpenEnvelope(key, envelope, []byte(sessionID))
	if err != nil {
		return idpCheck{}, false
	}
	defer secret.Wipe(plain)
	var check idpCheck
	return check, json.Unmarshal(plain, &check) == nil
}

func (l *OIDCLogin) checkCookie(value string) *http.Cookie {
	return &http.Cookie{ // #nosec G124 -- HttpOnly, strict and sealed; Secure follows the served TLS mode.
		Name: providerCheckCookie, Value: value, Path: "/provider", HttpOnly: true,
		Secure: l.cfg.Secure, SameSite: http.SameSiteStrictMode, MaxAge: int(l.cfg.SessionTTL.Seconds()),
	}
}

// accessConfirmed reports whether the identity provider accepted the person recently enough for
// this session to be used.
func (l *OIDCLogin) accessConfirmed(r *http.Request, session auth.Session) bool {
	if !slices.Contains(session.Roles, idpCheckedSession) {
		return true
	}
	check, ok := l.openCheck(r, session.ID)
	return ok && l.now().Sub(check.At) < accessCheckMaxAge
}

// Revalidate asks the identity provider again when a session's last answer is due, and gives the
// browser the new one. It changes the request to carry it, so the request that triggered the
// check is judged by it. A refusal ends the session; an identity provider that cannot be reached
// leaves the last answer to run out.
func (l *OIDCLogin) Revalidate(w http.ResponseWriter, r *http.Request) {
	session, ok := l.session(r, false)
	if !ok || !slices.Contains(session.Roles, idpCheckedSession) {
		return
	}
	check, ok := l.openCheck(r, session.ID)
	if !ok || l.now().Sub(check.At) < accessCheckEvery {
		return
	}
	defer secret.Wipe(check.Refresh)
	refresh, err := l.refresh(r.Context(), check.Refresh)
	if errors.Is(err, errIdPRefused) {
		_ = l.RevokeSession(r.Context(), w, session.ID)
		http.SetCookie(w, l.checkCookie(""))
		return
	}
	if err != nil {
		return
	}
	defer secret.Wipe(refresh)
	value, err := l.sealCheck(session.ID, idpCheck{At: l.now(), Refresh: refresh})
	if err != nil {
		return
	}
	http.SetCookie(w, l.checkCookie(value))
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, cookie := range cookies {
		if cookie.Name == providerCheckCookie {
			cookie.Value = value
		}
		r.AddCookie(cookie)
	}
}

// refresh exchanges the refresh token at the token endpoint. It returns the token to use next,
// which is the same one when the identity provider does not rotate them.
func (l *OIDCLogin) refresh(ctx context.Context, token []byte) ([]byte, error) {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {string(token)}, "client_id": {l.cfg.ClientID}}
	status, body, err := l.tokenRequest(ctx, form)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(body)
	if status >= http.StatusBadRequest && status < http.StatusInternalServerError && status != http.StatusTooManyRequests {
		return nil, errIdPRefused
	}
	if status != http.StatusOK {
		return nil, errors.New("provider: the identity provider did not answer the session check")
	}
	var out struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	if out.RefreshToken == "" {
		return slices.Clone(token), nil
	}
	return []byte(out.RefreshToken), nil
}

func (l *OIDCLogin) tokenRequest(ctx context.Context, form url.Values) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.cfg.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(url.QueryEscape(l.cfg.ClientID), url.QueryEscape(string(l.cfg.ClientSecret)))
	resp, err := l.cfg.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderOIDCTokenResponse+1))
	if err != nil {
		return 0, nil, err
	}
	if len(body) > maxProviderOIDCTokenResponse {
		secret.Wipe(body)
		return 0, nil, errors.New("provider: the identity provider's answer is too large")
	}
	return resp.StatusCode, body, nil
}
