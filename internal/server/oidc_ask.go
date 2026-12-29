// SPDX-License-Identifier: BUSL-1.1

// This file asks an OpenID Connect provider again about a person who is signed
// in: with their refresh token, or else with their access token at the userinfo
// or the introspection endpoint.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secretjson"
)

// oidcExchange redeems an authorization code for its id_token alone.
func oidcExchange(o config.OIDC, provider *oidcProvider, client *http.Client, secretSource oidcClientSecretSource) func(context.Context, string, string) (string, error) {
	return func(ctx context.Context, code, pkceVerifier string) (string, error) {
		tokens, err := exchangeOIDCCode(ctx, o, provider, client, secretSource, code, pkceVerifier)
		tokens.wipe()
		return tokens.IDToken, err
	}
}

type oidcAsker struct {
	o        config.OIDC
	provider *oidcProvider
	client   *http.Client
	secret   oidcClientSecretSource
	verifier auth.OIDCVerifier
}

func (a *oidcAsker) attach(cfg *api.AuthConfig) {
	cfg.Exchange = oidcExchange(a.o, a.provider, a.client, a.secret)
	cfg.ExchangeHold = a.exchangeHold
	cfg.AskProvider = a.ask
	cfg.ProviderBackchannel = func(ctx context.Context) bool {
		published, err := a.provider.discovery.get(ctx)
		return err == nil && published.backchannel
	}
}

// providerDigest binds a hold to the issuer and client that gave its tokens.
func (a *oidcAsker) providerDigest() string {
	return crypto.SHA256Hex([]byte(a.o.Issuer + "\x00" + a.o.ClientID))
}

// published returns the endpoints used to ask. A provider with every endpoint
// set in the configuration may publish no document.
func (a *oidcAsker) published(ctx context.Context) oidcEndpoints {
	published, err := a.provider.discovery.get(ctx)
	if err != nil {
		return oidcEndpoints{}
	}
	return published
}

// exchangeHold redeems a code and keeps what the provider gave to ask again
// with: the best of a refresh token, userinfo and introspection.
func (a *oidcAsker) exchangeHold(ctx context.Context, code, pkceVerifier string) (string, *auth.ProviderHold, error) {
	tokens, err := exchangeOIDCCode(ctx, a.o, a.provider, a.client, a.secret, code, pkceVerifier)
	if err != nil {
		return "", nil, err
	}
	defer tokens.wipe()
	hold := &auth.ProviderHold{Way: auth.WayNone, Provider: a.providerDigest()}
	switch {
	case len(tokens.Refresh) > 0:
		hold.Way = auth.WayRefresh
		hold.Refresh = append(hold.Refresh, tokens.Refresh...)
	case len(tokens.Access) > 0:
		published := a.published(ctx)
		if published.userinfo != "" {
			hold.Way = auth.WayUserinfo
		} else if published.introspection != "" && a.hasClientSecret() {
			hold.Way = auth.WayIntrospection
		}
	}
	if hold.Way != auth.WayNone {
		hold.Access = append(hold.Access, tokens.Access...)
		if seconds := secondsOf(tokens.ExpiresIn); seconds > 0 {
			hold.AccessExpires = time.Now().Add(time.Duration(seconds) * time.Second)
		}
	}
	return tokens.IDToken, hold, nil
}

func (a *oidcAsker) hasClientSecret() bool { return a.secret != nil || len(a.o.ClientSecret) > 0 }

func secondsOf(n json.Number) int64 {
	seconds, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil {
		return 0
	}
	return seconds
}

func silentAnswer(format string, args ...any) auth.ProviderAnswer {
	return auth.ProviderAnswer{Outcome: auth.AnswerSilent, Detail: fmt.Sprintf(format, args...)}
}

// ask asks once. A replaced token is written into hold, which the caller seals.
func (a *oidcAsker) ask(ctx context.Context, hold *auth.ProviderHold) auth.ProviderAnswer {
	if hold.Provider != a.providerDigest() {
		return auth.ProviderAnswer{Outcome: auth.AnswerUnable, Detail: "The sign-in settings changed since this session began."}
	}
	switch hold.Way {
	case auth.WayRefresh:
		return a.refresh(ctx, hold)
	case auth.WayUserinfo:
		return a.userinfo(ctx, hold)
	case auth.WayIntrospection:
		return a.introspect(ctx, hold)
	}
	return auth.ProviderAnswer{Outcome: auth.AnswerUnable, Detail: "The identity provider gave nothing to ask it again with."}
}

func (a *oidcAsker) refresh(ctx context.Context, hold *auth.ProviderHold) auth.ProviderAnswer {
	endpoints, err := a.provider.endpoints(ctx)
	if err != nil {
		return silentAnswer("The identity provider could not be reached.")
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	body, err := requestOIDCTokens(ctx, a.o, endpoints.token, a.client, a.secret, form, "refresh_token", hold.Refresh)
	var refusal *oidcRefusal
	switch {
	case errors.As(err, &refusal):
		// invalid_grant is the one answer that is about the person and their
		// grant. The others are about this installation's own registration.
		if refusal.status < http.StatusInternalServerError && refusal.code == "invalid_grant" {
			return auth.ProviderAnswer{Outcome: auth.AnswerNo, Detail: "The identity provider no longer renews this sign-in."}
		}
		return silentAnswer("The identity provider answered %d %.60q.", refusal.status, refusal.code)
	case err != nil:
		return silentAnswer("The identity provider could not be reached.")
	}
	defer secret.Wipe(body)
	var tokens oidcTokens
	defer tokens.wipe()
	if err := json.Unmarshal(body, &tokens); err != nil {
		return silentAnswer("The identity provider sent an answer that could not be read.")
	}
	// A provider that replaces refresh tokens ends the session when an old one
	// comes twice, so the new one is kept whatever else the answer holds.
	if len(tokens.Refresh) > 0 {
		secret.Wipe(hold.Refresh)
		hold.Refresh = append(secretjson.Base64Bytes(nil), tokens.Refresh...)
	}
	if len(tokens.Access) > 0 {
		secret.Wipe(hold.Access)
		hold.Access = append(secretjson.Base64Bytes(nil), tokens.Access...)
	}
	answer := auth.ProviderAnswer{Outcome: auth.AnswerYes}
	if seconds := secondsOf(tokens.RefreshExpiresIn); seconds > 0 {
		answer.Expires = time.Now().Add(time.Duration(seconds) * time.Second)
	}
	if tokens.IDToken != "" {
		claims, err := a.verifier.VerifyRefreshed(tokens.IDToken)
		if err != nil || claims.Subject != hold.Subject {
			return silentAnswer("The identity provider sent an ID token that does not fit this session.")
		}
		answer.Claims, answer.GroupsKnown = claims, claims.GroupsPresent
	}
	// Some providers leave the groups out of a refreshed ID token.
	if !answer.GroupsKnown && a.o.GroupsClaim != "" && len(hold.Access) > 0 {
		if claims, status, err := a.readUserinfo(ctx, hold); err == nil && status == http.StatusOK && claims.GroupsPresent {
			claims.Email = answer.Claims.Email
			answer.Claims, answer.GroupsKnown = claims, true
		}
	}
	return answer
}

// readUserinfo calls the userinfo endpoint with the session's access token.
func (a *oidcAsker) readUserinfo(ctx context.Context, hold *auth.ProviderHold) (auth.Claims, int, error) {
	published := a.published(ctx)
	if published.userinfo == "" {
		return auth.Claims{}, 0, errors.New("server: the provider publishes no userinfo endpoint")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, published.userinfo, nil)
	if err != nil {
		return auth.Claims{}, 0, err
	}
	// A header value is a string; the request is dropped right after.
	req.Header.Set("Authorization", "Bearer "+string(hold.Access))
	req.Header.Set("Accept", "application/json")
	resp, err := a.client.Do(req) // #nosec G704 -- an address the operator's provider publishes over https (CWE-918)
	if err != nil {
		return auth.Claims{}, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return auth.Claims{}, resp.StatusCode, nil
	}
	claims, err := a.verifier.UserinfoClaims(io.LimitReader(resp.Body, maxTokenResponseBytes))
	if err == nil && claims.Subject != hold.Subject {
		err = errors.New("server: userinfo answered about another subject")
	}
	return claims, resp.StatusCode, err
}

// accessRanOut: an access token past its life says nothing about the person.
func accessRanOut(hold *auth.ProviderHold) bool {
	return !hold.AccessExpires.IsZero() && !time.Now().Before(hold.AccessExpires)
}

func unableAfterExpiry() auth.ProviderAnswer {
	return auth.ProviderAnswer{Outcome: auth.AnswerUnable,
		Detail: "The access token ran out, and the identity provider gave no refresh token."}
}

func (a *oidcAsker) userinfo(ctx context.Context, hold *auth.ProviderHold) auth.ProviderAnswer {
	if accessRanOut(hold) {
		return unableAfterExpiry()
	}
	claims, status, err := a.readUserinfo(ctx, hold)
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return auth.ProviderAnswer{Outcome: auth.AnswerNo, Detail: "The identity provider no longer accepts this sign-in's token."}
	case err != nil:
		return silentAnswer("The identity provider could not be reached.")
	case status != http.StatusOK:
		return silentAnswer("The identity provider answered %d.", status)
	}
	return auth.ProviderAnswer{Outcome: auth.AnswerYes, Claims: claims, GroupsKnown: claims.GroupsPresent}
}

func (a *oidcAsker) introspect(ctx context.Context, hold *auth.ProviderHold) auth.ProviderAnswer {
	if accessRanOut(hold) {
		return unableAfterExpiry()
	}
	published := a.published(ctx)
	if published.introspection == "" {
		return silentAnswer("The identity provider could not be reached.")
	}
	body, err := requestOIDCTokens(ctx, a.o, published.introspection, a.client, a.secret, url.Values{}, "token", hold.Access)
	if err != nil {
		return silentAnswer("The identity provider gave no introspection answer.")
	}
	defer secret.Wipe(body)
	var answer struct {
		Active *bool `json:"active"`
	}
	if err := json.Unmarshal(body, &answer); err != nil || answer.Active == nil {
		return silentAnswer("The identity provider sent an answer that could not be read.")
	}
	if !*answer.Active {
		return auth.ProviderAnswer{Outcome: auth.AnswerNo, Detail: "The identity provider no longer accepts this sign-in's token."}
	}
	return auth.ProviderAnswer{Outcome: auth.AnswerYes}
}
