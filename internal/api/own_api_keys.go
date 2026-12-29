// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// The access keys that a person makes for themselves: for the command line, the
// SDKs, `run` and their own assistant. A key has no more than its person's
// rights, rests when their last sign-in is old, ends within the organization's
// limit, and goes when the person goes.

type ownAPIKeyRequest struct {
	Scopes    []string   `json:"scopes"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// Assistant asks for a key for the person's own assistant; Name is what the
	// records call that assistant.
	Assistant bool   `json:"assistant,omitempty"`
	Name      string `json:"name,omitempty"`
}

type personalKeySetting struct {
	Enabled         bool `json:"enabled"`
	MaxLifetimeDays int  `json:"max_lifetime_days"`
	SignInDays      int  `json:"sign_in_days,omitempty"`
	// AssistantKeys is "off", "read" or "propose"; a change that leaves it out keeps it.
	AssistantKeys string `json:"assistant_keys,omitempty"`
}

// requirePerson refuses a caller that is not a signed-in person: a job or a
// service gets its key from whoever runs it, or signs in as a machine.
func (a *API) requirePerson(r *http.Request, principal authz.Principal) error {
	refusal := errStatus(http.StatusForbidden, "only a signed-in person makes their own access keys; a job signs in with a machine login")
	if principal.RunID != "" || principal.Delegated || principal.TokenLimit.IsSet() || principal.Assistant || principal.ProviderWork ||
		auth.ReservedSubject(principal.Subject) {
		return refusal
	}
	if a.decidesInOwnBrowser(r) {
		return nil
	}
	if principal.TokenID == "" {
		return refusal
	}
	_, status, found, pending, err := a.store.MemberSessionAuthority(r.Context(), principal.TenantID, principal.Subject)
	if err != nil {
		return err
	}
	if !found || pending || status != "active" {
		return refusal
	}
	return nil
}

func (a *API) listOwnAPIKeys(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	if !ok || principal.Subject == "" {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, after, err := a.pageParams(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	a.writeAPITokenPage(w, r, tenantID, after, principal.Subject, r.URL.Query().Get("include_revoked") == "true", true, limit)
}

//trstctl:mutation
func (a *API) createOwnAPIKey(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		var req ownAPIKeyRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		principal, err := requestAuthzPrincipal(ctx)
		if err != nil {
			return 0, nil, err
		}
		if err := a.requirePerson(r.WithContext(ctx), principal); err != nil {
			return 0, nil, err
		}
		setting, err := a.store.PersonalKeySettingFor(ctx, tenantID)
		if err != nil {
			return 0, nil, err
		}
		if !setting.Enabled {
			return 0, nil, errStatus(http.StatusForbidden, "your organization has switched personal access keys off; ask an administrator for a key")
		}
		var subject string
		if req.Assistant {
			if subject, err = a.shapeOwnAssistantKey(ctx, tenantID, setting.AssistantKeys, principal, &req); err != nil {
				return 0, nil, err
			}
		} else if req.Name != "" {
			return 0, nil, errStatus(http.StatusBadRequest, "name is the name of an assistant; send assistant: true with it")
		}
		if len(req.Scopes) == 0 {
			return 0, nil, errStatus(http.StatusBadRequest, "name at least one scope")
		}
		if err := a.validatePermissionScopes(req.Scopes); err != nil {
			return 0, nil, err
		}
		if err := a.authorizeTokenScopeGrant(ctx, tenantID, req.Scopes); err != nil {
			return 0, nil, err
		}
		lifetime := setting.MaxLifetime
		if a.apiTokenMaxLifetime > 0 {
			lifetime = min(lifetime, a.apiTokenMaxLifetime)
		}
		latest := time.Now().Add(lifetime)
		if !principal.TokenExpiresAt.IsZero() && principal.TokenExpiresAt.Before(latest) {
			latest = principal.TokenExpiresAt
		}
		if req.ExpiresAt == nil {
			req.ExpiresAt = &latest
		} else if req.ExpiresAt.After(latest) {
			return 0, nil, errStatus(http.StatusUnprocessableEntity, fmt.Sprintf(
				"expires_at is too late: this key may end at %s at the latest", latest.UTC().Format(time.RFC3339)))
		}
		mint := orchestrator.WithMintingCredential(ctx, principal.TokenID)
		var rec store.APITokenRecord
		var raw []byte
		if req.Assistant {
			rec, raw, err = a.orch.CreateAssistantKey(mint, tenantID, subject, req.Scopes, req.ExpiresAt, "")
		} else {
			rec, raw, err = a.orch.CreateLimitedAPIToken(mint, tenantID, principal.Subject, req.Scopes, req.ExpiresAt, orchestrator.APITokenLimit{})
		}
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, &apiTokenCreateResponse{apiTokenResponse: toAPITokenResponse(rec), Token: secretJSONBytes(raw)}, nil
	})
}

//trstctl:mutation
func (a *API) revokeOwnAPIKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.mutateDurable(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		principal, err := requestAuthzPrincipal(ctx)
		if err != nil {
			return 0, nil, err
		}
		token, err := a.store.GetAPIToken(ctx, tenantID, id)
		if store.IsNotFound(err) || (err == nil && !ownKey(token, principal.Subject)) {
			return 0, nil, errStatus(http.StatusNotFound, "you have no access key with this id")
		}
		if err != nil {
			return 0, nil, err
		}
		if err := a.orch.RevokeAPIToken(ctx, tenantID, id, "revoked by its person"); err != nil {
			return 0, nil, err
		}
		return http.StatusNoContent, nil, nil
	})
}

func (a *API) getPersonalKeySetting(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	setting, err := a.store.PersonalKeySettingFor(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, personalKeySetting{Enabled: setting.Enabled, MaxLifetimeDays: int(setting.MaxLifetime / (24 * time.Hour)),
		SignInDays: int(setting.SignInMaxAge / (24 * time.Hour)), AssistantKeys: setting.AssistantKeys})
}

//trstctl:mutation
func (a *API) setPersonalKeySetting(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		var req personalKeySetting
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if req.MaxLifetimeDays == 0 {
			req.MaxLifetimeDays = int(store.DefaultPersonalKeyLifetime / (24 * time.Hour))
		}
		if req.MaxLifetimeDays < 1 || req.MaxLifetimeDays > 366 {
			return 0, nil, errStatus(http.StatusBadRequest, "max_lifetime_days must be between 1 and 366")
		}
		if req.SignInDays == 0 {
			req.SignInDays = int(store.DefaultPersonalKeySignInAge / (24 * time.Hour))
		}
		if req.SignInDays < 1 || req.SignInDays > 366 {
			return 0, nil, errStatus(http.StatusBadRequest, "sign_in_days must be between 1 and 366")
		}
		switch req.AssistantKeys {
		case "":
			current, err := a.store.PersonalKeySettingFor(ctx, tenantID)
			if err != nil {
				return 0, nil, err
			}
			req.AssistantKeys = current.AssistantKeys
		case store.AssistantKeysOff, store.AssistantKeysRead, store.AssistantKeysPropose:
		default:
			return 0, nil, errStatus(http.StatusBadRequest, "assistant_keys must be off, read or propose")
		}
		principal, err := requestAuthzPrincipal(ctx)
		if err != nil {
			return 0, nil, err
		}
		if err := a.orch.SetPersonalKeys(ctx, tenantID, req.Enabled, time.Duration(req.MaxLifetimeDays)*24*time.Hour,
			time.Duration(req.SignInDays)*24*time.Hour, req.AssistantKeys, principal.Subject); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, req, nil
	})
}

// apiTokenView is a key as a list shows it, with what it can really do now when
// its person's roles give less than its scopes.
func (a *API) apiTokenView(ctx context.Context, token store.APITokenRecord) (apiTokenResponse, error) {
	view := toAPITokenResponse(token)
	if token.RevokedAt != nil || (token.ExpiresAt != nil && !token.ExpiresAt.After(time.Now())) {
		return view, nil
	}
	if _, isRun := orchestrator.BundleRunPrincipal(token.Subject); isRun {
		return view, nil
	}
	held := a.currentMemberTokenPrincipal
	if strings.HasPrefix(token.Subject, auth.AssistantSubjectPrefix) {
		held = a.assistantAuthority
	}
	principal, err := held(ctx, token)
	cut := err != nil
	if cut && (store.IsUnavailable(err) || store.IsBusy(err)) {
		return view, err
	}
	var rests keyRests
	if errors.As(err, &rests) {
		view.RestsBecause = string(rests)
	}
	effective := []string{}
	for _, scope := range token.Scopes {
		if err == nil && principal.Can(authz.Permission(scope), authz.Scope{TenantID: token.TenantID}) {
			effective = append(effective, scope)
		} else {
			cut = true
		}
	}
	if cut {
		view.EffectiveScopes = &effective
	}
	return view, nil
}

func (a *API) writeAPITokenPage(w http.ResponseWriter, r *http.Request, tenantID, after, subject string, includeRevoked, ownOnly bool, limit int) {
	list := a.store.ListAPITokensPage
	if ownOnly {
		list = func(ctx context.Context, tenantID, after, person string, includeRevoked bool, limit int) ([]store.APITokenRecord, error) {
			return a.store.ListOwnAPIKeysPage(ctx, tenantID, after, person, auth.AssistantSubjectPrefix, includeRevoked, limit)
		}
	}
	tokens, err := list(r.Context(), tenantID, after, subject, includeRevoked, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]apiTokenResponse, 0, len(tokens))
	for _, token := range tokens {
		view, err := a.apiTokenView(r.Context(), token)
		if err != nil && !errors.Is(err, context.Canceled) {
			a.writeError(w, err)
			return
		}
		items = append(items, view)
	}
	next := ""
	if len(tokens) == limit {
		next = encodeCursor(tokens[len(tokens)-1].ID)
	}
	a.writeJSON(w, http.StatusOK, apiTokenListResponse{Items: items, NextCursor: next})
}

// endKeysOfProviderPerson revokes the keys that a person made for themselves,
// after their identity provider ended every session they have, as it does for a
// closed account. A key made after the provider's message stays.
func (a *API) endKeysOfProviderPerson(ctx context.Context, subject string, issuedAt int64) error {
	if a.store == nil || a.orch == nil {
		return nil
	}
	// A minute covers a provider whose clock is behind this one.
	keys, err := a.store.KeysMadeByProviderPerson(ctx, subject, "oidc", auth.AssistantSubjectPrefix, time.Unix(issuedAt, 0).Add(time.Minute))
	if err != nil {
		return err
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: subject})
	for _, key := range keys {
		if err := a.orch.RevokeAPIToken(ctx, key.TenantID, key.ID, "the identity provider ended every session of its person"); err != nil {
			return err
		}
	}
	return nil
}

// ownKey reports whether the key is the person's own: made for their name, or made by
// them for an assistant.
func ownKey(key store.APITokenRecord, subject string) bool {
	return strings.EqualFold(key.Subject, subject) ||
		strings.HasPrefix(key.Subject, auth.AssistantSubjectPrefix) && key.MintedBy == subject
}

// shapeOwnAssistantKey checks what a person asks for their own assistant and returns the
// name the records give it. Without scopes the key reads what its person reads.
func (a *API) shapeOwnAssistantKey(ctx context.Context, tenantID, allowed string, principal authz.Principal, req *ownAPIKeyRequest) (string, error) {
	if allowed == store.AssistantKeysOff {
		return "", errStatus(http.StatusForbidden, "your organization lets only administrators make keys for assistants; ask an administrator for one")
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "assistant"
	}
	subject := auth.AssistantSubject(name)
	if subject == "" {
		return "", errStatus(http.StatusBadRequest, "name is required: a short name for the assistant, such as chat or coding-agent")
	}
	// Records and the rule that nobody approves their own request go by this name, so two
	// people cannot share it.
	taken, err := a.store.APITokenSubjectOfAnother(ctx, tenantID, subject, principal.Subject)
	if err != nil {
		return "", err
	}
	if taken {
		return "", errStatus(http.StatusConflict, "somebody else's assistant has this name; choose another name")
	}
	if len(req.Scopes) == 0 {
		for _, known := range authz.KnownPermissions() {
			if readScope(known) && principal.Can(authz.Permission(known), authz.Scope{TenantID: tenantID}) {
				req.Scopes = append(req.Scopes, known)
			}
		}
		if len(req.Scopes) == 0 {
			return "", errStatus(http.StatusForbidden, "your roles give you nothing that an assistant could read")
		}
	}
	for _, scope := range req.Scopes {
		if allowed != store.AssistantKeysPropose && !readScope(scope) {
			return "", errStatus(http.StatusForbidden, "your organization allows keys for assistants to read only; leave out "+scope+" or ask an administrator for a key")
		}
	}
	return subject, nil
}

// readScope is a permission that only reads and shows no secret value.
func readScope(scope string) bool {
	return strings.HasSuffix(scope, ":read") && authz.Permission(scope) != authz.SecretsRead
}
