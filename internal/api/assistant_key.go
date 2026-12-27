// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/store"
)

// An assistant key works with the assistant interface and nowhere else. Three checks hold
// that, each on its own:
//
//   - ServeHTTP refuses the key on every path but the assistant interface, with a sentence
//     that says so. Only there does a request get the mark below.
//   - resolvePrincipal takes the key only from a request that carries the mark. The tools
//     call other routes in the caller's name with the context of the admitted request, so
//     those calls have it, and no header can set it.
//   - Every other place looks a bearer up as an access key, by another prefix and another
//     hash, and finds nothing.
//
// What the key may do there is narrowed again: a change is only ever a proposal that a
// person decides, and no route that answers with a secret, a key or a token, or that
// records an approval decision, is open to it, whatever its scopes say.
const (
	assistantKeyElsewhere = "This is a key for an assistant. It works only with the assistant interface, which trstctl-cli mcp serve uses. " +
		"Sign in or use your own access key for everything else."
	assistantChangesNothing = "A key for an assistant changes nothing by itself. It can only propose a change through a tool, and a person decides it."
	assistantKeyNoSecret    = "A key for an assistant never reads a secret, a private key or a token, and never approves or refuses a request. " +
		"Do this with your own sign-in."
)

var errAssistantKeyElsewhere = errors.New("a key for an assistant works only with the assistant interface")

type assistantAdmittedKey struct{}

// assistantApprovedKey marks the run of a change that a person approved.
type assistantApprovedKey struct{}

// admitAssistantKey marks a request for the assistant interface that presents an assistant
// key, and refuses that key anywhere else. It returns nil when it has answered.
func (a *API) admitAssistantKey(w http.ResponseWriter, r *http.Request) *http.Request {
	if admitted, _ := r.Context().Value(assistantAdmittedKey{}).(bool); admitted {
		return r
	}
	bearer := bearerTokenBytes(r)
	defer secret.Wipe(bearer)
	vault := []byte(strings.TrimSpace(r.Header.Get("X-Vault-Token")))
	defer secret.Wipe(vault)
	if !auth.IsAssistantKey(bearer) && !auth.IsAssistantKey(vault) {
		return r
	}
	const tools = "/api/v1/mcp/tools"
	listing := r.Method == http.MethodGet && r.URL.Path == tools
	call := r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, tools+"/")
	if auth.IsAssistantKey(vault) || !listing && !call {
		a.writeProblem(localizedProblemWriter(w, r), problem.New(http.StatusForbidden, assistantKeyElsewhere))
		return nil
	}
	return r.WithContext(context.WithValue(r.Context(), assistantAdmittedKey{}, true))
}

// assistantPrincipal resolves a presented assistant key.
func (a *API) assistantPrincipal(r *http.Request, key []byte) (authz.Principal, error) {
	if admitted, _ := r.Context().Value(assistantAdmittedKey{}).(bool); !admitted {
		return authz.Principal{}, errAssistantKeyElsewhere
	}
	if a.store == nil {
		return authz.Principal{}, errors.New("api: no token store configured")
	}
	hash, err := auth.HashAssistantKey(key)
	if err != nil {
		return authz.Principal{}, err
	}
	rec, err := a.store.LookupAPITokenByHash(r.Context(), hash)
	if err != nil {
		if store.IsUnavailable(err) || store.IsBusy(err) {
			return authz.Principal{}, err
		}
		return authz.Principal{}, errors.New("api: unknown assistant key")
	}
	if rec.ExpiresAt == nil || !rec.ExpiresAt.After(time.Now()) {
		return authz.Principal{}, errors.New("api: expired assistant key")
	}
	principal, err := a.assistantAuthority(r.Context(), rec)
	if err != nil {
		return authz.Principal{}, err
	}
	// The key's subject is not the person who made it, and the key still proposes: what it
	// may do is narrowed by Assistant, not by the rule for tokens made for somebody else.
	principal.Delegated, principal.Assistant = false, true
	principal.TokenID = rec.ID
	principal.TokenExpiresAt, principal.TokenEndsSoon = *rec.ExpiresAt, rec.EndsSoon(time.Now())
	principal.HostOrigin = rec.EffectiveOrigin() == store.APITokenOriginHostCLI
	return principal, nil
}

// assistantAuthority is what the key holds now: its scopes, and where the person who made
// it is a recorded member, no more than that member's roles still allow.
func (a *API) assistantAuthority(ctx context.Context, rec store.APITokenRecord) (authz.Principal, error) {
	if rec.MintedBy != "" {
		roles, status, found, pending, err := a.store.MemberSessionAuthority(ctx, rec.TenantID, rec.MintedBy)
		if err != nil {
			return authz.Principal{}, err
		}
		if pending || (found && status != "active") {
			return authz.Principal{}, errors.New("api: the authority of the person who made this key is unavailable")
		}
		if found {
			return a.memberTokenPrincipal(ctx, rec, roles)
		}
	}
	return a.currentMemberTokenPrincipal(ctx, rec)
}

// barAssistantWrites refuses every write that a person has not approved, also one that no
// route check names.
func barAssistantWrites(ctx context.Context, principal authz.Principal) context.Context {
	if !principal.Assistant {
		return ctx
	}
	return authz.WithWriteBar(ctx, func(ctx context.Context, _, _ string) error {
		if approved, _ := ctx.Value(assistantApprovedKey{}).(bool); approved {
			return nil
		}
		return errStatus(http.StatusForbidden, assistantChangesNothing)
	})
}

// refuseAssistant closes a route to assistant keys for good: its answer holds a secret, a
// key or a token, or it records a decision that belongs to a person.
func (a *API) refuseAssistant(perm authz.Permission, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if principal, ok := r.Context().Value(principalCtxKey).(authz.Principal); ok && principal.Assistant {
			w.Header().Set("X-Trstctl-Audit-Status", a.denialAudit.recordReason(r, principal, perm, "assistant key on a route closed to assistants"))
			a.writeProblem(w, problem.New(http.StatusForbidden, assistantKeyNoSecret))
			return
		}
		h(w, r)
	}
}

// assistantKeyLifetime is how long an assistant key lasts when the request names no end.
const assistantKeyLifetime = 90 * 24 * time.Hour

// shapeAssistantKey turns a request for an assistant key into the request to record: the
// subject says it is an assistant's, the key has an end, and a named owner exists.
func (a *API) shapeAssistantKey(ctx context.Context, tenantID string, req *apiTokenCreateRequest) error {
	if req.Subject = auth.AssistantSubject(req.Subject); req.Subject == "" {
		return errStatus(http.StatusBadRequest, "subject is required: a short name for the assistant, such as chat or coding-agent")
	}
	if req.AuthorityID != "" || req.ProfileName != "" {
		return errStatus(http.StatusBadRequest, "a key for an assistant takes no authority or rule limit")
	}
	if req.ExpiresAt == nil {
		lifetime := assistantKeyLifetime
		if limit := a.apiTokenMaxLifetime; limit > 0 && limit < lifetime {
			lifetime = limit
		}
		end := time.Now().Add(lifetime).UTC()
		if principal, err := requestAuthzPrincipal(ctx); err == nil && !principal.TokenExpiresAt.IsZero() && principal.TokenExpiresAt.Before(end) {
			end = principal.TokenExpiresAt
		}
		req.ExpiresAt = &end
	}
	req.OwnerID = strings.TrimSpace(req.OwnerID)
	if req.OwnerID == "" {
		return nil
	}
	const unknown = "owner_id names no owner: list them with trstctl-cli owners list"
	if _, err := googleuuid.Parse(req.OwnerID); err != nil {
		return errStatus(http.StatusUnprocessableEntity, unknown)
	}
	if _, err := a.store.GetOwner(ctx, tenantID, req.OwnerID); err != nil {
		if store.IsNotFound(err) {
			return errStatus(http.StatusUnprocessableEntity, unknown)
		}
		return err
	}
	return nil
}
