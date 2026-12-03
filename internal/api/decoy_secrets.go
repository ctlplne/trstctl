// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/secretscan"
	"trstctl.com/trstctl/internal/store"
)

// Secret decoys (Q6): an application secret registered as bait. Planting is two
// steps on purpose: the secret is written through the ordinary create path, so
// it is indistinguishable from any other, and then registered here. The
// registry needs secrets:write, the planting permission, because a caller with
// only secrets:read is exactly who must not learn which secrets are bait.
//
// Every value read served to a caller (the native read, a historical version,
// reference resolution and the Vault-compatible KV read) is observed. Listing
// names, reading metadata, the access preview and trstctl's own scans read no
// value through these paths and never alert.

type decoySecretRegisterRequest struct {
	SecretName string `json:"secret_name"`
	Name       string `json:"name"`
	Placement  string `json:"placement"`
}

func (a *API) decoySecretRoutes() []route {
	idPath := []param{pathUUID("id")}
	return []route{
		{method: "POST", path: "/api/v1/secrets/honeytokens/secrets", opID: "registerDecoySecret",
			summary: "Register a stored application secret as a decoy whose every read alerts, naming the reader",
			handler: a.registerDecoySecret, reqSchema: "DecoySecretRegisterRequest", resSchema: "DecoySecret",
			successCode: "201", mutation: true, perm: authz.SecretsWrite},
		{method: "GET", path: "/api/v1/secrets/honeytokens/secrets", opID: "listDecoySecrets",
			summary: "List decoy secrets and who first read each one",
			handler: a.listDecoySecrets, query: []param{
				{name: "limit", typ: "integer", desc: "page size (1-100)"},
				{name: "cursor", typ: "string", desc: "opaque pagination cursor"},
			}, resSchema: "DecoySecretList", successCode: "200", perm: authz.SecretsWrite},
		{method: "GET", path: "/api/v1/secrets/honeytokens/secrets/{id}", opID: "getDecoySecret",
			summary: "Investigate one decoy secret and its first read",
			handler: a.getDecoySecret, pathParams: idPath, resSchema: "DecoySecret", successCode: "200", perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/honeytokens/secrets/{id}/retire", opID: "retireDecoySecret",
			summary: "Stop watching a decoy secret; the secret itself is left in place",
			handler: a.retireDecoySecret, pathParams: idPath, resSchema: "DecoySecret", successCode: "200",
			mutation: true, perm: authz.SecretsWrite},
	}
}

//trstctl:mutation
func (a *API) registerDecoySecret(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil || a.orch == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		var req decoySecretRegisterRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		req.SecretName = strings.TrimSpace(req.SecretName)
		req.Name, req.Placement = strings.TrimSpace(req.Name), strings.TrimSpace(req.Placement)
		if req.SecretName == "" || len(req.SecretName) > 1024 {
			return 0, nil, errStatus(http.StatusUnprocessableEntity, "secret_name (1-1024 characters) is required")
		}
		if !validHoneyTokenLabel(req.Name, 128) || !validHoneyTokenLabel(req.Placement, 256) {
			return 0, nil, errStatus(http.StatusUnprocessableEntity, "name (1-128 characters) and placement (1-256 characters) are required without control characters")
		}
		// A restricted environment answers a non-member as for a missing secret,
		// and a member without write access is refused (C0062).
		if err := a.requireSecretRead(ctx, tenantID, req.SecretName); err != nil {
			if errors.Is(err, store.ErrSecretNotFound) {
				return 0, nil, errStatus(http.StatusNotFound, "no such secret; create the bait secret through the secret store first, then register it")
			}
			return 0, nil, err
		}
		if err := a.requireSecretWrite(ctx, tenantID, req.SecretName); err != nil {
			return 0, nil, err
		}
		if _, err := a.secrets.be.Store.GetSecret(ctx, tenantID, req.SecretName); errors.Is(err, store.ErrSecretNotFound) {
			return 0, nil, errStatus(http.StatusNotFound, "no such secret; create the bait secret through the secret store first, then register it")
		} else if err != nil {
			return 0, nil, err
		}
		// Q6-L2: the projection lock spans the live-decoy check, the append and
		// its projection, so two concurrent registrations of one secret cannot
		// both pass the check: the second sees the first's decoy.
		var h store.HoneyToken
		err := a.store.WithProjectionLock(ctx, func(ctx context.Context) error {
			if _, live, err := a.store.LookupLiveDecoySecret(ctx, tenantID, req.SecretName); err != nil {
				return err
			} else if live {
				return errStatus(http.StatusConflict, "this secret is already a decoy")
			}
			var err error
			h, err = a.orch.RegisterDecoySecret(ctx, tenantID, req.Name, req.Placement, req.SecretName)
			return err
		})
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, h, nil
	})
}

// DecoySecretValues are the tenant's live decoy secrets with their current
// values, for trstctl's own scans to tell a planted decoy from a leak (Q6-L4).
// It is not a read anyone made, so it raises no alert; the caller compares the
// values in memory and wipes them (secretscan.WipeKnownValues).
func (a *API) DecoySecretValues(ctx context.Context, tenantID string) ([]secretscan.KnownValue, error) {
	if a == nil || a.secrets == nil || a.store == nil {
		return nil, nil
	}
	var out []secretscan.KnownValue
	after := ""
	for {
		page, err := a.store.ListDecoySecretsPage(ctx, tenantID, after, 100)
		if err != nil {
			secretscan.WipeKnownValues(out)
			return nil, err
		}
		for _, h := range page {
			if h.State == "revoked" || h.SecretName == "" {
				continue
			}
			rec, err := a.secrets.be.Store.GetSecret(ctx, tenantID, h.SecretName)
			if errors.Is(err, store.ErrSecretNotFound) {
				continue
			}
			if err != nil {
				secretscan.WipeKnownValues(out)
				return nil, err
			}
			plain, err := a.secrets.open(ctx, tenantID, rec.Sealed, sealAAD(tenantID, h.SecretName))
			if err != nil {
				secretscan.WipeKnownValues(out)
				return nil, err
			}
			out = append(out, secretscan.KnownValue{ID: h.ID, Name: h.Name, Value: plain})
		}
		if len(page) < 100 {
			return out, nil
		}
		after = page[len(page)-1].ID
	}
}

// MovedSecretValues are the values of moves, each read from the version the
// leak moved into, for a scan of their source to re-check their history
// residue (P6-L5). Each KnownValue's ID is the finding. A move whose secret or
// version is gone is left out: there is nothing to look for. It is not a
// read anyone made, so it counts as no consumer's read; the caller compares
// the values in memory and wipes them (secretscan.WipeKnownValues).
func (a *API) MovedSecretValues(ctx context.Context, tenantID string, moves []store.DiscoveryFindingSecretMove) ([]secretscan.KnownValue, error) {
	if a == nil || a.secrets == nil {
		return nil, nil
	}
	var out []secretscan.KnownValue
	for _, m := range moves {
		rec, err := a.secrets.be.Store.GetSecretVersion(ctx, tenantID, m.SecretName, m.SecretVersion)
		if errors.Is(err, store.ErrSecretNotFound) {
			continue
		}
		if err != nil {
			secretscan.WipeKnownValues(out)
			return nil, err
		}
		plain, err := a.secrets.open(ctx, tenantID, rec.Sealed, sealAAD(tenantID, m.SecretName))
		if err != nil {
			secretscan.WipeKnownValues(out)
			return nil, err
		}
		out = append(out, secretscan.KnownValue{ID: m.FindingID, Name: m.SecretName, Value: plain})
	}
	return out, nil
}

func (a *API) listDecoySecrets(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, after, err := a.pageParams(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	items, err := a.store.ListDecoySecretsPage(r.Context(), tenantID, after, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	next := ""
	if len(items) == limit {
		next = encodeCursor(items[len(items)-1].ID)
	}
	visible := make([]store.HoneyToken, 0, len(items))
	for _, h := range items {
		if err := a.requireSecretRead(r.Context(), tenantID, h.SecretName); err != nil {
			if errors.Is(err, store.ErrSecretNotFound) {
				continue // a restricted environment's decoy is not the caller's to see
			}
			a.writeError(w, err)
			return
		}
		visible = append(visible, h)
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": visible, "next_cursor": next})
}

func (a *API) decoySecret(ctx context.Context, tenantID, id string) (store.HoneyToken, error) {
	h, err := a.store.GetHoneyToken(ctx, tenantID, id)
	if store.IsNotFound(err) || (err == nil && h.Kind != "secret") {
		return store.HoneyToken{}, errStatus(http.StatusNotFound, "decoy secret not found")
	}
	if err == nil {
		if rerr := a.requireSecretRead(ctx, tenantID, h.SecretName); rerr != nil {
			if errors.Is(rerr, store.ErrSecretNotFound) {
				return store.HoneyToken{}, errStatus(http.StatusNotFound, "decoy secret not found")
			}
			return store.HoneyToken{}, rerr
		}
	}
	return h, err
}

func (a *API) getDecoySecret(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	h, err := a.decoySecret(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, h)
}

//trstctl:mutation
func (a *API) retireDecoySecret(w http.ResponseWriter, r *http.Request) {
	if a.orch == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "decoys are not configured"))
		return
	}
	id := r.PathValue("id")
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		h, err := a.decoySecret(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		if h.State != "revoked" {
			if err := a.orch.RevokeHoneyToken(ctx, tenantID, id); err != nil {
				return 0, nil, err
			}
		}
		h, err = a.decoySecret(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, h, nil
	})
}

// observeDecoySecretRead records a served value read of any decoy among names
// before the value is written to the caller. A read that cannot be recorded is
// refused, so a decoy value is never served unwatched.
func (a *API) observeDecoySecretRead(r *http.Request, tenantID string, names ...string) error {
	if a.orch == nil || a.store == nil {
		return nil
	}
	reader := ""
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		id, live, err := a.store.LookupLiveDecoySecret(r.Context(), tenantID, name)
		if err != nil {
			return err
		}
		if !live {
			continue
		}
		if reader == "" {
			if reader, err = requestPrincipalSubject(r.Context()); err != nil {
				return err
			}
		}
		route := strings.TrimPrefix(r.Pattern, r.Method+" ")
		if err := a.orch.RecordDecoySecretRead(r.Context(), tenantID, id, reader, r.Method, route); err != nil {
			return err
		}
	}
	return nil
}

// decoyReadCollector gathers every secret a reference resolution opened, so a
// decoy reached through ${secret.path} is observed like a direct read. Only the
// served read installs it; other resolvers (the access preview) never do.
type decoyReadCollectorKey struct{}

func withDecoyReadCollector(ctx context.Context) (context.Context, *[]string) {
	names := &[]string{}
	return context.WithValue(ctx, decoyReadCollectorKey{}, names), names
}

func collectDecoyRead(ctx context.Context, name string) {
	if names, ok := ctx.Value(decoyReadCollectorKey{}).(*[]string); ok {
		*names = append(*names, name)
	}
}
