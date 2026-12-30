// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/store"
)

var idSpace = uuid.MustParse("5a0c3a2e-2a53-4a57-9d5c-0f3f8e0d9a41")

// List is a page of a collection.
type List[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// apiError turns a failure into the answer a person reads.
func apiError(err error) error {
	var said refusal
	switch {
	case errors.As(err, &said):
		return api.ErrStatus(said.status, said.sentence)
	case errors.Is(err, ErrNotFound):
		return api.ErrStatus(http.StatusNotFound, "There is no such instance or record.")
	}
	return err
}

// ServeCMDBSync implements api.CMDBSyncService. The route has already checked
// the caller's permission.
func (s *Service) ServeCMDBSync(a *api.API, op string, w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.Tenant(r)
	if !ok {
		a.WriteProblemUnauthorized(w)
		return
	}
	ids := map[string]string{}
	for _, name := range []string{"id", "item"} {
		if raw := r.PathValue(name); raw != "" {
			parsed, err := uuid.Parse(raw)
			if err != nil {
				a.WriteError(w, apiError(ErrNotFound))
				return
			}
			ids[name] = parsed.String()
		}
	}
	id := ids["id"]
	if op == "createCMDBSyncInstance" {
		// Retrying a creation addresses the same instance and takes the same lock.
		id = uuid.NewSHA1(idSpace, []byte(tenantID+"\x00"+r.Header.Get("Idempotency-Key"))).String()
	}
	change := func(status int, do func(ctx context.Context, tenantID string) (any, error)) {
		mutate := a.Mutate
		if op == "enableCMDBSyncInstance" {
			// A pending review has already recorded the request. Keep the
			// key bound to that exact body while the caller waits for votes.
			// A retry rechecks approval until activation succeeds.
			mutate = a.MutateDurable
		}
		mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
			// Keep the reviewed settings and last stop fixed from the approval
			// check through activation on every replica. A slow remote preview
			// acquires this lock only after the network request completes.
			switch op {
			case "createCMDBSyncInstance", "updateCMDBSyncInstance", "removeCMDBSyncInstance",
				"setCMDBSyncCredential", "enableCMDBSyncInstance", "disableCMDBSyncInstance":
				var out any
				err := s.Store.WithRecordEditLock(ctx, tenantID, "cmdb-sync:"+id, func(locked context.Context) error {
					var err error
					out, err = do(locked, tenantID)
					return err
				})
				if errors.Is(err, store.ErrRecordEditBusy) {
					return 0, nil, api.ErrStatus(http.StatusConflict, "Another change to this instance is in progress. Reload it and retry.")
				}
				return status, out, apiError(err)
			default:
				out, err := do(ctx, tenantID)
				return status, out, apiError(err)
			}
		})
	}
	changeJSON := func(status int, do func(ctx context.Context, tenantID string) (any, error)) {
		api.RequireMutationBody(r)
		change(status, do)
	}
	read := func(out any, err error) {
		if err != nil {
			a.WriteError(w, apiError(err))
			return
		}
		a.WriteJSON(w, http.StatusOK, out)
	}
	// A record says what is in a certificate, so it needs the right to read certificates.
	certificates := func() bool {
		if a.Permits(r, tenantID, authz.CertsRead) {
			return true
		}
		a.WriteError(w, api.ErrStatus(http.StatusForbidden, "Your role does not let you read certificates, so it does not let you see their ServiceNow records."))
		return false
	}
	ctx := r.Context()
	save := func(status int, id string, create bool) {
		mayEgress := a.Permits(r, tenantID, authz.PrivateEgress)
		changeJSON(status, func(ctx context.Context, tenantID string) (any, error) {
			var req SaveRequest
			defer func() { secret.Wipe(req.Credential) }()
			if err := api.DecodeJSONStrict(r, &req); err != nil {
				return nil, err
			}
			return s.Save(ctx, tenantID, id, req, create, mayEgress)
		})
	}
	switch op {
	case "listCMDBSyncInstances":
		out, err := (Reader{s.Store}).Instances(ctx, tenantID, "")
		read(List[Instance]{Items: out}, err)
	case "getCMDBSyncInstance":
		read(s.Status(ctx, tenantID, id))
	case "createCMDBSyncInstance":
		save(http.StatusCreated, id, true)
	case "updateCMDBSyncInstance":
		save(http.StatusOK, id, false)
	case "removeCMDBSyncInstance":
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) { return s.Remove(ctx, tenantID, id) })
	case "setCMDBSyncCredential":
		changeJSON(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			var req struct {
				Credential Credential `json:"credential"`
			}
			defer func() { secret.Wipe(req.Credential) }()
			if err := api.DecodeJSONStrict(r, &req); err != nil {
				return nil, err
			}
			return s.SetCredential(ctx, tenantID, id, req.Credential)
		})
	case "previewCMDBSyncInstance":
		if !certificates() {
			return
		}
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) { return s.Preview(ctx, tenantID, id) })
	case "enableCMDBSyncInstance":
		s.serveEnable(a, w, r, id, changeJSON)
	case "disableCMDBSyncInstance":
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) { return s.Disable(ctx, tenantID, id) })
	case "syncCMDBSyncInstance":
		change(http.StatusAccepted, func(ctx context.Context, tenantID string) (any, error) { return s.SyncNow(ctx, tenantID, id) })
	case "listCMDBSyncItems":
		if !certificates() {
			return
		}
		query := r.URL.Query()
		limit := 50
		if raw := query.Get("limit"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 500 {
				a.WriteError(w, apiError(refuse("limit must be 1-500.")))
				return
			}
			limit = n
		}
		if _, err := s.instance(ctx, tenantID, id); err != nil {
			a.WriteError(w, apiError(err))
			return
		}
		items, err := (Reader{s.Store}).Items(ctx, tenantID, id, query.Get("status"), query.Get("cursor"), limit+1)
		page := List[Item]{Items: items}
		if len(items) > limit {
			page.Items, page.NextCursor = items[:limit], items[limit-1].ItemID
		}
		read(page, err)
	case "decideCMDBSyncItem":
		if !certificates() {
			return
		}
		changeJSON(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			var req Decision
			if err := api.DecodeJSONStrict(r, &req); err != nil {
				return nil, err
			}
			return s.Decide(ctx, tenantID, id, ids["item"], req)
		})
	default:
		a.WriteError(w, api.ErrStatus(http.StatusNotFound, "no such route"))
	}
}

// serveEnable switches on the exact instance an independent reviewer approved.
func (s *Service) serveEnable(a *api.API, w http.ResponseWriter, r *http.Request, id string,
	change func(int, func(context.Context, string) (any, error))) {
	change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
		var req struct {
			Reason string `json:"reason"`
		}
		if err := api.DecodeJSONStrict(r, &req); err != nil {
			return nil, err
		}
		i, statement, err := s.ReadyToEnable(ctx, tenantID, id)
		if err != nil {
			return nil, err
		}
		requester, err := api.AuthenticatedPrincipalSubject(ctx)
		if err != nil {
			return nil, api.ErrStatus(http.StatusUnauthorized, "an authenticated requester is required")
		}
		// From the last time it was off: switching on again is a new decision.
		from := "new"
		if i.DisabledAt != nil {
			from = i.DisabledAt.UTC().Format("2006-01-02T15:04:05.000000Z")
		}
		if err := a.GovernChange(ctx, tenantID, requester, r.Header.Get("Idempotency-Key"), api.LicensedChange{
			Change: "cmdb_sync.enable", ResourceKind: "cmdb_sync_instance", Action: "enable", ResourceID: id,
			Name: i.Settings.Name, From: from, Reason: req.Reason, Statement: statement,
		}); err != nil {
			return nil, err
		}
		return s.EnableApproved(ctx, tenantID, i)
	})
}

// Status is one instance with how many records wait to be written.
func (s *Service) Status(ctx context.Context, tenantID, id string) (Instance, error) {
	i, err := s.instance(ctx, tenantID, id)
	if err != nil {
		return i, err
	}
	if i.State == StateEnabled {
		due, _, _, err := s.due(ctx, tenantID, i)
		if err != nil {
			return i, err
		}
		i.Waiting = len(due)
	}
	return i, nil
}
