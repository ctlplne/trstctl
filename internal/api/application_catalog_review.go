// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func applicationCatalogPermissions(write bool) []authz.Permission {
	required := []authz.Permission{authz.IdentitiesRead, authz.OwnersRead, authz.CertsRead, authz.ConnectorsRead, authz.RiskRead}
	if write {
		required = append(required, authz.IdentitiesWrite, authz.OwnersWrite)
	}
	return required
}

func (a *API) allowCatalogAccess(r *http.Request, tenantID string, write bool) bool {
	principal, err := a.principal(r)
	if err != nil {
		return false
	}
	scope := authz.Scope{TenantID: tenantID}
	for _, perm := range applicationCatalogPermissions(write) {
		if !principal.Can(perm, scope) || a.checkABAC(r.Context(), r, principal, perm, scope) != nil {
			return false
		}
	}
	return true
}

// Keep the operator's digest tied to the exact file, including whitespace
// stripped by the REST decoder around json.RawMessage.
func readEstateCatalog(r *http.Request, tenantID string) (cbom.ApplicationCatalog, string, error) {
	var cat cbom.ApplicationCatalog
	var wire bytes.Buffer
	defer func() { secret.Wipe(wire.Bytes()) }()
	body := r.WithContext(r.Context())
	if r.Body != nil {
		body.Body = io.NopCloser(io.TeeReader(r.Body, &wire))
	}
	var raw json.RawMessage
	if err := decodeJSON(body, &raw); err != nil {
		return cat, "", err
	}
	if err := cbom.DecodeApplicationCatalog(raw, &cat); err != nil || cat.TenantID != tenantID {
		return cat, "", errStatus(http.StatusBadRequest, "Choose a version 1 application catalog for this tenant with unique, lowercase fields.")
	}
	if err := validateEstateCatalog(cat); err != nil {
		return cat, "", errWithStatus(http.StatusBadRequest, err)
	}
	return cat, "sha256:" + crypto.SHA256Hex(wire.Bytes()), nil
}

func validCatalogApplication(id string) bool {
	return id != "" && len(id) <= 512 && strings.TrimSpace(id) == id && !strings.ContainsAny(id, "\r\n\x00")
}

//trstctl:mutation
func (a *API) reviewApplicationCatalog(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	// Recheck all grants before looking up even a previously recorded response.
	if !a.allowCatalogAccess(r, tenantID, true) {
		a.writeError(w, errStatus(403, "Review requires application inventory access and permission to change owners and identities."))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		cat, digest, err := readEstateCatalog(r, tenantID)
		if err != nil {
			return 0, nil, err
		}
		q := r.URL.Query()
		prev := q.Get("previous_review_id")
		if len(q["catalog_sha256"]) != 1 || q.Get("catalog_sha256") != digest || len(q["previous_review_id"]) > 1 || len(prev) > 128 || strings.ContainsAny(prev, "\r\n\x00") {
			return 0, nil, errStatus(400, "Compare the same catalog file again and select its current review.")
		}
		if !validCatalogApplication(cat.ApplicationID) || len(cat.Source) > 256 || len(cat.Revision) > 256 {
			return 0, nil, errStatus(400, "Use an application ID up to 512 bytes and a catalog source and revision up to 256 bytes each.")
		}
		result, err := a.orch.ReviewApplicationCatalog(ctx, tenantID, projections.ApplicationCatalogReviewed{PreviousReviewID: prev, CatalogSHA256: digest, Catalog: cat})
		switch {
		case errors.Is(err, store.ErrCatalogReviewConflict), errors.Is(err, orchestrator.ErrTicketConflict):
			return 0, nil, errWithStatus(http.StatusConflict, err)
		case errors.Is(err, orchestrator.ErrCatalogUnavailable):
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		case errors.Is(err, events.ErrEventPayloadTooLarge):
			return 0, nil, errStatus(413, "The normalized catalog exceeds the review event size limit.")
		case err != nil:
			return 0, nil, err
		}
		return http.StatusOK, result, nil
	})
}
