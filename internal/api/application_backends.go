// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/store"
)

type backendReviewRequest struct {
	PreviousReviewID string                  `json:"previous_review_id,omitempty"`
	Backends         []store.BackendRevision `json:"backends"`
}

//trstctl:mutation
func (a *API) reviewApplicationBackends(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		var req backendReviewRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		id := r.PathValue("id")
		if !validUUIDText(id) || !store.ValidBackendRevisions(req.Backends) {
			return 0, nil, errStatus(http.StatusBadRequest, "Select between 1 and 100 distinct deployment targets with their current revisions.")
		}
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		scope := authz.Scope{TenantID: tenantID}
		for _, perm := range []authz.Permission{authz.IdentitiesRead, authz.IdentitiesWrite, authz.ConnectorsRead, authz.CertsRead} {
			if !principal.Can(perm, scope) || a.checkABAC(ctx, r, principal, perm, scope) != nil {
				return 0, nil, errStatus(http.StatusForbidden, "Review requires identity and connector read and write access plus certificate read access.")
			}
		}
		review, err := a.orch.ReviewApplicationBackends(ctx, tenantID, id, req.PreviousReviewID, req.Backends)
		if errors.Is(err, store.ErrBackendReviewConflict) {
			return 0, nil, errWithStatus(http.StatusConflict, err)
		}
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, review, nil
	})
}

func (a *API) applicationVerification(ctx context.Context, tenantID, identityID, bound string, cert store.Certificate, hasActive bool, delivery store.InventoryEvidence) (*cbom.ApplicationVerification, error) {
	if !applicationSectionAllowed(ctx, tenantID, authz.ConnectorsRead) || !applicationSectionAllowed(ctx, tenantID, authz.CertsRead) {
		return nil, nil
	}
	review, members, err := a.store.ApplicationBackends(ctx, tenantID, identityID)
	if err != nil || review.ReviewID == "" {
		return nil, err
	}
	var before store.Certificate
	if hasActive && cert.ReplacesID != nil {
		before, err = a.store.GetCertificate(ctx, tenantID, *cert.ReplacesID)
		if err != nil && !store.IsNotFound(err) {
			return nil, err
		}
	}
	ids := make([]string, 0, len(members))
	for _, member := range members {
		ids = append(ids, member.TargetID)
	}
	rows, err := a.store.ApplicationEndpointVerifications(ctx, tenantID, identityID, ids)
	if err != nil {
		return nil, err
	}
	return evaluateApplication(time.Now().UTC(), tenantID, bound, review, members, cert, before, hasActive, delivery, rows), nil
}

// Use the same rollout decision for an identity export and an application snapshot.
func evaluateApplication(now time.Time, tenantID, bound string, review store.ApplicationBackendReview, members []store.ApplicationBackend, cert, before store.Certificate, hasActive bool, delivery store.InventoryEvidence, rows []store.EndpointVerification) *cbom.ApplicationVerification {
	if review.ReviewID == "" {
		return nil
	}
	change := cbom.ApplicationChange{TenantID: tenantID, ReviewID: review.ReviewID, Direction: "replace", StartedAt: review.ReviewedAt}
	included := bound == ""
	for _, member := range members {
		change.Backends = append(change.Backends, cbom.ReviewedBackend{TargetID: member.TargetID, Name: member.Name, Address: strings.TrimSpace(member.Address), ServerName: strings.TrimSpace(member.ServerName), Revision: member.Revision, RevisionChanged: !member.Current})
		included = included || member.TargetID == bound
	}
	if hasActive && included {
		change.Fingerprint = cert.Fingerprint
		if cert.CreatedAt.After(change.StartedAt) {
			change.StartedAt = cert.CreatedAt
		}
		canRestore := false
		if cert.ReplacesID != nil {
			change.Previous = before.Fingerprint
			canRestore = before.Status == "active" || before.Status == "superseded"
		}
		// Use the same target-bound delivery as the inventory. A late
		// receipt from a previous route must not reverse this change.
		if bound != "" && !delivery.DeliveredAt.Before(cert.CreatedAt) {
			if delivery.DeliveredAt.After(change.StartedAt) {
				change.StartedAt = delivery.DeliveredAt
			}
			if delivery.ReceiptStatus == "rolled_back" {
				change.Direction = "rollback"
				if !canRestore || delivery.Fingerprint != change.Previous {
					change.Previous = ""
				}
			}
		}
	}
	result := change.Evaluate(now, rows)
	return &result
}

func applicationVerificationSchema() *Schema {
	member := object(map[string]*Schema{
		"target_id": uuid(), "name": str(), "address": str(), "server_name": str(), "revision": str(), "revision_changed": {Type: "boolean"},
		"observed_fingerprint": str(), "checked_at": timestamp(), "agent": str(), "evidence_digest": str(), "state": str(), "next_action": str(),
	}, "target_id", "name", "address", "revision", "state")
	return object(map[string]*Schema{
		"review_id": str(), "started_at": timestamp(), "as_of": timestamp(), "direction": str(), "state": str(), "previous": str(),
		"fingerprint": str(), "verified": {Type: "integer"}, "expected": {Type: "integer"}, "backends": {Type: "array", Items: member},
	}, "review_id", "started_at", "as_of", "direction", "state", "verified", "expected", "backends")
}

//trstctl:mutation
func (a *API) verifyApplicationBackends(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	scope := authz.Scope{TenantID: principal.TenantID}
	for _, perm := range []authz.Permission{authz.IdentitiesRead, authz.IdentitiesWrite, authz.ConnectorsRead, authz.CertsRead} {
		if !principal.Can(perm, scope) || a.checkABAC(ctx, r, principal, perm, scope) != nil {
			a.writeError(w, errStatus(http.StatusForbidden, "Checking reviewed servers requires identity and connector read and write access plus certificate read access."))
			return
		}
	}
	key := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, key, func(ctx context.Context, tenantID string) (int, any, error) {
		var req struct {
			ReviewID    string `json:"review_id"`
			Fingerprint string `json:"expected_fingerprint"`
		}
		if err := decodeJSONWithLimitOptions(r, &req, defaultRESTJSONBodyLimit, true); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		id := r.PathValue("id")
		if _, err := hex.DecodeString(req.Fingerprint); err != nil || len(req.Fingerprint) != 64 || !validUUIDText(id) || strings.TrimSpace(req.ReviewID) == "" || len(req.ReviewID) > 256 {
			return 0, nil, errStatus(http.StatusBadRequest, "Select the current backend review and the expected SHA-256 certificate fingerprint.")
		}
		event, count, err := a.orch.RequestApplicationRecheck(ctx, tenantID, id, req.ReviewID, req.Fingerprint, principal.Subject, key)
		if errors.Is(err, store.ErrBackendReviewConflict) {
			return 0, nil, errWithStatus(http.StatusConflict, err)
		}
		if err != nil {
			return 0, nil, err
		}
		return http.StatusAccepted, map[string]any{"request_id": event.ID, "queued_at": event.Time.UTC(), "expected": count}, nil
	})
}
