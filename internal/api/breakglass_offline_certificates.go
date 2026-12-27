// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// breakglassOfflineLimit bounds the reconciled emergency certificates one read lists.
const breakglassOfflineLimit = 100

type breakglassOfflineCertificate struct {
	RequestID string `json:"request_id"`
	Subject   string `json:"subject"`
	Reason    string `json:"reason"`
	Requester string `json:"requester"`
	// RequesterNamed says that the pinned policy of the emergency CA named the requester.
	// It is false for a bundle of an older signer, which asked for no name the policy knew.
	RequesterNamed bool      `json:"requester_named"`
	Approvals      []string  `json:"approvals"`
	Fingerprint    string    `json:"fingerprint"`
	IssuedAt       time.Time `json:"issued_at"`
	NotAfter       time.Time `json:"not_after"`
	Serial         string    `json:"serial,omitempty"`
	// Set once a person asked for the certificate to be revoked. The custodians then sign a
	// list of the emergency CA that names it.
	RevocationRequestedAt *time.Time `json:"revocation_requested_at,omitempty"`
	RevocationRequestedBy string     `json:"revocation_requested_by,omitempty"`
	RevocationNote        string     `json:"revocation_note,omitempty"`
}

type breakglassOfflineRevocationRequest struct {
	Reason string `json:"reason"`
}

func (a *API) listBreakglassOfflineCertificates(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	rows, err := a.store.ListBreakglassOfflineReceipts(r.Context(), tenantID, breakglassOfflineLimit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]breakglassOfflineCertificate, 0, len(rows))
	for _, row := range rows {
		items = append(items, offlineCertificateView(row))
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items})
}

func offlineCertificateView(row store.BreakglassOfflineReceipt) breakglassOfflineCertificate {
	return breakglassOfflineCertificate{RequestID: row.RequestID, Subject: row.Subject, Reason: row.Reason,
		Requester: row.Requester, RequesterNamed: row.RequesterNamed, Approvals: row.Approvals, Fingerprint: row.Fingerprint,
		IssuedAt: row.IssuedAt, NotAfter: row.NotAfter, Serial: row.Serial, RevocationRequestedAt: row.RevocationRequestedAt,
		RevocationRequestedBy: row.RevocationRequestedBy, RevocationNote: row.RevocationNote}
}

// requestBreakglassRevocation records that an emergency certificate has to go on the list of
// the emergency CA. The control plane holds no key that could sign that list.
//
//trstctl:mutation
func (a *API) requestBreakglassRevocation(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req breakglassOfflineRevocationRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" || len(reason) > 500 {
			return 0, nil, errStatus(http.StatusBadRequest, "reason is required (at most 500 characters)")
		}
		if a.orch == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "emergency certificate revocation is not configured")
		}
		id := r.PathValue("id")
		if _, err := a.store.GetBreakglassOfflineReceipt(ctx, tenantID, id); store.IsNotFound(err) {
			return 0, nil, errStatus(http.StatusNotFound, "no reconciled emergency certificate has this request ID")
		} else if err != nil {
			return 0, nil, err
		}
		if err := a.orch.RequestOfflineBreakglassRevocation(ctx, tenantID, projections.BreakglassOfflineRevocationRequested{RequestID: id, Note: reason}); err != nil {
			return 0, nil, err
		}
		row, err := a.store.GetBreakglassOfflineReceipt(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, offlineCertificateView(row), nil
	})
}

func breakglassOfflineSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	item := &Schema{Type: "object", Properties: map[string]*Schema{"request_id": str(), "subject": str(), "reason": str(), "requester": str(),
		"requester_named": {Type: "boolean"}, "approvals": {Type: "array", Items: str()}, "fingerprint": str(),
		"issued_at": timestamp(), "not_after": timestamp(), "serial": str(), "revocation_requested_at": timestamp(),
		"revocation_requested_by": str(), "revocation_note": str()},
		Required: []string{"request_id", "subject", "reason", "requester", "requester_named", "approvals", "fingerprint", "issued_at", "not_after"}}
	return map[string]*Schema{"BreakglassOfflineCertificate": item,
		"BreakglassOfflineRevocationRequest": {Type: "object", Properties: map[string]*Schema{"reason": str()}, Required: []string{"reason"}},
		"BreakglassOfflineCertificateList":   {Type: "object", Properties: map[string]*Schema{"items": {Type: "array", Items: ref("BreakglassOfflineCertificate")}, "next_cursor": str()}, Required: []string{"items"}}}
}
