// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"time"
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
		items = append(items, breakglassOfflineCertificate{RequestID: row.RequestID, Subject: row.Subject, Reason: row.Reason,
			Requester: row.Requester, RequesterNamed: row.RequesterNamed, Approvals: row.Approvals, Fingerprint: row.Fingerprint,
			IssuedAt: row.IssuedAt, NotAfter: row.NotAfter})
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items})
}

func breakglassOfflineSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	item := &Schema{Type: "object", Properties: map[string]*Schema{"request_id": str(), "subject": str(), "reason": str(), "requester": str(),
		"requester_named": {Type: "boolean"}, "approvals": {Type: "array", Items: str()}, "fingerprint": str(),
		"issued_at": timestamp(), "not_after": timestamp()},
		Required: []string{"request_id", "subject", "reason", "requester", "requester_named", "approvals", "fingerprint", "issued_at", "not_after"}}
	return map[string]*Schema{"BreakglassOfflineCertificate": item,
		"BreakglassOfflineCertificateList": {Type: "object", Properties: map[string]*Schema{"items": {Type: "array", Items: ref("BreakglassOfflineCertificate")}, "next_cursor": str()}, Required: []string{"items"}}}
}
