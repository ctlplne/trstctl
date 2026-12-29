// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

// Validate pagination even when a restricted caller gets only the scan rows.
func mcpCBOMSelectors(req mcpCallRequest) error {
	if raw, ok := req.Query["limit"]; ok {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || n < 1 || n > 100 {
			return errStatus(http.StatusBadRequest, "limit must be between 1 and 100")
		}
	}
	if raw := strings.TrimSpace(req.Query["cursor"]); raw != "" {
		id, err := decodeCursor(raw)
		if err != nil || !validUUIDText(id) {
			return errStatus(http.StatusBadRequest, "invalid certificate inventory cursor")
		}
	}
	return nil
}

func (a *API) mcpCryptoInventory(r *http.Request, req mcpCallRequest) (mcpEvidence, error) {
	// The native subject is a local filter. The REST endpoint accepts only
	// certificate paging arguments and returns the same unpaged scan rows.
	subject := strings.TrimSpace(req.Subject)
	req.Subject = ""
	q, err := mcpInventoryViews["rest_list_cbom_assets"].query(req)
	if err != nil {
		return mcpEvidence{}, err
	}
	var inv CBOMInventoryResponse
	if err := a.mcpRead(r, mcpRESTURL("/api/v1/cbom/assets", q), &inv); err != nil {
		return mcpEvidence{}, err
	}
	return mcpCBOMEvidence(inv, subject, q["cursor"] != "")
}

func mcpCBOMResult(tool string, req mcpCallRequest, body []byte) (mcpCallResponse, error) {
	var inv CBOMInventoryResponse
	if err := json.Unmarshal(body, &inv); err != nil {
		return mcpCallResponse{}, err
	}
	ev, err := mcpCBOMEvidence(inv, "", req.Query["cursor"] != "")
	if err != nil {
		return mcpCallResponse{}, err
	}
	return ev.result(tool), nil
}

// An inventory record describes a certificate. A scan describes a use of
// cryptography. Link the two by fingerprint without treating one as proof
// of the other. Distinct locations may serve the same certificate.
func mcpCBOMEvidence(inv CBOMInventoryResponse, subject string, continuation bool) (mcpEvidence, error) {
	if inv.Items == nil {
		return mcpEvidence{}, errors.New("missing CBOM scan results")
	}
	ev := mcpEvidence{citations: []string{"GET /api/v1/cbom/assets"}}
	if !continuation {
		ev = mcpScanEvidence(inv.Items, subject)
		// Scan locations and library labels can contain user-supplied text.
		// Keep their stable record and fingerprint references separate.
		for i := range ev.findings {
			f := &ev.findings[i]
			f.Summary = aimodel.DefaultRedactor(f.Summary)
			for field, value := range f.Attributes {
				f.Attributes[field] = aimodel.DefaultRedactor(value)
			}
		}
		ev.text = aimodel.DefaultRedactor(ev.text)
	} else {
		ev.text = "Continuing certificate inventory. Scan observations appear on the first page."
	}
	page := inv.CertificateKeys
	if page == nil {
		ev.partial = append(ev.partial, "certificate inventory keys (certs:read)")
		return ev, nil
	}
	if page.Items == nil || len(page.Items) > 100 {
		return mcpEvidence{}, errors.New("invalid CBOM certificate page")
	}
	if page.NextCursor != "" {
		cursor, err := decodeCursor(page.NextCursor)
		if err != nil || !validUUIDText(cursor) || len(page.Items) == 0 || cursor != page.Items[len(page.Items)-1].CertificateID {
			return mcpEvidence{}, errors.New("invalid CBOM continuation")
		}
		ev.nextCursor = page.NextCursor
		ev.truncated = true
		ev.notes = append(ev.notes, "More certificate records remain. Pass next_cursor as query.cursor with the same filters.")
	}
	keys := make([]mcpserver.Finding, 0, len(page.Items))
	for _, k := range page.Items {
		if !validUUIDText(k.CertificateID) {
			return mcpEvidence{}, errors.New("invalid CBOM certificate ID")
		}
		attrs := map[string]string{"certificate_id": k.CertificateID, "status": k.Status, "evidence": k.Evidence}
		switch k.Evidence {
		case "verified_leaf", store.CBOMEvidenceRecordedFacts:
			attrs["algorithm"] = k.Algorithm
			attrs["key_bits"] = mcpNonZero(k.KeyBits)
		case "metadata_only", "unverified_leaf":
			// A fingerprint or unreadable leaf cannot establish the algorithm.
		default:
			return mcpEvidence{}, errors.New("unknown certificate evidence")
		}
		if !mcpMentions(subject, attrs["algorithm"], k.CertificateID, k.Fingerprint, k.Subject) {
			continue
		}
		f := mcpInventoryRecord("certificate_key", k.CertificateID, "certificates", "Certificate inventory record. Verify the live endpoint separately.", time.Time{}, attrs)
		if k.Subject != "" {
			f.Attributes["subject"] = mcpQuoted(k.Subject)
			listQuoted(f.Attributes, []string{"subject"})
		}
		f.EvidenceIDs = []string{"certificate:" + k.CertificateID}
		if mcpPublicFingerprint(k.Fingerprint) {
			f.EvidenceIDs = append(f.EvidenceIDs, "fingerprint:"+strings.ToLower(k.Fingerprint))
		}
		keys = append(keys, f)
	}
	// Keep each page of certificate results reachable even when many scan
	// observations hit the independent evidence cap.
	ev.findings = append(keys, ev.findings...)
	ev.text += fmt.Sprintf(" %s%s on this page. Inventory alone does not establish deployment.", mcpCount(len(keys), "certificate record"), mcpSubjectSuffix(aimodel.DefaultRedactor(subject)))
	return ev, nil
}
