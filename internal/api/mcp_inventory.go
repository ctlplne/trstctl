// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/mcpserver"
)

// Inventory tools accept a small, explicit query vocabulary. An unknown filter
// must fail rather than quietly broaden a security operator's question.
func mcpInventoryQuery(tool string, req mcpCallRequest) (map[string]string, error) {
	allowed := map[string]bool{"q": true, "filter": true, "limit": true, "cursor": true}
	if tool == "query_credentials" {
		allowed["kind"] = true
	} else {
		allowed["order"] = true
		allowed["expiring_before"] = true
		allowed["expiring_from"] = true
	}
	query := make(map[string]string, len(req.Query))
	for k, v := range req.Query {
		if !allowed[k] {
			return nil, errStatus(http.StatusBadRequest, "unsupported inventory filter: "+k)
		}
		query[k] = strings.TrimSpace(v)
	}
	search := strings.TrimSpace(req.Subject)
	for _, key := range []string{"q", "filter"} {
		if value := query[key]; value != "" {
			if search != "" && search != value {
				return nil, errStatus(http.StatusBadRequest, "subject, q and filter must agree when supplied together")
			}
			search = value
		}
	}
	delete(query, "filter")
	if search != "" {
		query["q"] = search
	}
	return query, nil
}

// mcpInventoryResult projects only approved public metadata from the guarded
// inventory route. It never forwards raw REST JSON, identity attributes, PEM,
// secret values or other fields that could appear in future REST responses.
func mcpInventoryResult(tool string, body []byte) (mcpCallResponse, error) {
	var page struct {
		Items      []json.RawMessage `json:"items"`
		NextCursor string            `json:"next_cursor"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return mcpCallResponse{}, fmt.Errorf("decode inventory page: %w", err)
	}
	findings := make([]mcpserver.Finding, 0, len(page.Items))
	for _, raw := range page.Items {
		if tool == "rest_list_certificates" {
			var c certificateResponse
			if err := json.Unmarshal(raw, &c); err != nil || c.ID == "" {
				return mcpCallResponse{}, fmt.Errorf("invalid certificate inventory row")
			}
			ref := "certificate:" + c.ID
			attrs := map[string]string{
				"subject": aimodel.DefaultRedactor(c.Subject), "issuer": aimodel.DefaultRedactor(c.Issuer),
				"serial": aimodel.DefaultRedactor(c.Serial), "fingerprint": c.Fingerprint, "status": c.Status,
				"key_algorithm": aimodel.DefaultRedactor(c.KeyAlgorithm), "source": aimodel.DefaultRedactor(c.Source),
			}
			if c.OwnerID != nil {
				attrs["owner_id"] = *c.OwnerID
			}
			if c.NotAfter != nil {
				attrs["not_after"] = c.NotAfter.UTC().Format("2006-01-02T15:04:05Z07:00")
			}
			findings = append(findings, mcpserver.Finding{FindingID: ref, Kind: "certificate", Summary: "Certificate inventory record " + c.ID,
				EvidenceIDs: []string{ref}, Source: "certificates", ObservedAt: mcpserver.At(c.CreatedAt),
				Confidence: mcpserver.ConfidenceRecorded, Attributes: attrs})
			continue
		}
		var id identityResponse
		if err := json.Unmarshal(raw, &id); err != nil || id.ID == "" {
			return mcpCallResponse{}, fmt.Errorf("invalid credential identity row")
		}
		ref := "identity:" + id.ID
		attrs := map[string]string{"name": aimodel.DefaultRedactor(id.Name), "kind": id.Kind, "status": id.Status, "owner_id": id.OwnerID}
		if id.IssuerID != nil {
			attrs["issuer_id"] = *id.IssuerID
		}
		if id.NotAfter != nil {
			attrs["not_after"] = id.NotAfter.UTC().Format("2006-01-02T15:04:05Z07:00")
		}
		findings = append(findings, mcpserver.Finding{FindingID: ref, Kind: "identity", Summary: "Credential identity " + id.ID,
			EvidenceIDs: []string{ref}, Source: "identities", ObservedAt: mcpserver.At(id.CreatedAt),
			Confidence: mcpserver.ConfidenceRecorded, Attributes: attrs})
	}
	text := fmt.Sprintf("%d %s inventory records in this page", len(findings), map[bool]string{true: "certificate", false: "credential"}[tool == "rest_list_certificates"])
	result := mcpResult(tool, text, nil, findings)
	result.NextCursor = page.NextCursor
	result.Truncated = page.NextCursor != ""
	complete := page.NextCursor == ""
	result.Sufficient = &complete
	result.Citations = make([]string, 0, len(findings))
	for _, finding := range findings {
		result.Citations = append(result.Citations, finding.EvidenceIDs[0])
	}
	return result, nil
}
