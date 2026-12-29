// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

const (
	mcpPrivacyExportTool  = "rest_export_privacy_subject"
	mcpPrivacyPreviewTool = "rest_preview_privacy_subject_erasure"
)

var errMCPPrivacy = errors.New("inconsistent privacy review")

// Distinguish a misspelt or conflicting selector from a subject with no records.
// Only the native routes authorize and audit a disclosure.
func mcpPrivacyRequest(tool string, raw json.RawMessage) (privacySubjectErasureRequest, error) {
	var req privacySubjectErasureRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if !mcpUniqueObjectKeys(raw) {
		return req, errMCPPrivacy
	}
	switch tool {
	case mcpPrivacyPreviewTool:
		if d.Decode(&req) != nil {
			return req, errMCPPrivacy
		}
	case mcpPrivacyExportTool:
		var export privacySubjectExportRequest
		if d.Decode(&export) != nil {
			return req, errMCPPrivacy
		}
		req.Subject = export.Subject
	default:
		return req, errMCPPrivacy
	}
	return normalizePrivacySubjectErasureRequest(req)
}

func mcpPrivacyBody(tool string) func(json.RawMessage) error {
	return func(raw json.RawMessage) error {
		if _, err := mcpPrivacyRequest(tool, raw); err != nil {
			return errStatus(http.StatusBadRequest, "provide a single privacy subject in body.subject")
		}
		return nil
	}
}

// The export includes both the total read-model count and each table's
// subtotal. Verify the subtotals, then return only fixed category names. Never
// use a field taken from an exported record as a label, citation or identifier.
var mcpPrivacyCategories = [...]string{"owners", "identities", "certificates", "ssh_keys", "attestations", "tenant_members", "api_tokens", "approvals", "read_models"}

func mcpPrivacyTotals(counts map[string]*int) (map[string]string, int, bool, error) {
	attrs := make(map[string]string)
	total, subtotals := 0, 0
	atLimit := false
	for _, category := range mcpPrivacyCategories {
		n := counts[category]
		if n == nil || *n < 0 || *n > len(counts)*store.PrivacyExportRowCap {
			return nil, 0, false, errMCPPrivacy
		}
		attrs[category] = strconv.Itoa(*n)
		total += *n
	}
	for category, n := range counts {
		if category == "read_models" {
			continue
		}
		if n == nil || *n < 0 || *n > store.PrivacyExportRowCap {
			return nil, 0, false, errMCPPrivacy
		}
		if _, top := attrs[category]; !top {
			subtotals += *n
		}
		if *n == store.PrivacyExportRowCap {
			atLimit = true
		}
	}
	if subtotals != *counts["read_models"] {
		return nil, 0, false, errMCPPrivacy
	}
	attrs["total_records"] = strconv.Itoa(total)
	return attrs, total, atLimit, nil
}

func mcpPrivacySummary(tool string, req mcpCallRequest, raw []byte) (mcpCallResponse, error) {
	var empty mcpCallResponse
	requested, err := mcpPrivacyRequest(tool, req.Body)
	if req.callerTenant == "" || err != nil {
		return empty, errMCPPrivacy
	}
	var summary struct {
		Ref    string          `json:"subject_ref"`
		Counts map[string]*int `json:"counts"`
	}
	if json.Unmarshal(raw, &summary) != nil || summary.Ref == "" || summary.Ref != privacy.SubjectRef(req.callerTenant, requested.Subject) {
		return empty, errMCPPrivacy
	}
	attrs, total, atLimit, err := mcpPrivacyTotals(summary.Counts)
	if err != nil {
		return empty, err
	}
	var ev mcpEvidence
	var kind, source string
	var observed time.Time
	if tool == mcpPrivacyExportTool {
		var envelope struct {
			Tenant    string    `json:"tenant_id"`
			Subject   string    `json:"subject"`
			At        time.Time `json:"generated_at"`
			Truncated []string  `json:"truncated"`
		}
		if json.Unmarshal(raw, &envelope) != nil || envelope.Tenant != req.callerTenant || envelope.Subject != requested.Subject || envelope.At.IsZero() {
			return empty, errMCPPrivacy
		}
		// Empty structs discard record fields during decoding. Never build a
		// second copy of the records to count them.
		var records struct {
			Owners       []struct{} `json:"owners"`
			Identities   []struct{} `json:"identities"`
			Certificates []struct{} `json:"certificates"`
			SSH          []struct{} `json:"ssh_keys"`
			Attestations []struct{} `json:"attestations"`
			Members      []struct{} `json:"tenant_members"`
			Tokens       []struct{} `json:"api_tokens"`
			Approvals    []struct{} `json:"approvals"`
			Models       []struct{} `json:"read_models"`
		}
		if json.Unmarshal(raw, &records) != nil {
			return empty, errMCPPrivacy
		}
		for k, rows := range map[string][]struct{}{
			"owners": records.Owners, "identities": records.Identities, "certificates": records.Certificates,
			"ssh_keys": records.SSH, "attestations": records.Attestations, "tenant_members": records.Members,
			"api_tokens": records.Tokens, "approvals": records.Approvals, "read_models": records.Models,
		} {
			if rows == nil || len(rows) != *summary.Counts[k] {
				return empty, errMCPPrivacy
			}
		}
		kind, source, observed = "privacy_export_summary", "POST /api/v1/privacy/subject-exports", envelope.At
		ev.text = "Counts cover records visible to this caller. The service audited the export. Use the privacy console to obtain the records."
		ev.truncated = len(envelope.Truncated) > 0
		if ev.truncated {
			ev.notes = []string{"The export reached a row limit. Counts cover returned records only."}
		}
	} else {
		var proof struct {
			Capability  string                       `json:"capability"`
			Operation   string                       `json:"operation"`
			Required    string                       `json:"required_permission"`
			Request     privacySubjectErasureRequest `json:"normalized_request"`
			Fingerprint string                       `json:"request_fingerprint"`
			Ready       *bool                        `json:"ready"`
			EffectFree  bool                         `json:"effect_free"`
			Total       *int                         `json:"total_records"`
			Archives    *int                         `json:"archive_attestations"`
			Holds       *int                         `json:"active_legal_holds"`
			Blockers    []string                     `json:"blockers"`
			Writes      []string                     `json:"preview_writes"`
			Effects     []string                     `json:"preview_external_effects"`
		}
		if json.Unmarshal(raw, &proof) != nil || proof.Capability != "F79" || proof.Operation != "erase_subject" || proof.Required != "privacy:write" ||
			proof.Request.Subject != requested.Subject || proof.Request.Reason != requested.Reason || proof.Request.ReviewedFingerprint != proof.Fingerprint || !mcpPublicFingerprint(proof.Fingerprint) ||
			proof.Ready == nil || proof.Blockers == nil || *proof.Ready != (len(proof.Blockers) == 0) || !proof.EffectFree || proof.Writes == nil || len(proof.Writes) != 0 || proof.Effects == nil || len(proof.Effects) != 0 ||
			proof.Total == nil || *proof.Total != total || proof.Archives == nil || proof.Holds == nil || *proof.Holds < 0 || *proof.Holds > *proof.Archives {
			return empty, errMCPPrivacy
		}
		attrs["ready"] = strconv.FormatBool(*proof.Ready)
		attrs["effect_free"] = "true"
		attrs["archive_attestations"] = strconv.Itoa(*proof.Archives)
		attrs["active_legal_holds"] = strconv.Itoa(*proof.Holds)
		kind, source = "privacy_erasure_preview", "POST /api/v1/privacy/subject-erasures/preview"
		ev.text = "Review only. Nothing was erased. Review archive obligations and the exact records in the privacy console before making an irreversible decision."
		// The preview receives capped counts without the export's truncation list.
		if atLimit {
			ev.truncated = true
			ev.notes = []string{"A category is at its row limit. The full count is unknown."}
		}
	}
	f := mcpInventoryRecord(kind, "current", source, ev.text, observed, attrs)
	ev.findings = []mcpserver.Finding{f}
	ev.citations = f.EvidenceIDs
	return ev.result(tool), nil
}
