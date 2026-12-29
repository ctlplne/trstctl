// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/mcpserver"
)

// The issuer directory, available request choices and build capabilities answer
// different questions. In particular, a requester may have no directory access.
// Only render what this caller's specific REST handler returned.
func mcpIssuerFinding(raw json.RawMessage) (mcpserver.Finding, error) {
	var i issuerResponse
	if err := json.Unmarshal(raw, &i); err != nil || !validUUIDText(i.ID) || i.Kind == "" {
		return mcpserver.Finding{}, errors.New("invalid issuer row")
	}
	attrs := map[string]string{"kind": i.Kind, "internal": strconv.FormatBool(i.Internal), "chainless": strconv.FormatBool(i.Chainless)}
	if !strings.Contains(i.Name, "@") {
		attrs["name"] = i.Name
	}
	return mcpInventoryRecord("issuer", i.ID, "issuers", "Issuer directory entry", i.CreatedAt, attrs), nil
}

// IDs in this list can be operator-configured external CA IDs. Do not copy
// untrusted text into a citation if the standard redactor would mask it.
func mcpIssuerChoice(raw json.RawMessage) (mcpserver.Finding, error) {
	var i endpointIssuerSummary
	if err := json.Unmarshal(raw, &i); err != nil || i.ID == "" || i.Type == "" || i.Availability == "" || strings.ContainsAny(i.ID, "@\r\n") || aimodel.DefaultRedactor(i.ID) != i.ID {
		return mcpserver.Finding{}, errors.New("invalid issuer choice")
	}
	switch i.Source {
	case endpointIssuerPlatform, endpointIssuerExternal, endpointIssuerPrivate:
	default:
		return mcpserver.Finding{}, errors.New("unknown issuer source")
	}
	attrs := map[string]string{"id": i.ID, "type": i.Type, "source": i.Source, "availability": i.Availability}
	if !strings.Contains(i.Name, "@") {
		attrs["name"] = i.Name
	}
	return mcpInventoryRecord("issuance_choice", i.Source+":"+i.ID, "issuance_request_issuers", "Permitted request option. Availability does not verify signing.", time.Time{}, attrs), nil
}

func mcpAuthorityFinding(raw json.RawMessage) (mcpserver.Finding, error) {
	var a caAuthorityResponse
	if err := json.Unmarshal(raw, &a); err != nil || a.ID == "" || a.Kind == "" || a.Status == "" || strings.ContainsAny(a.ID, "@\r\n") || aimodel.DefaultRedactor(a.ID) != a.ID {
		return mcpserver.Finding{}, errors.New("invalid authority row")
	}
	attrs := map[string]string{"kind": a.Kind, "status": a.Status, "key_algorithm": a.KeyAlgorithm}
	if !strings.Contains(a.CommonName, "@") {
		attrs["common_name"] = a.CommonName
	}
	if a.ParentID != nil {
		attrs["parent_id"] = *a.ParentID
	}
	if a.NotAfter != nil {
		attrs["not_after"] = a.NotAfter.UTC().Format(time.RFC3339)
	}
	if a.RevokedAt != nil {
		attrs["revoked_at"] = a.RevokedAt.UTC().Format(time.RFC3339)
	}
	if h := a.Horizon; h != nil {
		attrs["severity"] = h.Severity
		attrs["expiry_unknown"] = strconv.FormatBool(h.ExpiryUnknown)
		attrs["validity_compressed"] = strconv.FormatBool(h.ValidityCompressed)
	}
	return mcpInventoryRecord("ca_authority", a.ID, "ca_authorities", "Recorded certificate authority", a.CreatedAt, attrs), nil
}

func mcpIssuerCapabilities(tool string, raw []byte) (mcpCallResponse, error) {
	var matrix IssuerCapabilityMatrix
	if err := json.Unmarshal(raw, &matrix); err != nil || matrix.Issuers == nil {
		return mcpCallResponse{}, errors.New("invalid capability matrix")
	}
	findings := make([]mcpserver.Finding, 0, len(matrix.Issuers))
	var refs []string
	for _, c := range matrix.Issuers {
		if c.Issuer == "" || c.Validation == "" || c.KeyHandling == "" {
			return mcpCallResponse{}, errors.New("invalid issuer capability")
		}
		attrs := map[string]string{
			"issuer":             c.Issuer,
			"discover":           strconv.FormatBool(c.Discover),
			"issue":              strconv.FormatBool(c.Issue),
			"issue_proven":       strconv.FormatBool(c.IssueProven),
			"renew":              strconv.FormatBool(c.Renew),
			"revoke":             strconv.FormatBool(c.Revoke),
			"key_handling":       c.KeyHandling,
			"validation":         c.Validation,
			"unattended_dv":      strconv.FormatBool(c.UnattendedDV),
			"revoke_note":        c.RevokeNote,
			"unattended_dv_note": c.UnattendedDVNote,
		}
		f := mcpInventoryRecord("issuer_capability", c.Issuer, "issuer_capabilities", "Build capability. Check the configured account separately.", time.Time{}, attrs)
		findings = append(findings, f)
		refs = append(refs, f.EvidenceIDs...)
	}
	r := mcpResult(tool, fmt.Sprintf("%d supported issuer types. This list describes the build and does not test a configured authority.", len(findings)), refs, findings)
	complete := true
	r.Sufficient = &complete
	return r, nil
}
