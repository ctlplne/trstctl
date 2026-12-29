// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

var errMCPCertificateEvidence = errors.New("invalid certificate evidence")

// The dashboard counts each active record once, but expiry windows are
// cumulative. A missing count must never silently become a measured zero.
func mcpCertificateHealth(raw json.RawMessage) (mcpserver.Finding, error) {
	var dashboard struct {
		GeneratedAt time.Time `json:"generated_at"`
		Summary     struct {
			Total      *int   `json:"total"`
			Active     *int   `json:"active"`
			Revoked    *int   `json:"revoked"`
			Superseded *int   `json:"superseded"`
			Ephemeral  *int   `json:"expected_ephemeral"`
			Expired    *int   `json:"expired"`
			Unknown    *int   `json:"unknown_expiry_count"`
			Days7      *int   `json:"expiring_7d"`
			Days30     *int   `json:"expiring_30d"`
			Days90     *int   `json:"expiring_90d"`
			Days180    *int   `json:"expiring_180d"`
			Year1      *int   `json:"expiring_1y"`
			Year2      *int   `json:"expiring_2y"`
			Year3      *int   `json:"expiring_3y"`
			Health     string `json:"health"`
		} `json:"summary"`
		WithoutOwner       *int           `json:"without_owner"`
		WithoutOwnerByKind map[string]int `json:"without_owner_by_kind"`
	}
	if err := json.Unmarshal(raw, &dashboard); err != nil || dashboard.GeneratedAt.IsZero() {
		return mcpserver.Finding{}, errMCPCertificateEvidence
	}
	s := dashboard.Summary
	attrs := map[string]string{"as_of": dashboard.GeneratedAt.UTC().Format(time.RFC3339Nano)}
	for k, v := range map[string]*int{
		"total": s.Total, "active": s.Active, "revoked": s.Revoked, "superseded": s.Superseded,
		"expected_ephemeral": s.Ephemeral, "expired": s.Expired, "unknown_expiry_count": s.Unknown,
		"expiring_7d": s.Days7, "expiring_30d": s.Days30, "expiring_90d": s.Days90, "expiring_180d": s.Days180,
		"expiring_1y": s.Year1, "expiring_2y": s.Year2, "expiring_3y": s.Year3} {
		if v == nil || *v < 0 {
			return mcpserver.Finding{}, errMCPCertificateEvidence
		}
		attrs[k] = strconv.Itoa(*v)
	}
	if *s.Active > *s.Total-*s.Revoked || *s.Superseded > *s.Total-*s.Revoked-*s.Active {
		return mcpserver.Finding{}, errMCPCertificateEvidence
	}
	available := *s.Active
	for _, count := range []int{*s.Ephemeral, *s.Expired, *s.Unknown} {
		if count > available {
			return mcpserver.Finding{}, errMCPCertificateEvidence
		}
		available -= count
	}
	if !slices.IsSorted([]int{*s.Days7, *s.Days30, *s.Days90, *s.Days180, *s.Year1, *s.Year2, *s.Year3, available}) {
		return mcpserver.Finding{}, errMCPCertificateEvidence
	}
	health := certificateHealthState(store.CertificateHealthSummary{Expired: *s.Expired, Expiring7d: *s.Days7, Expiring30d: *s.Days30, UnknownExpiryCount: *s.Unknown})
	if s.Health != health {
		return mcpserver.Finding{}, errMCPCertificateEvidence
	}
	attrs["health"] = health
	text := fmt.Sprintf("Certificate health is %s. %d records remain active in the lifecycle, including %d overdue. %d expire within seven days. Expiry windows are cumulative. Expected short lifetimes and missing dates are separate.", health, *s.Active, *s.Expired, *s.Days7)
	if dashboard.WithoutOwner != nil {
		attrs["without_owner.certificate"] = strconv.Itoa(*dashboard.WithoutOwner)
		text += fmt.Sprintf(" %d active certificates have no owner. This counts certificates only; the ownership and inventory views count tokens, agents and other records as well.", *dashboard.WithoutOwner)
	}
	return mcpInventoryRecord("certificate_health", "tenant", "certificates", text, dashboard.GeneratedAt, attrs), nil
}

func mcpRevocationIdentity(req mcpCallRequest) string {
	if id := strings.TrimSpace(req.PathParams["id"]); id != "" {
		return id
	}
	return strings.TrimSpace(req.Subject)
}

func mcpRevocationSelector(req mcpCallRequest) error {
	if _, ok := mcpPublicUUID(mcpRevocationIdentity(req)); !ok {
		return errStatus(http.StatusBadRequest, "provide a canonical identity ID")
	}
	return nil
}

// Project the four independent observations only. The issuer can report a
// revoked leaf while endpoints still serve it and existing sessions continue.
func mcpRevocationEvidence(tool string, req mcpCallRequest, body []byte) (mcpCallResponse, error) {
	var report revocationReport
	if err := json.Unmarshal(body, &report); err != nil || report.IdentityID != mcpRevocationIdentity(req) || report.Certificates == nil || len(report.Certificates) > 100 {
		return mcpCallResponse{}, errMCPCertificateEvidence
	}
	if _, ok := mcpPublicUUID(report.IdentityID); !ok {
		return mcpCallResponse{}, errMCPCertificateEvidence
	}
	findings := make([]mcpserver.Finding, 0, len(report.Certificates))
	refs := make([]string, 0, len(report.Certificates))
	seen := make(map[string]bool)
	gaps := false
	now := time.Now().UTC()
	for _, row := range report.Certificates {
		id, ok := mcpPublicUUID(row.CertificateID)
		if !ok || seen[id] || row.RevokedAt == nil || row.RevokedAt.IsZero() {
			return mcpCallResponse{}, errMCPCertificateEvidence
		}
		seen[id] = true
		attrs := map[string]string{"certificate_id": id, "identity_id": report.IdentityID, "revoked_at": row.RevokedAt.UTC().Format(time.RFC3339Nano)}
		for name, facet := range map[string]revocationFacet{"ca_status": row.CAStatus, "deployed_material": row.DeployedMaterial, "new_connections": row.NewConnections, "existing_sessions": row.ExistingSessions} {
			if !slices.Contains(revocationFacetStates, facet.State) {
				return mcpCallResponse{}, errMCPCertificateEvidence
			}
			attrs[name] = facet.State
			gaps = gaps || facet.State == revocationNotObserved
			if facet.At != nil && !facet.At.IsZero() {
				attrs[name+"_at"] = facet.At.UTC().Format(time.RFC3339Nano)
			}
		}
		finding := mcpInventoryRecord("revoked_certificate", id, "revocation_report", "Compare the CA, installed material, new connections and existing sessions independently.", now, attrs)
		findings = append(findings, finding)
		refs = append(refs, finding.EvidenceIDs...)
	}
	capped := len(findings) == 100
	text := fmt.Sprintf("The report returned %d revoked certificates. New connection status records whether an endpoint still presented the leaf. An offline endpoint can stop presenting it too. Check service health, relying client rejection and session termination separately.", len(findings))
	if gaps {
		text += " Some evidence was not observed."
	}
	if capped {
		text += " The report reached its 100-record limit. Earlier evidence may be missing."
	}
	result := mcpResult(tool, text, refs, findings)
	complete := !gaps && !capped
	result.Sufficient = &complete
	result.Truncated = capped
	return result, nil
}
