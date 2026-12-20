// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

func mcpEstateSelectors(req mcpCallRequest) error {
	if !validCatalogApplication(req.Query["application_id"]) {
		return errStatus(http.StatusBadRequest, "provide query.application_id")
	}
	// Catalog reviews have event IDs. They are not all UUIDs.
	if id, ok := req.Query["review_id"]; ok && (id == "" || len(id) > 128 || strings.TrimSpace(id) != id || strings.ContainsAny(id, "\r\n\x00")) {
		return errStatus(http.StatusBadRequest, "select one saved review in query.review_id")
	}
	return nil
}

var errMCPEstate = errors.New("inconsistent application inventory")

// The authorized GET supplies the current readings even when an older catalog
// is selected. Missing service totals must not become a zero or a pass.
func mcpEstateResult(tool string, req mcpCallRequest, body []byte) (mcpCallResponse, error) {
	var e applicationEstate
	if mcpEstateSelectors(req) != nil || json.Unmarshal(body, &e) != nil || e.TenantID == "" || e.ApplicationID != req.Query["application_id"] || e.AsOf.IsZero() || e.Identities == nil || len(e.Identities) > store.MaxApplicationIdentities {
		return mcpCallResponse{}, errMCPEstate
	}
	attrs := map[string]string{"identities": strconv.Itoa(len(e.Identities)), "catalog_state": "unreviewed"}
	if !mcpEstateCatalog(e, req.Query["review_id"], attrs) {
		return mcpCallResponse{}, errMCPEstate
	}
	ref := crypto.SHA256Hex([]byte(e.TenantID + "\x00" + e.ApplicationID + "\x00" + attrs["review_id"]))
	summary := fmt.Sprintf("Current inventory has %d identities. Catalog state is %s. Inspect individual server readings before closing a deployment.", len(e.Identities), attrs["catalog_state"])
	complete := attrs["expected_services"] != ""
	if !complete {
		summary += " The expected service count is unknown."
	}
	rows := []mcpserver.Finding{mcpInventoryRecord("application_estate", ref, "application_estate", summary, e.AsOf, attrs)}
	refs := []string{rows[0].FindingID}
	seen := make(map[string]bool)
	targets := 0
	for _, item := range e.Identities {
		if item.Version != 1 || item.TenantID != e.TenantID || !item.GeneratedAt.Equal(e.AsOf) || !validUUIDText(item.IdentityID) || seen[item.IdentityID] ||
			item.Owner == nil || item.Owner.Application != e.ApplicationID || !validUUIDText(item.Owner.ID) {
			return mcpCallResponse{}, errMCPEstate
		}
		seen[item.IdentityID] = true
		fields := map[string]string{"identity_id": item.IdentityID, "owner_id": item.Owner.ID, "backend_state": "unreviewed"}
		if b := item.Verification; b != nil {
			targets += len(b.Backends)
			if targets > store.MaxApplicationListeners || !b.AsOf.Equal(e.AsOf) || !mcpApplicationCoverage(b, fields) {
				return mcpCallResponse{}, errMCPEstate
			}
			members := make(map[string]bool)
			for _, member := range b.Backends {
				if !validUUIDText(member.TargetID) || members[member.TargetID] {
					return mcpCallResponse{}, errMCPEstate
				}
				members[member.TargetID] = true
			}
			// This summary exposes counts only. The per-identity tool binds fingerprints to specific observations.
			delete(fields, "expected_fingerprint")
		}
		row := mcpInventoryRecord("application_member", item.IdentityID, "application_estate", "Current inventory member. Check its reviewed targets separately.", e.AsOf, fields)
		rows = append(rows, row)
		refs = append(refs, row.FindingID)
	}
	result := mcpResult(tool, summary, refs, rows)
	result.Sufficient = &complete
	return result, nil
}

func mcpEstateCatalog(e applicationEstate, selected string, attrs map[string]string) bool {
	if selected == "" {
		selected = e.ActiveReviewID
	}
	r, c, cat := e.CatalogReview, e.Comparison, e.ReviewedCatalog
	if selected == "" {
		return r == nil && c == nil && cat == nil
	}
	if r == nil || c == nil || cat == nil || e.ActiveReviewID == "" || r.ReviewID != selected ||
		c.ApplicationID != e.ApplicationID || cat.ApplicationID != e.ApplicationID || c.TenantID != e.TenantID || cat.TenantID != e.TenantID ||
		!c.AsOf.Equal(e.AsOf) || len(c.Services) != len(cat.Services) || len(c.Services) > store.MaxApplicationIdentities {
		return false
	}
	known := cat.Complete && !e.AsOf.Before(cat.ObservedAt) && e.AsOf.Before(cat.ValidUntil)
	if known != (c.Expected != nil) {
		return false
	}
	covered := 0
	for _, s := range c.Services {
		if s.VerifiedTargets < 0 || s.VerifiedTargets > s.ExpectedTargets {
			return false
		}
		switch s.State {
		case "verified", "rolled_back":
			if s.VerifiedTargets != s.ExpectedTargets || ((c.State == "verified" || c.State == "rolled_back") && s.State != c.State) {
				return false
			}
			covered++
		case "open":
		default:
			return false
		}
	}
	if covered != c.Covered {
		return false
	}
	attrs["review_id"], attrs["active_review_id"] = selected, e.ActiveReviewID
	attrs["catalog_state"] = c.State
	attrs["covered_services"] = strconv.Itoa(covered)
	attrs["gaps"] = strconv.Itoa(len(c.Gaps))
	if c.Expected == nil {
		return c.State == "unknown"
	}
	if *c.Expected != len(c.Services) {
		return false
	}
	attrs["expected_services"] = strconv.Itoa(*c.Expected)
	if len(c.Gaps) > 0 || covered != *c.Expected {
		return c.State == "open"
	}
	return c.State == "verified" || c.State == "rolled_back"
}
