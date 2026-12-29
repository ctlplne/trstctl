// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/risk"
)

// requireRiskInventoryReads holds the risk reports to the read permissions of
// the inventories they are computed from (N0106): risk:read alone no longer
// lists certificate, identity, discovery or access-side metadata that the
// inventory routes withhold from the same caller.
func (a *API) requireRiskInventoryReads(w http.ResponseWriter, r *http.Request, perms ...authz.Permission) bool {
	principal, err := a.principal(r)
	if err != nil {
		a.writeProblem(w, problemUnauthorized())
		return false
	}
	for _, perm := range perms {
		if !principal.Can(perm, authz.Scope{TenantID: principal.TenantID}) {
			a.writeProblem(w, problem.New(http.StatusForbidden, "this risk report reads "+string(perm)+" data; the role also needs "+string(perm)))
			return false
		}
		if err := a.checkABAC(r.Context(), r, principal, perm, authz.Scope{TenantID: principal.TenantID}); err != nil {
			a.writeError(w, err)
			return false
		}
	}
	return true
}

// riskListResponse is the scored, sorted, filtered credential list. Total, Critical and
// High count every credential that the filters let through, not only those listed.
type riskListResponse struct {
	Credentials []risk.CredentialRisk `json:"credentials"`
	Total       int                   `json:"total"`
	Critical    int                   `json:"critical"`
	High        int                   `json:"high"`
}

type contextualRiskResponse struct {
	Capability  string                    `json:"capability"`
	GeneratedAt time.Time                 `json:"generated_at"`
	Coverage    []string                  `json:"coverage"`
	Summary     contextualRiskSummary     `json:"summary"`
	Urgent      risk.UrgentSummary        `json:"urgent_summary"`
	Priorities  []risk.ContextualPriority `json:"priorities"`
}

type contextualRiskSummary struct {
	// TotalAnalyzed counts every ranked item: certificates, keys, managed identities and other
	// findings. CertificatesAnalyzed counts the certificates alone, which is what the list of
	// certificate risk scores ranks.
	TotalAnalyzed        int `json:"total_analyzed"`
	CertificatesAnalyzed int `json:"certificates_analyzed"`
	Priorities           int `json:"priorities"`
	Critical             int `json:"critical"`
	High                 int `json:"high"`
	Medium               int `json:"medium"`
	Low                  int `json:"low"`
	HighBlastRadius      int `json:"high_blast_radius"`
	WeakCryptoContext    int `json:"weak_crypto_context"`
	Orphaned             int `json:"orphaned"`
	NearExpiry           int `json:"near_expiry"`
	Recommendations      int `json:"recommendations"`
}

// privilegeByName maps the API's privilege filter values to classes.
var privilegeByName = map[string]risk.PrivilegeClass{
	"low":      risk.PrivilegeLow,
	"standard": risk.PrivilegeStandard,
	"high":     risk.PrivilegeHigh,
	"critical": risk.PrivilegeCritical,
}

// listRiskScores scores every credential in the tenant's inventory and returns
// them ranked, with optional sort and filters — the API answer to "what should I
// rotate first" (F19).
func (a *API) listRiskScores(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if !a.requireRiskInventoryReads(w, r, authz.CertsRead, authz.IdentitiesRead, authz.DiscoveryRead) {
		return
	}

	q := r.URL.Query()

	var filter risk.Filter
	if s := q.Get("min_score"); s != "" {
		v, err := strconv.ParseFloat(s, 64)
		if err != nil {
			a.writeError(w, errStatus(http.StatusBadRequest, "min_score must be a number"))
			return
		}
		filter.MinScore = v
	}
	if p := q.Get("privilege"); p != "" {
		cls, ok := privilegeByName[p]
		if !ok {
			a.writeError(w, errStatus(http.StatusBadRequest, "privilege must be one of low, standard, high, critical"))
			return
		}
		filter.MinPrivilege = &cls
	}
	if o := q.Get("owner"); o != "" {
		switch o {
		case "active":
			active := true
			filter.OwnerActive = &active
		case "inactive", "orphaned":
			inactive := false
			filter.OwnerActive = &inactive
		default:
			a.writeError(w, errStatus(http.StatusBadRequest, "owner must be active or inactive"))
			return
		}
	}

	sortKey := q.Get("sort")
	switch sortKey {
	case "", "score", "expiry":
	default:
		a.writeError(w, errStatus(http.StatusBadRequest, "sort must be score or expiry"))
		return
	}

	limit, err := topRows(r)
	if err != nil {
		a.writeError(w, err)
		return
	}

	r, done, admitted := a.admitCostlyRead(w, r, "risk-scores", tenantID)
	if !admitted {
		return
	}
	defer done()
	scores, err := risk.ScoreInventory(r.Context(), a.store, tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	scores = filter.Apply(scores)
	if sortKey == "expiry" {
		risk.SortByExpiry(scores)
	} else {
		risk.SortByScore(scores)
	}

	if scores == nil {
		scores = []risk.CredentialRisk{}
	}
	urgent := risk.SummarizeUrgentRisk(scores, nil).CredentialRisk
	a.writeJSON(w, http.StatusOK, riskListResponse{
		Credentials: firstRows(scores, limit), Total: len(scores), Critical: urgent.Critical, High: urgent.High,
	})
}

// listContextualRiskPriorities serves CAP-POST-05: blast-radius-aware
// prioritization over the tenant's credential risk inventory.
func (a *API) listContextualRiskPriorities(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if !a.requireRiskInventoryReads(w, r, authz.CertsRead, authz.IdentitiesRead, authz.DiscoveryRead, authz.AccessRead) {
		return
	}

	limit, err := topRows(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	r, done, admitted := a.admitCostlyRead(w, r, "risk-contextual", tenantID)
	if !admitted {
		return
	}
	defer done()
	// One graph build and one walk per credential serve both the priorities
	// and the base scores (N0237).
	priorities, base, err := risk.ContextualReport(r.Context(), a.store, tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if priorities == nil {
		priorities = []risk.ContextualPriority{}
	}
	if base == nil {
		base = []risk.CredentialRisk{}
	}
	a.writeJSON(w, http.StatusOK, contextualRiskResponse{
		Capability:  "CAP-POST-05",
		GeneratedAt: time.Now().UTC(),
		Coverage: []string{
			"credential_risk_scores",
			"graph_blast_radius",
			"resource_reachability",
			"cbom_crypto_context",
			"owner_and_rotation_context",
		},
		Summary:    summarizeContextualRisk(priorities, len(base)),
		Urgent:     risk.SummarizeUrgentRisk(base, priorities),
		Priorities: firstRows(priorities, limit),
	})
}

func summarizeContextualRisk(priorities []risk.ContextualPriority, certificates int) contextualRiskSummary {
	s := contextualRiskSummary{TotalAnalyzed: len(priorities), CertificatesAnalyzed: certificates, Priorities: len(priorities)}
	for _, p := range priorities {
		switch p.Severity {
		case "critical":
			s.Critical++
		case "high":
			s.High++
		case "medium":
			s.Medium++
		default:
			s.Low++
		}
		if p.BlastRadius >= 4 {
			s.HighBlastRadius++
		}
		if p.WeakCryptoContext > 0 {
			s.WeakCryptoContext++
		}
		if !p.OwnerActive {
			s.Orphaned++
		}
		for _, reason := range p.PriorityReasons {
			if reason == "near_expiry" {
				s.NearExpiry++
				break
			}
		}
		if p.RecommendedAction != "" {
			s.Recommendations++
		}
	}
	return s
}
