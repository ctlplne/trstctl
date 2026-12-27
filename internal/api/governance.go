// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"

	"trstctl.com/trstctl/internal/authz"
)

// governanceDecidersListed is the most deciders named per kind; more than this are enough in
// any installation.
const governanceDecidersListed = 25

type governanceKind struct {
	Kind     string   `json:"kind"`
	Title    string   `json:"title"`
	Deciders []string `json:"deciders"`
	Enough   bool     `json:"enough"`
}

type governanceResponse struct {
	Mode              string           `json:"mode"`
	SecondPerson      bool             `json:"second_person"`
	ApprovalsRequired int              `json:"approvals_required"`
	Kinds             []governanceKind `json:"kinds"`
}

// getGovernance says how requests are decided here and whether the tenant has the people for
// it: a request needs its requester and the approvals, all different people.
func (a *API) getGovernance(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	out := governanceResponse{Mode: "standard", SecondPerson: a.governsChanges(), ApprovalsRequired: a.requiredApprovals(), Kinds: []governanceKind{}}
	if a.regulatedGovernance {
		out.Mode = "regulated"
	}
	for _, kind := range []authz.ApprovalKind{authz.ApprovalCertificates, authz.ApprovalAccessChanges, authz.ApprovalPolicyRules, authz.ApprovalPrivacyErasure} {
		deciders := []string{}
		if a.store != nil {
			found, err := a.store.OthersWhoDecide(r.Context(), tenantID, "", kind, governanceDecidersListed)
			if err != nil {
				a.writeError(w, err)
				return
			}
			deciders = append(deciders, found...)
		}
		out.Kinds = append(out.Kinds, governanceKind{Kind: string(kind), Title: kind.Title(), Deciders: deciders,
			Enough: !out.SecondPerson || len(deciders) > out.ApprovalsRequired})
	}
	a.writeJSON(w, http.StatusOK, out)
}
