// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/authz"
)

func (a *API) homeRoutes() []route {
	return []route{
		{method: "GET", path: "/api/v1/home/attention", opID: "getHomeAttention", summary: "Read what will hurt first, as the counts behind the lines of Home; a part the reader may not read is left out", handler: a.getHomeAttention, resSchema: "HomeAttention", successCode: "200", perm: authz.IdentitiesRead},
	}
}

type homeCountResponse struct {
	Count       int        `json:"count"`
	FirstEndsAt *time.Time `json:"first_ends_at,omitempty"`
}

// homeAttentionResponse leaves out a part that the reader's rights do not cover, so a missing
// part never reads as zero.
type homeAttentionResponse struct {
	EndedServed    *homeCountResponse `json:"ended_served,omitempty"`
	RenewalsFailed *int               `json:"renewals_failed,omitempty"`
	RenewalsHeld   *int               `json:"renewals_held,omitempty"`
	RevokedServed  *int               `json:"revoked_served,omitempty"`
	OwnersLapsed   *int               `json:"owners_lapsed,omitempty"`
	LapsedSites    *int               `json:"lapsed_sites,omitempty"`
	// OwnershipLapseStopsRenewal says which of the two happens to the sites of a lapsed owner
	// record: nothing of theirs is renewed, or they renew and a person is asked again.
	OwnershipLapseStopsRenewal bool `json:"ownership_lapse_stops_renewal"`
}

func (a *API) getHomeAttention(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.store == nil {
		a.writeJSON(w, http.StatusOK, homeAttentionResponse{})
		return
	}
	principal, ok := a.principalFor(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	withOwners := a.approvalPermissionAuthorized(r, principal, tenantID, authz.OwnersRead)
	counts, err := a.store.HomeAttention(r.Context(), tenantID, time.Now().UTC(), a.ownerAttestationCadence(), withOwners)
	if err != nil {
		a.writeError(w, err)
		return
	}
	out := homeAttentionResponse{
		EndedServed:                &homeCountResponse{Count: counts.EndedServed.Count, FirstEndsAt: counts.EndedServed.FirstEndsAt},
		RenewalsFailed:             &counts.RenewalsFailed,
		RenewalsHeld:               &counts.RenewalsHeld,
		RevokedServed:              &counts.RevokedServed,
		OwnershipLapseStopsRenewal: a.ownershipLapseStopsRenewal,
	}
	if withOwners {
		out.OwnersLapsed, out.LapsedSites = &counts.OwnersLapsed, &counts.LapsedSites
	}
	a.writeJSON(w, http.StatusOK, out)
}
