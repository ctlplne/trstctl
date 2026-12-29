// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/profile"
)

// ruleEndWarning is how long before a certificate rule ends that Home and the renewal plan say so.
const ruleEndWarning = 14 * 24 * time.Hour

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
	// InstallationsUnconfirmed counts sites whose installed certificate no check has found.
	InstallationsUnconfirmed *int `json:"installations_unconfirmed,omitempty"`
	// DeliveriesFailed counts sites whose first delivery to their destination failed.
	DeliveriesFailed *int `json:"deliveries_failed,omitempty"`
	// RenewalsWaiting lists the sites whose renewal waits for an agent that does not answer.
	RenewalsWaiting []renewalWait `json:"renewals_waiting,omitempty"`
	// AgentsToReplace lists the sites whose renewal fails until the host's old agent is replaced.
	AgentsToReplace []homeAgentToReplace `json:"agents_to_replace,omitempty"`
	// OldAgents says when the hosts that still run an old agent lose the control plane.
	OldAgents     *homeOldAgents `json:"old_agents,omitempty"`
	RevokedServed *int           `json:"revoked_served,omitempty"`
	// RevocationListsFailed counts CAs whose revocation list could not be published.
	RevocationListsFailed *int `json:"revocation_lists_failed,omitempty"`
	// RefusedCertificates lists the identities whose CA sent a certificate that the rule
	// refuses, and that wait for a person.
	RefusedCertificates []homeRefusedCertificate `json:"refused_certificates,omitempty"`
	// InstallationsRefused lists the sites whose certificate an agent could not install.
	InstallationsRefused []homeRefusedInstallation `json:"installations_refused,omitempty"`
	OwnersLapsed         *int                      `json:"owners_lapsed,omitempty"`
	LapsedSites          *int                      `json:"lapsed_sites,omitempty"`
	// RulesEnding lists the certificate rules that end within two weeks, with the identities that
	// follow each. Left out when the reader may not read rules.
	RulesEnding []homeRuleEnding `json:"rules_ending,omitempty"`
	// OwnershipLapseStopsRenewal says which of the two happens to the sites of a lapsed owner
	// record: nothing of theirs is renewed, or they renew and a person is asked again.
	OwnershipLapseStopsRenewal bool `json:"ownership_lapse_stops_renewal"`
}

type homeOldAgents struct {
	Count  int       `json:"count"`
	Names  []string  `json:"names"`
	EndsAt time.Time `json:"ends_at"`
}

type homeAgentToReplace struct {
	IdentityID   string    `json:"identity_id"`
	Name         string    `json:"name"`
	AgentName    string    `json:"agent_name"`
	AgentRelease string    `json:"agent_release"`
	EndsAt       time.Time `json:"ends_at"`
}

type homeRefusedCertificate struct {
	IdentityID string `json:"identity_id"`
	// Detail says what the CA sent, what the rule wants and what became of the certificate.
	Detail string `json:"detail"`
}

type homeRefusedInstallation struct {
	IdentityID string `json:"identity_id"`
	Name       string `json:"name"`
	identityInstallRefusal
}

type homeRuleEnding struct {
	Name       string    `json:"name"`
	EndsAt     time.Time `json:"ends_at"`
	Identities int       `json:"identities"`
}

// rulesEnding lists the active certificate rules that end within the warning window, the
// soonest first, with how many identities in service name each.
func (a *API) rulesEnding(r *http.Request, tenantID string, now time.Time) ([]homeRuleEnding, error) {
	records, err := a.store.ListProfiles(r.Context(), tenantID)
	if err != nil {
		return nil, err
	}
	var out []homeRuleEnding
	for _, rec := range records {
		var spec profile.CertificateProfile
		if json.Unmarshal(rec.Spec, &spec) != nil || !spec.EndsWithin(now, ruleEndWarning) {
			continue
		}
		out = append(out, homeRuleEnding{Name: rec.Name, EndsAt: spec.EndsAt.UTC()})
	}
	if len(out) == 0 {
		return nil, nil
	}
	following, err := a.store.IdentitiesFollowingProfiles(r.Context(), tenantID)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Identities = following[out[i].Name]
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].EndsAt.Before(out[j].EndsAt) })
	return out, nil
}

// oldAgentsAttention adds the sites whose renewal waits for a newer agent, and the day on
// which every host with an old agent loses the control plane.
func (a *API) oldAgentsAttention(ctx context.Context, tenantID string, out *homeAttentionResponse) error {
	replace, err := a.store.RenewalsNeedingNewAgent(ctx, tenantID)
	if err != nil {
		return err
	}
	for _, site := range replace {
		out.AgentsToReplace = append(out.AgentsToReplace, homeAgentToReplace{IdentityID: site.IdentityID, Name: site.Name,
			AgentName: site.Agent.Name, AgentRelease: site.Agent.Release, EndsAt: site.EndsAt})
	}
	old, err := a.store.OldAgentsCutOff(ctx, tenantID)
	if err == nil && old.Count > 0 {
		out.OldAgents = &homeOldAgents{Count: old.Count, Names: old.Names, EndsAt: old.At}
	}
	return err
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
		InstallationsUnconfirmed:   &counts.Unconfirmed,
		DeliveriesFailed:           &counts.Undelivered,
		RevokedServed:              &counts.RevokedServed,
		RevocationListsFailed:      &counts.RevocationListsFailed,
		OwnershipLapseStopsRenewal: a.ownershipLapseStopsRenewal,
	}
	if withOwners {
		out.OwnersLapsed, out.LapsedSites = &counts.OwnersLapsed, &counts.LapsedSites
	}
	if out.RenewalsWaiting, err = a.renewalWaits(r.Context(), tenantID, nil, time.Now().UTC()); err != nil {
		a.writeError(w, err)
		return
	}
	// Both name agents, so only a reader of agents sees them.
	if a.approvalPermissionAuthorized(r, principal, tenantID, authz.AgentsRead) {
		if err := a.oldAgentsAttention(r.Context(), tenantID, &out); err != nil {
			a.writeError(w, err)
			return
		}
	}
	installs, err := a.store.RefusedInstallations(r.Context(), tenantID, nil)
	if err != nil {
		a.writeError(w, err)
		return
	}
	asked := make(map[string]*identityInstallRefusal, len(installs))
	for _, site := range installs {
		asked[site.IdentityID] = installRefusalOf(site)
	}
	if err := a.askAboutDestinations(r.Context(), tenantID, asked); err != nil {
		a.writeError(w, err)
		return
	}
	for _, site := range installs {
		out.InstallationsRefused = append(out.InstallationsRefused, homeRefusedInstallation{
			IdentityID: site.IdentityID, Name: site.Name, identityInstallRefusal: *asked[site.IdentityID]})
	}
	refused, err := a.store.ExternalCAWaitingRefusals(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	for _, note := range refused {
		if note.IdentityID != "" {
			out.RefusedCertificates = append(out.RefusedCertificates, homeRefusedCertificate{IdentityID: note.IdentityID, Detail: note.Sentence()})
		}
	}
	if a.approvalPermissionAuthorized(r, principal, tenantID, authz.ProfilesRead) {
		if out.RulesEnding, err = a.rulesEnding(r, tenantID, time.Now().UTC()); err != nil {
			a.writeError(w, err)
			return
		}
	}
	a.writeJSON(w, http.StatusOK, out)
}
