// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// renewalWait says that a renewal is queued or running and that the agent which has to carry it
// out does not take its work now.
type renewalWait struct {
	IdentityID string `json:"identity_id"`
	Name       string `json:"name"`
	// AgentID, AgentName and Since are said to a reader who may read agents.
	AgentID   string `json:"agent_id,omitempty"`
	AgentName string `json:"agent_name,omitempty"`
	// Since is when the agent stopped answering. It is left out for an agent that never answered.
	Since  *time.Time `json:"since,omitempty"`
	Detail string     `json:"detail"`
}

// renewalWaits lists the renewals that wait for an absent agent, among the given identities or
// among all of them when none are given.
func (a *API) renewalWaits(ctx context.Context, tenantID string, identityIDs []string, at time.Time) ([]renewalWait, error) {
	sites, err := a.store.RenewingSites(ctx, tenantID, identityIDs)
	if err != nil {
		return nil, err
	}
	namesAgents := applicationSectionAllowed(ctx, tenantID, authz.AgentsRead)
	var out []renewalWait
	for _, site := range sites {
		if wait, waits := a.renewalWaitFor(site, at); waits {
			if !namesAgents {
				wait = renewalWait{IdentityID: wait.IdentityID, Name: wait.Name,
					Detail: "The renewal waits for an agent that does not answer. Somebody who may read agents can see which one."}
			}
			out = append(out, wait)
		}
	}
	return out, nil
}

func (a *API) renewalWaitFor(site store.RenewingSite, at time.Time) (renewalWait, bool) {
	absence := AgentAbsence(site.Agent, at, a.agentHeartbeatInterval)
	if absence == "" {
		return renewalWait{}, false
	}
	return renewalWait{IdentityID: site.IdentityID, Name: site.Name, AgentID: site.Agent.ID, AgentName: site.Agent.Name,
		Since:  agentAbsentSince(site.Agent, at, a.agentHeartbeatInterval),
		Detail: "The renewal waits for agent " + site.Agent.Name + ", which " + absence + ". Start the agent on its host, or give the destination another agent."}, true
}

// addRenewalWaits marks the certificates in service whose renewal waits for an absent agent,
// with one read for the whole page.
func (a *API) addRenewalWaits(ctx context.Context, tenantID string, certs []store.Certificate, items []certificateResponse, at time.Time) error {
	identities := []string{}
	for i, c := range certs {
		if c.Status == "active" {
			identities = append(identities, items[i].IdentityIDs...)
		}
	}
	waits, err := a.renewalWaits(ctx, tenantID, identities, at)
	if err != nil {
		return err
	}
	byIdentity := make(map[string]renewalWait, len(waits))
	for _, wait := range waits {
		byIdentity[wait.IdentityID] = wait
	}
	for i, c := range certs {
		for _, identity := range items[i].IdentityIDs {
			if wait, waits := byIdentity[identity]; waits && c.Status == "active" {
				items[i].RenewalWaits = &wait
				break
			}
		}
	}
	return nil
}
