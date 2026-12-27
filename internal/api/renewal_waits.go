// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/store"
)

// renewalWait says that a certificate is queued for a site and that the agent which has to
// install it will not do so now, why, and what repairs it.
type renewalWait struct {
	IdentityID string `json:"identity_id"`
	Name       string `json:"name"`
	// AgentID, AgentName and Since are said to a reader who may read agents.
	AgentID   string `json:"agent_id,omitempty"`
	AgentName string `json:"agent_name,omitempty"`
	// Since is when the agent stopped answering. It is left out for an agent that never answered.
	Since  *time.Time `json:"since,omitempty"`
	Reason string     `json:"reason,omitempty"`
	Detail string     `json:"detail"`
}

// Why an agent does not install what waits for it.
const (
	waitAgentAbsent      = "agent_absent"
	waitAgentNotGranted  = "role_missing"
	waitProfileUnusable  = "host_profile"
	waitClaimsPaused     = "claims_paused"
	waitAgentNotStarted  = "not_enabled"
	waitPathNotPermitted = "path_not_allowed"
)

// renewalWaits lists the certificates that wait for an agent which will not install them,
// among the given identities or among all of them when none are given.
func (a *API) renewalWaits(ctx context.Context, tenantID string, identityIDs []string, at time.Time) ([]renewalWait, error) {
	sites, err := a.store.RenewingSites(ctx, tenantID, identityIDs)
	if err != nil {
		return nil, err
	}
	namesAgents := applicationSectionAllowed(ctx, tenantID, authz.AgentsRead)
	agents := map[string]store.Agent{}
	var out []renewalWait
	for _, site := range sites {
		agent, read := agents[site.Agent.ID]
		if !read {
			if agent, err = a.store.GetAgent(ctx, tenantID, site.Agent.ID); err != nil {
				return nil, err
			}
			agents[site.Agent.ID] = agent
		}
		site.Agent = agent
		if wait, waits := a.renewalWaitFor(site, at); waits {
			if !namesAgents {
				wait = renewalWait{IdentityID: wait.IdentityID, Name: wait.Name,
					Detail: "The certificate waits for an agent that cannot install it now. Somebody who may read agents can see which one and why."}
			}
			out = append(out, wait)
		}
	}
	return out, nil
}

func (a *API) renewalWaitFor(site store.RenewingSite, at time.Time) (renewalWait, bool) {
	wait := renewalWait{IdentityID: site.IdentityID, Name: site.Name, AgentID: site.Agent.ID, AgentName: site.Agent.Name}
	subject := "The certificate"
	if site.Renewal {
		subject = "The renewal"
	}
	if absence := AgentAbsence(site.Agent, at, a.agentHeartbeatInterval); absence != "" {
		wait.Reason, wait.Since = waitAgentAbsent, agentAbsentSince(site.Agent, at, a.agentHeartbeatInterval)
		wait.Detail = subject + " waits for agent " + site.Agent.Name + ", which " + absence + ". Start the agent on its host, or give the destination another agent."
		return wait, true
	}
	reason, problem := agentRefusal(site)
	if reason == "" {
		return renewalWait{}, false
	}
	wait.Reason, wait.Detail = reason, subject+" waits for agent "+site.Agent.Name+", "+problem
	return wait, true
}

// agentRefusal is why an agent that answers will not install at the site, and what repairs
// it. It reads the agent's own report, so an agent that has reported nothing is not judged.
func agentRefusal(site store.RenewingSite) (string, string) {
	agent := site.Agent
	// The destination's vantage says who installs: the host itself, or a relay in front of it.
	role := ""
	vantage, _ := connector.EffectiveTargetVantage(site.Connector, site.TargetConfig)
	switch {
	case vantage == connector.VantageHostAgent && relay.ExecutesOnHost(site.Connector):
		role = mtls.AgentRoleHost
	case vantage != connector.VantageHostAgent && relay.Executes(site.Connector):
		role = mtls.AgentRoleNetwork
	}
	if role != "" && agent.ExecutorsReportedAt != nil && !slices.Contains(agent.Roles, role) {
		return waitAgentNotGranted, "which was not given the " + role + " role. Give it that role on the Agents page; the agent takes it up by itself."
	}
	if paused := AgentReportedPendingReportError(agent); paused != "" {
		return waitClaimsPaused, "which has stopped taking jobs: " + paused + ". Repair this on the host and restart the agent."
	}
	if role == mtls.AgentRoleHost {
		if problem := AgentReportedHostProfileError(agent); problem != "" {
			return waitProfileUnusable, "which cannot load its host profile (" + problem + "). Put a valid profile file at that path on the host; the agent loads it by itself."
		}
	}
	for _, capability := range agentReportedCapabilities(agent) {
		if capability.Kind == relay.KindEndpointRenew && role != "" && !capability.Enabled {
			return waitAgentNotStarted, "which was not started to do this. Restart it with " + strings.Join(capability.MissingFlags, " and ") + "."
		}
	}
	roots := AgentReportedHostRoots(agent)
	if key, file := pathOutsideHostRoots(roots, site.TargetConfig); role == mtls.AgentRoleHost && file != "" {
		return waitPathNotPermitted, fmt.Sprintf("which may not write %s %s: its host profile allows %s. Use a path inside one of them, "+
			"or add the folder to allowed_roots in the host's profile and restart the agent.", key, file, strings.Join(roots, ", "))
	}
	return "", ""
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
