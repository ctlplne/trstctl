// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// conditionPage bounds each list that a tenant's condition counts.
const conditionPage = 500

// TenantCondition is what is wrong in one tenant now. Every number is read by the
// function behind the line of the tenant's own Home that shows it.
type TenantCondition struct {
	Certificates          int        `json:"certificates"`
	CertificatesEnded     int        `json:"certificates_ended"`
	Ending7Days           int        `json:"ending_7_days"`
	Ending30Days          int        `json:"ending_30_days"`
	Ending7DaysRenewing   int        `json:"ending_7_days_renewing"`
	Ending30Renewing      int        `json:"ending_30_days_renewing"`
	SitesServingEnded     int        `json:"sites_serving_ended"`
	RenewalsFailed        int        `json:"renewals_failed"`
	RenewalsWaiting       int        `json:"renewals_waiting"`
	RevocationListsFailed int        `json:"revocation_lists_failed"`
	AgentsOff             int        `json:"agents_off"`
	ApprovalsWaiting      int        `json:"approvals_waiting"`
	LastContact           *time.Time `json:"last_contact,omitempty"`
}

// Severity ranks a condition; 0 means that nothing is wrong. A certificate that
// ends soon and renews by itself on time is nothing that somebody has to act on.
func (c TenantCondition) Severity() int {
	switch {
	case c.CertificatesEnded > 0 || c.SitesServingEnded > 0:
		return 4
	case c.RevocationListsFailed > 0 || c.RenewalsFailed > 0 || c.Ending7Days > c.Ending7DaysRenewing:
		return 3
	case c.RenewalsWaiting > 0 || c.AgentsOff > 0 || c.Ending30Days > c.Ending30Renewing:
		return 2
	case c.ApprovalsWaiting > 0:
		return 1
	}
	return 0
}

// ReadTenantCondition reads one tenant's condition under that tenant's own
// row-level security. heartbeat is the agents' configured heartbeat interval.
func ReadTenantCondition(ctx context.Context, st *store.Store, tenantID string, now time.Time, heartbeat time.Duration) (TenantCondition, error) {
	var out TenantCondition
	health, err := st.CertificateHealth(ctx, tenantID, now, 1)
	if err != nil {
		return out, err
	}
	out.Certificates = health.Summary.Active
	out.CertificatesEnded = health.Summary.Expired
	out.Ending7Days, out.Ending30Days = health.Summary.Expiring7d, health.Summary.Expiring30d
	out.Ending7DaysRenewing, out.Ending30Renewing = health.Summary.Expiring7dRenewing, health.Summary.Expiring30dRenewing
	home, err := st.HomeAttention(ctx, tenantID, now, 0, false)
	if err != nil {
		return out, err
	}
	out.SitesServingEnded = home.EndedServed.Count
	out.RenewalsFailed, out.RenewalsWaiting = home.RenewalsFailed, home.RenewalsHeld
	out.RevocationListsFailed = home.RevocationListsFailed
	sites, err := st.RenewingSites(ctx, tenantID, nil)
	if err != nil {
		return out, err
	}
	for _, site := range sites {
		if AgentAbsence(site.Agent, now, heartbeat) != "" {
			out.RenewalsWaiting++
		}
	}
	if err := readConditionAgents(ctx, st, tenantID, now, heartbeat, &out); err != nil {
		return out, err
	}
	pending, err := st.ListOperationApprovals(ctx, tenantID, "pending", conditionPage)
	if err != nil {
		return out, err
	}
	out.ApprovalsWaiting = len(pending)
	return out, nil
}

// readConditionAgents counts the host agents that serve sites and are off, as
// Home lists them, and notes when any agent was last heard.
func readConditionAgents(ctx context.Context, st *store.Store, tenantID string, now time.Time, heartbeat time.Duration, out *TenantCondition) error {
	served, err := st.AgentServedSites(ctx, tenantID)
	if err != nil {
		return err
	}
	var afterAt *time.Time
	var afterID string
	for {
		agents, err := st.ListAgentsPage(ctx, tenantID, afterAt, afterID, conditionPage)
		if err != nil {
			return err
		}
		for _, agent := range agents {
			if agent.LastSeenAt != nil && (out.LastContact == nil || agent.LastSeenAt.After(*out.LastContact)) {
				seen := agent.LastSeenAt.UTC()
				out.LastContact = &seen
			}
			state := agentPresenceFor(agent, now, heartbeat).State
			if served[agent.ID].Count > 0 && (state == agentPresenceStale || state == agentPresenceClockSkew) {
				out.AgentsOff++
			}
		}
		if len(agents) < conditionPage {
			return nil
		}
		last := agents[len(agents)-1]
		at := last.CreatedAt
		afterAt, afterID = &at, last.ID
	}
}
