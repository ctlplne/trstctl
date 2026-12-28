// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/store"
)

// The identities that no certificate or token row names: the entries of the
// Workload API, the agents of the broker, and the jobs that exchange tokens.
// And for every record of the inventory, what it may do, when it was last used
// and what ends it.

const (
	nhiSourceBrokerAgent   = "broker_agent"
	nhiSourceWorkloadAPI   = "workload_api"
	nhiSourceTokenExchange = "token_exchange"
	nhiSourceDelegation    = "agent_delegation"

	nhiLastUsedRecorded    = "recorded"
	nhiLastUsedNever       = "never"
	nhiLastUsedNotRecorded = "not_recorded"
)

func (a *API) addWorkloadRecords(ctx context.Context, tenantID string, add func(nhiInventoryItem)) error {
	if err := a.addBrokerAgentRecords(ctx, tenantID, add); err != nil {
		return err
	}
	if err := a.addWorkloadAPIRecords(ctx, tenantID, add); err != nil {
		return err
	}
	if err := a.addDelegatedRecords(ctx, tenantID, add); err != nil {
		return err
	}
	jobs, _, err := pageNHISource(func(last *store.CredentialUsage, limit int) ([]store.CredentialUsage, error) {
		after := ""
		if last != nil {
			after = last.CredentialID
		}
		return a.store.ListCredentialUsage(ctx, tenantID, store.CredentialUsageTokenExchange, after, limit)
	})
	if err != nil {
		return err
	}
	for _, job := range jobs {
		used := job.LastUsedAt.UTC()
		add(nhiInventoryItem{
			ID: "token-exchange/" + job.CredentialID, TenantID: tenantID, Kind: "workload_identity", Source: nhiSourceTokenExchange,
			DisplayName: job.Principal, Status: "active", Ref: job.CredentialID, LastUsedAt: &used, CreatedAt: job.FirstUsedAt,
			May:      []string{"exchange its platform token for " + job.CredentialID},
			Metadata: marshalNHIInventoryMetadata(map[string]any{"spiffe_id": job.CredentialID, "principal": job.Principal}),
		})
	}
	return nil
}

func (a *API) addBrokerAgentRecords(ctx context.Context, tenantID string, add func(nhiInventoryItem)) error {
	issued, err := a.store.BrokerAgentLastIssued(ctx, tenantID)
	if err != nil {
		return err
	}
	after := ""
	seen := map[string]bool{}
	record := func(agent store.BrokerAgent) {
		key := store.BrokerAgentFold(agent.AgentID)
		if seen[key] {
			return
		}
		seen[key] = true
		item := nhiInventoryItem{
			ID: "broker-agent/" + key, TenantID: tenantID, Kind: "agent", Source: nhiSourceBrokerAgent,
			DisplayName: agent.AgentID, Status: agent.State, Ref: agent.AgentID, CreatedAt: agent.UpdatedAt,
			May: append([]string{}, agent.Scopes...),
			Metadata: marshalNHIInventoryMetadata(map[string]any{
				"method": agent.Method, "subject": agent.Subject, "registered": agent.Registered,
			}),
		}
		if len(item.May) == 0 {
			item.May = []string{"any scope that the broker policy allows"}
		}
		if at, ok := issued[key]; ok {
			at = at.UTC()
			item.LastUsedAt = &at
			if item.CreatedAt.IsZero() {
				item.CreatedAt = at
			}
		}
		add(item)
	}
	for {
		agents, unbound, err := a.store.ListBrokerAgents(ctx, tenantID, after, store.BrokerAgentListLimit)
		if err != nil {
			return err
		}
		for _, agent := range agents {
			// A released ID belongs to nobody until it is used again.
			if agent.State != store.BrokerAgentReleased {
				record(agent)
			}
		}
		for _, id := range unbound {
			agent, _, known, err := a.currentBrokerAgent(ctx, tenantID, id)
			if err != nil {
				return err
			}
			if known {
				record(agent)
			}
		}
		if len(agents) < store.BrokerAgentListLimit {
			return nil
		}
		after = store.BrokerAgentFold(agents[len(agents)-1].AgentID)
	}
}

func (a *API) addWorkloadAPIRecords(ctx context.Context, tenantID string, add func(nhiInventoryItem)) error {
	if a.workloadIdentities == nil {
		return nil
	}
	identities, err := a.workloadIdentities.WorkloadIdentities(ctx, tenantID)
	if err != nil {
		return err
	}
	bySPIFFEID := map[string]*nhiInventoryItem{}
	hosts := map[string][]string{}
	var order []string
	for _, identity := range identities {
		item := bySPIFFEID[identity.SPIFFEID]
		if item == nil {
			item = &nhiInventoryItem{
				ID: "workload-identity/" + identity.SPIFFEID, TenantID: tenantID, Kind: "workload_identity", Source: nhiSourceWorkloadAPI,
				DisplayName: identity.SPIFFEID, Status: "active", Ref: identity.SPIFFEID,
				May: []string{"prove that it is " + identity.SPIFFEID + " to receivers that trust this CA"},
			}
			bySPIFFEID[identity.SPIFFEID] = item
			order = append(order, identity.SPIFFEID)
		}
		if identity.Held {
			item.Status = "held"
		}
		hosts[identity.SPIFFEID] = append(hosts[identity.SPIFFEID], identity.Host)
		if at := identity.LastIssuedAt; at != nil && (item.LastUsedAt == nil || at.After(*item.LastUsedAt)) {
			item.LastUsedAt = at
			item.CreatedAt = *at
		}
	}
	for _, id := range order {
		item := bySPIFFEID[id]
		slices.Sort(hosts[id])
		item.Metadata = marshalNHIInventoryMetadata(map[string]any{"hosts": hosts[id]})
		add(*item)
	}
	return nil
}

// addDelegatedRecords lists the credentials that agent delegation issued and
// that have not ended. trstctl does not see them being presented.
func (a *API) addDelegatedRecords(ctx context.Context, tenantID string, add func(nhiInventoryItem)) error {
	credentials, err := a.store.ListLiveDelegatedCredentials(ctx, tenantID, time.Now(), maxNHIInventoryRowsPerSource)
	if err != nil {
		return err
	}
	for _, credential := range credentials {
		item := nhiInventoryItem{
			ID: "delegated-credential/" + credential.CredentialID, TenantID: tenantID, Kind: "agent", Source: nhiSourceDelegation,
			DisplayName: credential.AgentID, Status: "active", Ref: credential.CredentialID,
			NotBefore: &credential.NotBefore, NotAfter: &credential.NotAfter, CreatedAt: credential.NotBefore,
			May: []string{},
		}
		if credential.Revoked {
			item.Status = "revoked"
		}
		if bound, err := delegation.ExtractBindingMaterial(credential.DER); err == nil {
			item.May = append(item.May, bound.VerifiedHeadScopes...)
			for _, tool := range bound.VerifiedHeadTools {
				item.May = append(item.May, "use the tool "+tool)
			}
		}
		add(item)
	}
	return nil
}

// workloadCertificateName names a certificate of a workload by its identity and
// says what it may do. ok is false for any other certificate.
func workloadCertificateName(cert store.Certificate) (name string, may []string, ok bool) {
	spiffeID := ""
	for _, san := range cert.SANs {
		if strings.HasPrefix(san, "spiffe://") {
			spiffeID = san
			break
		}
	}
	if issued := cert.BrokerIssuance; issued != nil {
		return issued.AgentID, append([]string{}, issued.Scopes...), true
	}
	if spiffeID == "" {
		return "", nil, false
	}
	return spiffeID, []string{"prove that it is " + spiffeID + " to receivers that trust this CA"}, true
}

// describeNHIRecord fills what a record may do, when it was last used and what
// ends it, from what the row already says.
func describeNHIRecord(item *nhiInventoryItem) {
	meta := decodeNHIInventoryMetadata(item.Metadata)
	if raw := metadataString(meta, "last_used_at"); raw != "" && item.LastUsedAt == nil {
		if at, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			item.LastUsedAt = &at
		}
	}
	if raw := metadataString(meta, "last_seen_at"); raw != "" && item.LastUsedAt == nil {
		if at, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			item.LastUsedAt = &at
		}
	}
	item.LastUsed = nhiLastUsedNotRecorded
	switch {
	case item.LastUsedAt != nil:
		item.LastUsed = nhiLastUsedRecorded
	// The scan asked the provider and it knows of no use at all. That is an answer, not a gap.
	case meta["never_used"] == true,
		item.Source == "access_api_token" && meta["usage_tracked_since"] != nil,
		item.Source == nhiSourceWorkloadAPI, item.Source == nhiSourceBrokerAgent:
		item.LastUsed = nhiLastUsedNever
	}
	if item.May == nil {
		item.May = []string{}
		if scopes, ok := meta["scopes"].([]any); ok {
			for _, scope := range scopes {
				if text, ok := scope.(string); ok {
					item.May = append(item.May, text)
				}
			}
		}
	}
	item.EndsBy = nhiEndsBy(*item, meta)
}

func nhiEndsBy(item nhiInventoryItem, meta map[string]any) string {
	expiry := ""
	if raw := metadataString(meta, "expires_at"); raw != "" {
		expiry = " It also ends by itself at " + raw + "."
	}
	switch item.Source {
	case nhiSourceDelegation:
		return "It ends by itself at " + item.NotAfter.UTC().Format(time.RFC3339) + ", or earlier when somebody in its chain is revoked."
	case "access_api_token":
		return strings.TrimSpace("Revoke the token." + expiry)
	case "identity":
		return "Retire the identity."
	case "certificate_inventory":
		end := ""
		if item.NotAfter != nil {
			end = " It also ends by itself at " + item.NotAfter.UTC().Format(time.RFC3339) + "."
		}
		return "Revoke the certificate." + end
	case nhiSourceBrokerAgent:
		return "Withdraw the agent. That revokes its certificates and keys."
	case nhiSourceWorkloadAPI:
		return "Revoke the identity. It is held until a person releases it."
	case nhiSourceTokenExchange, "machine_login":
		return "Narrow or remove the machine login method or trust source that accepts it. A token already given out ends by itself."
	case "agent_fleet":
		return "Offboard the host agent."
	case "pam_target":
		return "Remove the privileged target."
	default:
		return "Change or remove it where it was found, then scan again."
	}
}
