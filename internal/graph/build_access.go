// SPDX-License-Identifier: BUSL-1.1

package graph

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// The access side of the graph (G1, step 1): the people, roles and AI agents
// in trstctl's own records, the credentials they hold, what those credentials
// reach and who approved them. Every source is read in tenant-scoped keyset
// pages. A link is "authoritative" when the record names both ends exactly.
//
//   - tenant members        → person nodes, HAS_ROLE → role nodes
//   - enrolled host agents  → workload nodes, HAS_ROLE → the agent roles their
//     certificates carry; a grant no renewal has signed is an attribute (G1-L3)
//   - agent-broker issuance → ai-agent nodes, HOLDS → their certificates; the
//     requester DELEGATED → the agent; a live certificate GRANTS_ACCESS → the
//     tools its scopes name
//   - API tokens, machine
//     sessions              → credentials HOLDS'd by their subject, GRANTS_ACCESS → the trstctl API
//   - PAM sessions          → credentials HOLDS'd by the requester and the attested
//     workload, GRANTS_ACCESS → the database or host, APPROVED by each approver
//   - dynamic-secret leases → credentials GRANTS_ACCESS → the provider's backend
//     and → the database or IAM role the lease's login reaches, with the
//     login's grants or policies as the target reported them (G2)
//   - issuance requests     → APPROVED from the decider to the issued identity
//
// A subject that is neither a member nor an AI agent becomes a workload node
// "principal:<subject>", so a token or session is never left without a holder.

const (
	trstctlAPIResource  = "res:trstctl-api"
	confidenceAuthority = "authoritative"
	// decoyLeaseRole is dynsecret.DecoyRole: a decoy login's lease role.
	decoyLeaseRole = "decoy"
)

// principalIndex resolves an authenticated subject to its graph node.
type principalIndex map[string]string

func (p principalIndex) node(g *Graph, subject string) string {
	if id, ok := p[subject]; ok {
		return id
	}
	id := "principal:" + subject
	g.AddNode(Node{ID: id, Kind: KindWorkload, Name: subject, Attrs: map[string]string{
		"principal": subject, "resolved_as": "not a tenant member or AI agent",
	}})
	p[subject] = id
	return id
}

func addAccessSources(ctx context.Context, st *store.Store, tenantID string, g *Graph, certs []store.GraphCertificate, now time.Time, opts BuildOptions) error {
	principals := principalIndex{}
	if err := addPeopleAndRoles(ctx, st, tenantID, g, principals); err != nil {
		return err
	}
	addAIAgents(g, certs, principals, now)
	if opts.AgentChains != nil {
		chains, more, err := opts.AgentChains.AgentChains(ctx, tenantID, MaxAgentChains)
		if err != nil {
			return err
		}
		addAgentChains(g, chains, more, principals, now)
	}
	for _, add := range []func(context.Context, *store.Store, string, *Graph, principalIndex, time.Time) error{
		addAPITokens, addMachineSessions, addPAMAccess, addDynamicSecretLeases, addIssuanceApprovals, addHostAgents,
	} {
		if err := add(ctx, st, tenantID, g, principals, now); err != nil {
			return err
		}
	}
	addStaticPAMTargets(g, opts.PAMTargets)
	if opts.IncludeSecrets {
		in, err := loadSecretReaders(ctx, st, tenantID, now)
		if err != nil {
			return err
		}
		addSecretScopes(g, principals, in)
	}
	return nil
}

// addStaticPAMTargets adds the PAM targets the deployment configures
// statically (G1-L5) and links each that signs in through a dynamic-secret
// provider to that provider's backend, as a registered target is linked.
func addStaticPAMTargets(g *Graph, targets []PAMTargetRef) {
	for _, t := range targets {
		id := pamTargetResourceID(t.TargetType, t.ID)
		if prior, ok := g.Node(id); !ok {
			g.AddNode(Node{ID: id, Kind: KindResource, Name: t.ID, Attrs: map[string]string{
				"resource_kind": "pam_target", "target_type": t.TargetType, "provider_id": t.ProviderID, "configured": "static",
			}})
		} else if attrs := prior.Attrs; attrs != nil {
			attrs["provider_id"], attrs["configured"] = t.ProviderID, "static"
			g.AddNode(prior)
		}
		if t.ProviderID != "" {
			ensureDynamicSecretBackend(g, t.ProviderID)
			g.AddEdge(Edge{From: id, To: resourceID("dynamic-secret:" + t.ProviderID), Type: EdgeConnectsTo,
				Source: "PAM target provider reference (static configuration)", Confidence: confidenceAuthority})
		}
	}
}

func addPeopleAndRoles(ctx context.Context, st *store.Store, tenantID string, g *Graph, principals principalIndex) error {
	for after := ""; ; {
		page, err := st.ListTenantMembersPage(ctx, tenantID, after, true, pageSize)
		if err != nil {
			return err
		}
		for _, m := range page {
			id := "person:" + m.Subject
			g.AddNode(Node{ID: id, Kind: KindPerson, Name: firstNonEmpty(m.DisplayName, m.Subject), Attrs: map[string]string{
				"subject": m.Subject, "status": m.Status, "source": m.Source,
			}})
			principals[m.Subject] = id
			if m.OffboardedAt != nil {
				continue
			}
			for _, role := range m.Roles {
				g.AddNode(Node{ID: "role:" + role, Kind: KindRole, Name: role})
				g.AddEdge(Edge{From: id, To: "role:" + role, Type: EdgeHasRole, Source: "tenant membership", Confidence: confidenceAuthority})
			}
		}
		if len(page) < pageSize {
			return nil
		}
		after = page[len(page)-1].Subject
	}
}

// addAIAgents names the agent behind every broker-issued certificate. The
// broker records the agent ID and the attested subject it verified, so either
// one presented later as an authenticated subject resolves to the same agent.
// Every agent is registered before any edge is drawn, so a requester that is
// itself an agent resolves to that agent. The principal who asked for the
// identity DELEGATED to the agent (Q4), and a live credential reaches the
// resources its scopes name.
func addAIAgents(g *Graph, certs []store.GraphCertificate, principals principalIndex, now time.Time) {
	for _, c := range certs {
		issuance := c.BrokerIssuance
		if issuance == nil || issuance.AgentID == "" {
			continue
		}
		id := "aiagent:" + issuance.AgentID
		if _, ok := g.Node(id); !ok {
			g.AddNode(Node{ID: id, Kind: KindAIAgent, Name: issuance.AgentID, Attrs: map[string]string{
				"agent_id": issuance.AgentID, "subject": issuance.Subject,
				"attestation_method": issuance.Method, "owner_id": issuance.OwnerID,
			}})
		}
		// Only the attested subject names this agent as a principal. The
		// agent_id is a free-form request field, so aliasing it would let an
		// issuer claim another principal's tokens and sessions (N0194); the
		// agent's own entry is the namespaced key.
		for _, subject := range []string{"agent:" + issuance.AgentID, issuance.Subject} {
			if _, taken := principals[subject]; subject != "" && !taken {
				principals[subject] = id
			}
		}
	}
	for _, c := range certs {
		issuance := c.BrokerIssuance
		if issuance == nil || issuance.AgentID == "" {
			continue
		}
		id, cert := "aiagent:"+issuance.AgentID, credentialID("cert", c.ID)
		g.AddEdge(Edge{From: id, To: cert, Type: EdgeHolds, Source: "agent broker issuance", Confidence: confidenceAuthority})
		if issuance.RequestedBy == "" {
			// Q4-L2: an issuance from before Q4 whose event recorded no actor
			// names no requester; the credential says so rather than leave a
			// reader to guess nobody delegated.
			if node, ok := g.Node(cert); ok {
				if node.Attrs == nil {
					node.Attrs = map[string]string{}
				}
				node.Attrs["requested_by"] = "unknown"
				g.AddNode(node)
			}
		}
		if issuance.RequestedBy != "" {
			source := "agent broker issuance requester"
			if issuance.RequestedBySource == store.BrokerRequesterFromEventActor {
				source = "agent broker issuance event actor"
			}
			if from := principals.node(g, issuance.RequestedBy); from != id {
				g.AddEdge(Edge{From: from, To: id, Type: EdgeDelegated, Source: source, Confidence: confidenceAuthority})
			}
		}
		if c.Status != "active" || (c.NotAfter != nil && !c.NotAfter.After(now)) {
			continue
		}
		for _, scope := range issuance.Scopes {
			resource, action := agentScopeResource(g, scope)
			grant := Edge{From: cert, To: resource, Type: EdgeGrantsAccess, Source: "agent broker scope", Confidence: confidenceAuthority}
			if action != "" {
				grant.Actions = []string{action}
			}
			g.AddEdge(grant)
		}
	}
}

// agentScopeResource is the resource a broker scope names and the action it
// allows there: "tool:inventory.read" reaches the tool "tool:inventory" for
// read (Q4-L3), which the access grant carries. A scope without an action
// names itself and allows whatever the tool does.
func agentScopeResource(g *Graph, scope string) (string, string) {
	target, action := scope, ""
	if dot := strings.LastIndexByte(scope, '.'); dot > strings.IndexByte(scope, ':') && dot > 0 {
		target, action = scope[:dot], scope[dot+1:]
	}
	id := resourceID("agent-scope:" + target)
	if _, ok := g.Node(id); !ok {
		g.AddNode(Node{ID: id, Kind: KindResource, Name: target, Attrs: map[string]string{"resource_kind": "agent_scope"}})
	}
	return id, action
}

func ensureTrstctlAPI(g *Graph) {
	if _, ok := g.Node(trstctlAPIResource); !ok {
		g.AddNode(Node{ID: trstctlAPIResource, Kind: KindResource, Name: "trstctl API", Attrs: map[string]string{"resource_kind": "trstctl_api"}})
	}
}

func addAPITokens(ctx context.Context, st *store.Store, tenantID string, g *Graph, principals principalIndex, now time.Time) error {
	for after := store.ZeroUUID; ; {
		page, err := st.ListAPITokensPage(ctx, tenantID, after, "", false, pageSize)
		if err != nil {
			return err
		}
		ids := make([]string, 0, len(page))
		for _, t := range page {
			ids = append(ids, t.ID)
		}
		usage, err := st.CredentialUsageFor(ctx, tenantID, store.CredentialUsageAPIToken, ids)
		if err != nil {
			return err
		}
		for _, t := range page {
			if t.RevokedAt != nil || (t.ExpiresAt != nil && !t.ExpiresAt.After(now)) {
				continue
			}
			id := credentialID("token", t.ID)
			attrs := map[string]string{"credential_kind": "api_token", "subject": t.Subject, "scopes": strings.Join(t.Scopes, " ")}
			if t.ExpiresAt != nil {
				attrs["expires_at"] = t.ExpiresAt.UTC().Format(time.RFC3339)
			}
			// M1: when and from which client network the token was last used.
			if u, ok := usage[t.ID]; ok {
				attrs["last_used_at"] = u.LastUsedAt.UTC().Format(time.RFC3339)
				attrs["last_used_source"] = u.LastSource
			}
			g.AddNode(Node{ID: id, Kind: KindCredential, Name: "API token for " + t.Subject, Attrs: attrs})
			g.AddEdge(Edge{From: principals.node(g, t.Subject), To: id, Type: EdgeHolds, Source: "API token subject", Confidence: confidenceAuthority})
			ensureTrstctlAPI(g)
			g.AddEdge(Edge{From: id, To: trstctlAPIResource, Type: EdgeGrantsAccess, Source: "API token scopes", Confidence: confidenceAuthority})
		}
		if len(page) < pageSize {
			return nil
		}
		after = page[len(page)-1].ID
	}
}

func addMachineSessions(ctx context.Context, st *store.Store, tenantID string, g *Graph, principals principalIndex, now time.Time) error {
	for after := ""; ; {
		page, err := st.ListMachineSessionsAfter(ctx, tenantID, after, pageSize)
		if err != nil {
			return err
		}
		for _, m := range page {
			if m.Status != store.MachineSessionStatusActive || m.RevokedAt != nil || !m.ExpiresAt.After(now) {
				continue
			}
			id := credentialID("msession", m.ID)
			g.AddNode(Node{ID: id, Kind: KindCredential, Name: "machine session for " + m.Principal, Attrs: map[string]string{
				"credential_kind": "machine_session", "subject": m.Principal, "method": m.Method,
				"scopes": strings.Join(m.Scopes, " "), "expires_at": m.ExpiresAt.UTC().Format(time.RFC3339),
			}})
			g.AddEdge(Edge{From: principals.node(g, m.Principal), To: id, Type: EdgeHolds, Source: "machine session principal", Confidence: confidenceAuthority})
			ensureTrstctlAPI(g)
			g.AddEdge(Edge{From: id, To: trstctlAPIResource, Type: EdgeGrantsAccess, Source: "machine session scopes", Confidence: confidenceAuthority})
		}
		if len(page) < pageSize {
			return nil
		}
		after = page[len(page)-1].ID
	}
}

func pamTargetResourceID(targetType, targetID string) string {
	return resourceID("pam:" + targetType + ":" + targetID)
}

// addPAMAccess links each live PAM session to the database or host it grants,
// the principal who requested it, the workload it was attested to and the
// people who approved its activation.
func addPAMAccess(ctx context.Context, st *store.Store, tenantID string, g *Graph, principals principalIndex, now time.Time) error {
	targets, err := st.ListPAMTargets(ctx, tenantID)
	if err != nil {
		return err
	}
	for _, t := range targets {
		id := pamTargetResourceID(t.TargetType, t.ID)
		g.AddNode(Node{ID: id, Kind: KindResource, Name: t.ID, Attrs: map[string]string{
			"resource_kind": "pam_target", "target_type": t.TargetType, "host": t.Host,
			"provider_id": t.ProviderID, "enabled": boolString(t.Enabled),
		}})
		if t.TargetType == "postgres" && t.ProviderID != "" {
			ensureDynamicSecretBackend(g, t.ProviderID)
			g.AddEdge(Edge{From: id, To: resourceID("dynamic-secret:" + t.ProviderID), Type: EdgeConnectsTo, Source: "PAM target provider reference", Confidence: confidenceAuthority})
		}
	}
	for after := ""; ; {
		page, err := st.ListLivePAMSessionAccessPage(ctx, tenantID, now, after, pageSize)
		if err != nil {
			return err
		}
		var approvalIDs []string
		for _, s := range page {
			if s.ApprovalRequestID != "" {
				approvalIDs = append(approvalIDs, s.ApprovalRequestID)
			}
		}
		approvers, err := st.OperationApprovalApprovers(ctx, tenantID, approvalIDs)
		if err != nil {
			return err
		}
		for _, s := range page {
			addPAMSession(g, principals, s, approvers[s.ApprovalRequestID])
		}
		if len(page) < pageSize {
			return nil
		}
		after = page[len(page)-1].ID
	}
}

func addPAMSession(g *Graph, principals principalIndex, s store.PAMSessionAccess, approvers []string) {
	id := credentialID("pam", s.ID)
	// G1-L6: approval_recorded is "true" when the approval is known (recorded
	// or derived from the activation), "false" when the session recorded that
	// it consumed none, and "unrecorded" for a session from before the link
	// whose activation named none: never "false" for what is not known.
	recorded, link := "unrecorded", s.ApprovalLink
	switch {
	case s.ApprovalRequestID != "":
		recorded = "true"
	case s.ApprovalLink == store.PAMApprovalLinkRecorded:
		recorded = "false"
	}
	if link == "" {
		link = "unrecorded"
	}
	g.AddNode(Node{ID: id, Kind: KindCredential, Name: s.Role + "@" + s.TargetID, Attrs: map[string]string{
		"credential_kind": "pam_session", "target_type": s.TargetType, "role": s.Role, "status": s.Status,
		"expires_at": s.ExpiresAt.UTC().Format(time.RFC3339), "approval_recorded": recorded, "approval_link": link,
	}})
	target := pamTargetResourceID(s.TargetType, s.TargetID)
	if _, ok := g.Node(target); !ok {
		// A target from static configuration has no registered row; the session
		// still names it exactly.
		g.AddNode(Node{ID: target, Kind: KindResource, Name: s.TargetID, Attrs: map[string]string{
			"resource_kind": "pam_target", "target_type": s.TargetType,
		}})
	}
	g.AddEdge(Edge{From: id, To: target, Type: EdgeGrantsAccess, Source: "PAM session grant", Confidence: confidenceAuthority})
	if s.RequestedBy != "" {
		g.AddEdge(Edge{From: principals.node(g, s.RequestedBy), To: id, Type: EdgeHolds, Source: "PAM session requester", Confidence: confidenceAuthority})
	}
	if s.Subject != "" && s.Subject != s.RequestedBy {
		g.AddEdge(Edge{From: principals.node(g, s.Subject), To: id, Type: EdgeHolds, Source: "PAM session attested workload", Confidence: confidenceAuthority})
	}
	for _, approver := range approvers {
		g.AddEdge(Edge{From: principals.node(g, approver), To: id, Type: EdgeApproved, Source: "PAM approval decision", Confidence: confidenceAuthority})
	}
}

func ensureDynamicSecretBackend(g *Graph, provider string) {
	id := resourceID("dynamic-secret:" + provider)
	if _, ok := g.Node(id); !ok {
		g.AddNode(Node{ID: id, Kind: KindResource, Name: provider, Attrs: map[string]string{"resource_kind": "dynamic_secret_backend", "provider": provider}})
	}
}

// addDynamicSecretLeases adds each active lease and the backend it reaches.
// A lease records the subject whose request opened it (G1-L1): that principal
// holds it, and the lease carries holder_recorded=true. A lease from before the
// record carries holder_recorded=false rather than a guessed holder.
// Where the leader has read the lease's access (G2), the lease also reaches
// the target itself — the database or the IAM role — and carries the login it
// holds there with that login's grants; grants the target could not report
// read "unknown", never empty.
func addDynamicSecretLeases(ctx context.Context, st *store.Store, tenantID string, g *Graph, principals principalIndex, now time.Time) error {
	for after := ""; ; {
		page, err := st.ListDynamicSecretLeasesPage(ctx, tenantID, "", store.DynamicSecretLeaseActive, after, pageSize)
		if err != nil {
			return err
		}
		ids := make([]string, 0, len(page))
		for _, l := range page {
			ids = append(ids, l.ID)
		}
		access, err := st.DynamicSecretLeaseAccessFor(ctx, tenantID, ids)
		if err != nil {
			return err
		}
		for _, l := range page {
			// A decoy login (Q6) is bait that reaches nothing; listing it would
			// tell a graph reader which logins are decoys.
			if !l.ExpiresAt.After(now) || l.Role == decoyLeaseRole {
				continue
			}
			id := credentialID("lease", l.ID)
			attrs := map[string]string{
				"credential_kind": "dynamic_secret_lease", "provider": l.Provider, "role": l.Role,
				"expires_at": l.ExpiresAt.UTC().Format(time.RFC3339), "holder_recorded": "false",
				"access_status": "not_read",
			}
			if l.RequestedBy != "" {
				attrs["holder_recorded"] = "true"
				attrs["requested_by"] = l.RequestedBy
			}
			a, read := access[l.ID]
			if read {
				addLeaseAccessAttrs(attrs, a)
			}
			g.AddNode(Node{ID: id, Kind: KindCredential, Name: l.Role + "@" + l.Provider, Attrs: attrs})
			if l.RequestedBy != "" {
				g.AddEdge(Edge{From: principals.node(g, l.RequestedBy), To: id, Type: EdgeHolds, Source: "dynamic-secret lease requester", Confidence: confidenceAuthority})
			}
			ensureDynamicSecretBackend(g, l.Provider)
			g.AddEdge(Edge{From: id, To: resourceID("dynamic-secret:" + l.Provider), Type: EdgeGrantsAccess, Source: "dynamic-secret lease", Confidence: confidenceAuthority})
			if read && a.TargetKind != "" && a.TargetRef != "" {
				target := ensureLeaseTarget(g, l.Provider, a)
				g.AddEdge(Edge{From: id, To: target, Type: EdgeGrantsAccess, Source: leaseTargetSource(a), Confidence: confidenceAuthority})
			}
		}
		if len(page) < pageSize {
			return nil
		}
		after = page[len(page)-1].ID
	}
}

func addLeaseAccessAttrs(attrs map[string]string, a store.DynamicSecretLeaseAccess) {
	attrs["access_status"] = a.Status
	// access_checked_at is the latest read of the target; access_recorded_at
	// is when the observation was last recorded, on a change or the day's
	// heartbeat (G2-L3).
	attrs["access_checked_at"] = a.LastRead().UTC().Format(time.RFC3339)
	attrs["access_recorded_at"] = a.CheckedAt.UTC().Format(time.RFC3339)
	if a.Login != "" {
		attrs["login"] = a.Login
	}
	if a.TargetRef != "" {
		attrs["target"] = a.TargetRef
	}
	switch a.Status {
	case store.DynamicSecretAccessResolved:
		grants := strings.Join(a.Grants, "; ")
		if a.Truncated > 0 {
			grants += fmt.Sprintf("; and %d more", a.Truncated)
		}
		attrs["grants"] = grants
		attrs["grant_count"] = strconv.Itoa(len(a.Grants) + a.Truncated)
	default:
		attrs["grants"] = "unknown"
		attrs["access_reason"] = a.Reason
	}
}

// ensureLeaseTarget adds the system a lease's login reaches — a PostgreSQL,
// MySQL or MongoDB database, a Redis server, a Kubernetes namespace, a GCP
// service account, an Azure application (G2-L2) or an AWS IAM role — and links
// the provider's backend to it.
func ensureLeaseTarget(g *Graph, provider string, a store.DynamicSecretLeaseAccess) string {
	id := resourceID(a.TargetKind + ":" + a.TargetRef)
	if _, ok := g.Node(id); !ok {
		kind := a.TargetKind
		switch a.TargetKind {
		case "postgresql_database", "mysql_database", "mongodb_database", "redis_server":
			kind = "database"
		case "gcp_service_account", "azure_application":
			kind = "cloud_identity"
		}
		g.AddNode(Node{ID: id, Kind: KindResource, Name: a.TargetRef, Attrs: map[string]string{
			"resource_kind": kind, "target_kind": a.TargetKind, "target": a.TargetRef,
		}})
	}
	g.AddEdge(Edge{From: resourceID("dynamic-secret:" + provider), To: id, Type: EdgeConnectsTo, Source: "dynamic-secret provider target", Confidence: confidenceAuthority})
	return id
}

func leaseTargetSource(a store.DynamicSecretLeaseAccess) string {
	switch {
	case a.TargetKind == "aws_iam_role":
		return "assumed IAM role"
	case a.TargetKind == "redis_server" && a.Status == store.DynamicSecretAccessResolved:
		return "login ACL rules read from the server"
	case a.TargetKind == "kubernetes_namespace" && a.Status == store.DynamicSecretAccessResolved:
		return "service account RBAC read from the cluster"
	case a.TargetKind == "gcp_service_account" && a.Status == store.DynamicSecretAccessResolved:
		return "project IAM policy read from Google Cloud"
	case a.TargetKind == "azure_application" && a.Status == store.DynamicSecretAccessResolved:
		return "application roles read from Microsoft Entra"
	case a.Status == store.DynamicSecretAccessResolved:
		return "login grants read from the database"
	default:
		return "lease login on the target"
	}
}

// addIssuanceApprovals links the person who approved an issuance request to
// the identity it issued.
func addIssuanceApprovals(ctx context.Context, st *store.Store, tenantID string, g *Graph, principals principalIndex, _ time.Time) error {
	for after := ""; ; {
		page, err := st.ListIssuanceRequestsAfter(ctx, tenantID, "issued", after, pageSize)
		if err != nil {
			return err
		}
		for _, r := range page {
			identity := credentialID("id", r.IdentityID)
			if _, ok := g.Node(identity); !ok || r.DecidedBy == "" {
				continue
			}
			g.AddEdge(Edge{From: principals.node(g, r.DecidedBy), To: identity, Type: EdgeApproved, Source: "issuance request decision", Confidence: confidenceAuthority})
		}
		if len(page) < pageSize {
			return nil
		}
		after = page[len(page)-1].ID
	}
}

func boolString(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
