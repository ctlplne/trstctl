// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/mcpserver"
)

// The questions that an administrator asks on any day need more than one route. These
// steps complete a tool's answer from the routes that the console page for the same
// question reads, with the caller's own credential. What the caller may not read is
// named in the answer with the scope that shows it, never left out in silence.

const (
	mcpAnswerPages       = 20 // pages of 100 read from one inventory to complete an answer
	mcpAnswerDetails     = 5  // records read one by one
	mcpAnswerTextSize    = 600
	mcpUnknownActorValue = "not recorded on this event"
)

// mcpAnswer is one tool answer being completed.
type mcpAnswer struct {
	a         *API
	r         *http.Request
	principal authz.Principal
	result    *mcpCallResponse
	// missing are the things that were not looked at, each with the scope that shows it.
	missing []string
	notes   []string
	// additions marks an answer that is whole for its own question, where only what was
	// added beside it can be missing.
	additions bool
}

// read reads one route as the caller. A refusal is remembered under what, with the scope.
func (m *mcpAnswer) read(path string, out any, what string, scope authz.Permission) bool {
	err := m.a.mcpRead(m.r, path, out)
	var refused *mcpReadError
	switch {
	case err == nil:
		return true
	case errors.As(err, &refused) && refused.status == http.StatusForbidden:
		m.hidden(what, scope)
	default:
		m.notes = append(m.notes, "Could not read "+what+" now; ask again.")
	}
	return false
}

func (m *mcpAnswer) hidden(what string, scope authz.Permission) {
	line := what + " (this key has no " + string(scope) + ")"
	if !slices.Contains(m.missing, line) {
		m.missing = append(m.missing, line)
	}
}

func (m *mcpAnswer) add(f mcpserver.Finding) {
	m.result.Findings = append(m.result.Findings, f)
	m.result.Citations = append(m.result.Citations, f.EvidenceIDs...)
}

// close writes what the steps have to say into the answer's text.
func (m *mcpAnswer) close() {
	quotedNote := strings.Contains(m.result.Text, mcpQuotedNote)
	for _, note := range m.notes {
		m.result.Text += "\n" + note
	}
	if len(m.missing) > 0 {
		m.result.Text += fmt.Sprintf("\nNot included, %d kind(s): %s.", len(m.missing), strings.Join(m.missing, "; "))
		if !m.additions {
			incomplete := false
			m.result.Sufficient = &incomplete
		}
	}
	if !quotedNote {
		m.result.Text = withQuotedNote(m.result.Text, m.result.Findings)
	}
}

// mcpCompleteAnswer adds to a tool's answer what its question needs, and puts names
// beside the IDs in it.
func (a *API) mcpCompleteAnswer(r *http.Request, principal authz.Principal, tool string, req mcpCallRequest, result *mcpCallResponse) {
	m := &mcpAnswer{a: a, r: r, principal: principal, result: result}
	switch tool {
	case "rest_list_certificates", "rest_get_certificate":
		m.certificates()
	case "rest_list_unowned_identities":
		// The certificates come with the first page of identities only.
		if req.Query["cursor"] == "" {
			m.unownedCertificates()
		}
	case "rest_list_ca_authorities":
		m.issuedBy()
	case "rest_list_identities", "rest_get_identity", "query_credentials":
		m.renewalFailures()
	case "rest_get_certificate_health":
		m.additions = true
		m.health()
	case "rest_list_operation_ledger":
		m.ledger()
	case "rest_list_approval_requests":
		m.approvals()
	case "crypto_inventory":
		m.cryptoRisk()
	case "rest_list_access_roles":
		m.notes = append(m.notes, "Role descriptions that people wrote are left out: GET /api/v1/access/roles returns them.")
	}
	m.names(tool == "rest_list_certificates" || tool == "rest_get_certificate")
	m.close()
}

// names puts the owner's name beside an owner ID and the agent's name beside an agent ID.
// With contacts, the question is who answers for a certificate, so the owner's address
// comes too. A name that the caller may not read is said in the text; no row is hidden
// by it.
func (m *mcpAnswer) names(contacts bool) {
	additions := m.additions
	before := len(m.missing)
	defer func() {
		if len(m.missing) > before && before == 0 {
			additions = true
		}
		m.additions = additions
	}()
	wants := func(key string) bool {
		return slices.ContainsFunc(m.result.Findings, func(f mcpserver.Finding) bool { return f.Attributes[key] != "" })
	}
	if wants("owner_id") {
		owners := map[string]ownerResponse{}
		m.pages("/api/v1/owners", "owner names and contacts", func(path string) (string, bool) {
			var page struct {
				Items      []ownerResponse `json:"items"`
				NextCursor string          `json:"next_cursor"`
			}
			ok := m.read(path, &page, "owner names and contacts", authz.OwnersRead)
			for _, owner := range page.Items {
				owners[owner.ID] = owner
			}
			return page.NextCursor, ok
		})
		for _, f := range m.result.Findings {
			owner, found := owners[f.Attributes["owner_id"]]
			if !found {
				continue
			}
			f.Attributes["owner_name"] = mcpQuoted(owner.Name)
			listQuoted(f.Attributes, []string{"owner_name"})
			// The contact is the point of the question, so it is not masked as an address
			// inside a name is.
			if contact := mcpCleanText(owner.Email, mcpQuotedValueSize); contacts && contact != "" {
				f.Attributes["owner_contact"] = contact
				listQuoted(f.Attributes, []string{"owner_contact"})
			}
		}
	}
	if wants("agent_id") {
		agents := m.agentNames()
		for _, f := range m.result.Findings {
			if name := agents[f.Attributes["agent_id"]]; name != "" && f.Attributes["name"] == "" {
				f.Attributes["agent_name"] = mcpQuoted(name)
				listQuoted(f.Attributes, []string{"agent_name"})
			}
		}
	}
}

// pages follows a list's cursor, a bounded number of times.
func (m *mcpAnswer) pages(path, what string, read func(string) (string, bool)) {
	cursor := ""
	for page := 0; page < mcpAnswerPages; page++ {
		q := url.Values{"limit": {"100"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		next, ok := read(path + "?" + q.Encode())
		if !ok || next == "" {
			return
		}
		cursor = next
	}
	m.notes = append(m.notes, "Only the first "+strconv.Itoa(mcpAnswerPages*100)+" records of "+what+" were read.")
}

type mcpAgentRow struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Presence struct {
		State string `json:"state"`
	} `json:"presence"`
}

func (m *mcpAnswer) agents() []mcpAgentRow {
	var out []mcpAgentRow
	m.pages("/api/v1/agents", "agents", func(path string) (string, bool) {
		var page struct {
			Agents     []mcpAgentRow `json:"agents"`
			NextCursor string        `json:"next_cursor"`
		}
		ok := m.read(path, &page, "agents", authz.AgentsRead)
		out = append(out, page.Agents...)
		return page.NextCursor, ok
	})
	return out
}

func (m *mcpAnswer) agentNames() map[string]string {
	names := map[string]string{}
	for _, agent := range m.agents() {
		names[agent.ID] = agent.Name
	}
	return names
}

// certificates marks an expired or replaced certificate as what it is, and for a narrow
// question says where each is installed, as the certificate's page does.
func (m *mcpAnswer) certificates() {
	var found []mcpserver.Finding
	now := time.Now()
	for i := range m.result.Findings {
		f := &m.result.Findings[i]
		id := strings.TrimPrefix(f.FindingID, "certificate:")
		if f.Kind != "certificate" {
			// The one record of a certificate read has no projection of its own.
			if f.Attributes["fingerprint"] == "" || f.Attributes["id"] == "" {
				continue
			}
			id = f.Attributes["id"]
		}
		if end, err := time.Parse(time.RFC3339, f.Attributes["not_after"]); err == nil && end.Before(now) && f.Attributes["lifecycle_status"] == "active" {
			f.Attributes["lifecycle_status"], f.Attributes["status"] = "expired", "expired"
		}
		if f.Attributes["lifecycle_status"] == "superseded" {
			f.Attributes["replaced"] = "true"
		}
		f.Attributes["id"] = id
		found = append(found, *f)
	}
	if len(found) > mcpAnswerDetails {
		m.notes = append(m.notes, fmt.Sprintf("To see the host, path and agent where a certificate is installed, narrow the question to at most %d certificates with query.q, or call rest_get_certificate.", mcpAnswerDetails))
		return
	}
	if !m.principal.Can(authz.ConnectorsRead, authz.Scope{TenantID: m.principal.TenantID}) {
		m.hidden("the destinations trstctl put it on", authz.ConnectorsRead)
	}
	for _, f := range found {
		m.installedAt(f.Attributes["id"])
	}
}

func (m *mcpAnswer) installedAt(id string) {
	var detail certificateResponse
	if !m.read("/api/v1/certificates/"+url.PathEscape(id), &detail, "where it is installed", authz.CertsRead) {
		return
	}
	place := func(n int, kind string, attrs map[string]string, quoted ...string) {
		attrs["certificate_id"] = id
		quoteAttributes(attrs, quoted...)
		m.add(mcpInventoryRecord("installation", id+"#"+kind+strconv.Itoa(n), "certificates", "A place of certificate "+id, time.Time{}, attrs))
	}
	for i, p := range detail.Places {
		place(i, "place", map[string]string{"found_by": p.Source, "address": p.Address, "server": p.Server,
			"seen_at": p.SeenAt.UTC().Format(time.RFC3339), "managed": strconv.FormatBool(p.Managed)}, "found_by", "address", "server")
	}
	for i, d := range detail.Deployments {
		place(i, "destination", map[string]string{"connector": d.Connector, "target": d.Target, "verified": strconv.FormatBool(d.Verified),
			"at": d.At.UTC().Format(time.RFC3339), "now": d.Now}, "connector", "target", "now")
	}
	for i, k := range detail.KeyObservations {
		place(i, "key", map[string]string{"agent_name": k.Agent, "path": k.Path, "private_key_file": "true",
			"seen_at": k.LastObserved.UTC().Format(time.RFC3339)}, "agent_name", "path")
	}
	if len(detail.Places)+len(detail.Deployments)+len(detail.KeyObservations) == 0 {
		m.notes = append(m.notes, "Nothing has seen certificate "+id+" installed anywhere: no scan, deployment or agent reported it.")
	}
}

// unownedCertificates adds every certificate in use that has no owner. The route lists
// identities only, and most certificates without an owner were found or imported.
func (m *mcpAnswer) unownedCertificates() {
	var bare []certificateResponse
	m.pages("/api/v1/certificates", "certificates", func(path string) (string, bool) {
		var page struct {
			Items      []certificateResponse `json:"items"`
			NextCursor string                `json:"next_cursor"`
		}
		ok := m.read(path, &page, "certificates without an owner", authz.CertsRead)
		for _, c := range page.Items {
			if c.OwnerID == nil && c.LifecycleStatus != "revoked" && c.LifecycleStatus != "superseded" {
				bare = append(bare, c)
			}
		}
		return page.NextCursor, ok
	})
	slices.SortFunc(bare, func(x, y certificateResponse) int { return certificateEnd(x).Compare(certificateEnd(y)) })
	listed := bare[:min(len(bare), mcpEvidenceFindingLimit)]
	for _, c := range listed {
		attrs := map[string]string{"subject": c.Subject, "issuer": c.Issuer, "status": c.Status, "source": c.Source}
		if c.NotAfter != nil {
			attrs["not_after"] = c.NotAfter.UTC().Format(time.RFC3339)
		}
		quoteAttributes(attrs, "subject", "issuer")
		m.add(mcpInventoryRecord("certificate_without_owner", c.ID, "certificates", "Certificate "+c.ID+" has no owner", c.CreatedAt, attrs))
	}
	m.notes = append(m.notes, fmt.Sprintf("%d certificates in use have no owner; %d are listed, the soonest to end first. Revoked and replaced ones are left out. Identities with a gap in ownership are listed separately.", len(bare), len(listed)))
}

func certificateEnd(c certificateResponse) time.Time {
	if c.NotAfter == nil {
		return time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	return *c.NotAfter
}

// issuedBy counts the inventory by the issuer named in each certificate, which includes
// the built-in issuing CA that no list of authorities or issuers holds.
func (m *mcpAnswer) issuedBy() {
	type tally struct{ all, inUse int }
	counts := map[string]tally{}
	m.pages("/api/v1/certificates", "certificates", func(path string) (string, bool) {
		var page struct {
			Items      []certificateResponse `json:"items"`
			NextCursor string                `json:"next_cursor"`
		}
		ok := m.read(path, &page, "what each issuer issued", authz.CertsRead)
		for _, c := range page.Items {
			n := counts[c.Issuer]
			n.all++
			if c.Status == "active" {
				n.inUse++
			}
			counts[c.Issuer] = n
		}
		return page.NextCursor, ok
	})
	names := make([]string, 0, len(counts))
	for name := range counts {
		names = append(names, name)
	}
	slices.Sort(names)
	for i, name := range names {
		attrs := map[string]string{"issuer": name, "certificates": strconv.Itoa(counts[name].all), "in_use": strconv.Itoa(counts[name].inUse)}
		if name == "" {
			attrs["issuer"] = "no issuer recorded"
		}
		quoteAttributes(attrs, "issuer")
		m.add(mcpInventoryRecord("issued_by", strconv.Itoa(i+1), "certificates", "Certificates of one issuer in the inventory", time.Time{}, attrs))
	}
	if len(names) > 0 {
		m.notes = append(m.notes, "The issued_by records count every certificate in the inventory by its issuer, also the built-in issuing CA.")
	}
}

// renewalFailures adds the sentence that says why a renewal did not complete.
func (m *mcpAnswer) renewalFailures() {
	read := 0
	for i := range m.result.Findings {
		f := &m.result.Findings[i]
		if f.Attributes["status"] != "renewal_failed" {
			continue
		}
		id := f.Attributes["id"]
		if _, kindID, ok := strings.Cut(f.FindingID, "identity:"); ok && id == "" {
			id = kindID
		}
		if read++; read > mcpAnswerDetails*4 {
			m.notes = append(m.notes, "More renewals failed than are explained here; read each with rest_get_identity.")
			return
		}
		if reason := m.renewalFailure(id); reason != "" {
			f.Attributes["renewal_failure"] = reason
			listQuoted(f.Attributes, []string{"renewal_failure"})
		}
	}
}

// renewalFailure is the sentence of the identity's last failed renewal, quoted: it can
// hold the words of the host's program.
func (m *mcpAnswer) renewalFailure(identityID string) string {
	var identity identityResponse
	if identityID == "" || !m.read("/api/v1/identities/"+url.PathEscape(identityID), &identity, "why a renewal failed", authz.IdentitiesRead) || identity.RenewalFailure == nil {
		return ""
	}
	return mcpCleanText(aimodel.DefaultRedactor(identity.RenewalFailure.Cause), mcpAnswerTextSize)
}

// health answers two questions that the certificate summary alone invites to mix up: is
// the installation working, and what is there to do today. It reads what the system page
// and Home read.
func (m *mcpAnswer) health() {
	m.notes = append(m.notes, "The certificate health above rates the certificates, not the installation. The installation record says whether trstctl itself works.")
	var system SystemReadout
	if m.read("/api/v1/platform/system", &system, "whether the installation is healthy", authz.AccessRead) {
		attrs := map[string]string{"version": system.Version}
		ready := 0
		for _, dependency := range system.Dependencies {
			if dependency.Ready {
				ready++
			}
			attrs[dependency.Name+"_ready"] = strconv.FormatBool(dependency.Ready)
		}
		attrs["core_services_ready"] = fmt.Sprintf("%d of %d", ready, len(system.Dependencies))
		m.add(mcpInventoryRecord("installation_health", "now", "platform", "Whether trstctl itself is working", time.Now().UTC(), attrs))
	}
	m.today()
}

// today lists what Home shows, then what waits for a person and which agents are away.
func (m *mcpAnswer) today() {
	var home homeAttentionResponse
	if m.read("/api/v1/home/attention", &home, "the lines of Home", authz.IdentitiesRead) {
		attrs := map[string]string{}
		count := func(name string, n *int) {
			if n != nil {
				attrs[name] = strconv.Itoa(*n)
			}
		}
		if home.EndedServed != nil {
			attrs["ended_certificates_still_served"] = strconv.Itoa(home.EndedServed.Count)
		}
		count("renewals_failed", home.RenewalsFailed)
		count("renewals_held", home.RenewalsHeld)
		count("installations_unconfirmed", home.InstallationsUnconfirmed)
		count("revoked_certificates_still_served", home.RevokedServed)
		count("revocation_lists_failed", home.RevocationListsFailed)
		count("owners_lapsed", home.OwnersLapsed)
		attrs["renewals_waiting_for_an_agent"] = strconv.Itoa(len(home.RenewalsWaiting))
		attrs["certificates_refused_by_rule"] = strconv.Itoa(len(home.RefusedCertificates))
		attrs["rules_ending_soon"] = strconv.Itoa(len(home.RulesEnding))
		m.add(mcpInventoryRecord("home", "attention", "home", "What Home shows as needing attention", time.Now().UTC(), attrs))
	}
	var waiting struct {
		Items []struct {
			ID           string `json:"id"`
			ResourceName string `json:"resource_name"`
			Action       string `json:"action"`
			Requester    string `json:"requester"`
		} `json:"items"`
	}
	if m.read("/api/v1/approval-requests?status=pending&limit=20", &waiting, "approvals that wait", authz.AccessRead) {
		for _, request := range waiting.Items {
			attrs := map[string]string{"action": request.Action, "about": request.ResourceName, "requester": request.Requester}
			quoteAttributes(attrs, "about", "requester")
			m.add(mcpInventoryRecord("waiting_approval", request.ID, "approvals", "A request waits for a decision", time.Time{}, attrs))
		}
		m.notes = append(m.notes, fmt.Sprintf("%d approval requests wait (at most 20 are listed here).", len(waiting.Items)))
	}
	for _, agent := range m.agents() {
		if agent.Presence.State == agentPresenceOnline || agent.Presence.State == agentPresenceOffboarded {
			continue
		}
		attrs := map[string]string{"agent_id": agent.ID, "state": agent.Presence.State}
		m.add(mcpInventoryRecord("agent_away", agent.ID, "agents", "An agent is not reporting", time.Time{}, attrs))
	}
}

// ledger says which kinds of operation the list did not look at. The route leaves out
// rows that the caller's scopes do not cover.
func (m *mcpAnswer) ledger() {
	defer func() {
		// "All of" may be said only to a reader who may read everything.
		if len(m.missing) == 0 {
			return
		}
		for n := 1; n <= mcpFactRecords; n++ {
			m.result.Text = strings.ReplaceAll(m.result.Text, fmt.Sprintf("%d of %d records in items are listed.", n, n),
				fmt.Sprintf("%d records in items are listed; more may exist.", n))
		}
	}()
	scope := authz.Scope{TenantID: m.principal.TenantID}
	for _, source := range []struct {
		what  string
		scope authz.Permission
	}{
		{"certificate rotations", authz.LifecycleRead}, {"deliveries to connectors", authz.ConnectorsRead},
		{"secret rotations and machine sessions", authz.SecretsRead}, {"agent jobs", authz.AgentsRead},
		{"access sessions", authz.AccessRead}, {"managed key operations", authz.KeysRead},
		{"SSH certificate revocations", authz.CertsRead},
	} {
		if !m.principal.Can(source.scope, scope) {
			m.hidden(source.what, source.scope)
		}
	}
	m.approvals()
}

// approvals says which review domains the queue leaves out.
func (m *mcpAnswer) approvals() {
	scope := authz.Scope{TenantID: m.principal.TenantID}
	if m.principal.Can(authz.AccessRead, scope) && m.principal.Assistant {
		return
	}
	for _, right := range authz.ApprovalRights() {
		what := "approvals that need " + string(right)
		if right == authz.Wildcard {
			what = "approvals that only an administrator decides"
		}
		if !m.principal.Can(right, scope) {
			m.hidden(what, right)
		}
	}
}

// cryptoRisk puts the counts of the post-quantum risk report first, so the inventory tool
// and the report never give two answers to one question.
func (m *mcpAnswer) cryptoRisk() {
	// The report counts certificates and scan findings, so it goes to their readers only.
	scope := authz.Scope{TenantID: m.principal.TenantID}
	if !m.principal.Can(authz.CertsRead, scope) || !m.principal.Can(authz.DiscoveryRead, scope) {
		return
	}
	var report struct {
		Summary struct {
			Items             *int `json:"items"`
			QuantumVulnerable int  `json:"quantum_vulnerable"`
			Weak              int  `json:"weak"`
		} `json:"summary"`
	}
	if !m.read("/api/v1/reports/crypto-risk", &report, "the post-quantum risk report", authz.RiskRead) || report.Summary.Items == nil {
		return
	}
	m.result.Text = fmt.Sprintf("Risk report over all recorded keys: %d quantum-vulnerable, %d weak. Use these totals; the scan and inventory counts below cover one source and one page each.\n%s",
		report.Summary.QuantumVulnerable, report.Summary.Weak, m.result.Text)
}
