// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

type servedIncidentRecord struct {
	ID         string `json:"id"`
	State      string `json:"state"`
	Source     string `json:"source"`
	Reason     string `json:"reason"`
	DeclaredBy string `json:"declared_by"`
	Covers     []struct {
		Kind, Ref, Name string
	} `json:"covers"`
	Remaining []struct {
		Task  string `json:"task"`
		Count int    `json:"count"`
	} `json:"remaining"`
	CloseNote string `json:"close_note"`
	LeftOpen  []struct {
		Task  string `json:"task"`
		Count int    `json:"count"`
	} `json:"left_open"`
}

func (r servedIncidentRecord) tasks() string {
	var out []string
	for _, task := range r.Remaining {
		out = append(out, task.Task)
	}
	return strings.Join(out, ",")
}

// trackIncidents does what the sweep of every minute does first.
func trackIncidents(t *testing.T, h *servedHarness) {
	t.Helper()
	if err := h.srv.startIncidentTracking(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func servedIncidentRecords(t *testing.T, h *servedHarness, token, query string) []servedIncidentRecord {
	t.Helper()
	code, body := secretsReq(t, h, http.MethodGet, "/api/v1/incidents/records"+query, token, nil)
	var list struct {
		Items []servedIncidentRecord `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil || code != http.StatusOK {
		t.Fatalf("list incidents = %d %s, %v", code, body, err)
	}
	return list.Items
}

// A revocation for compromise opens one incident that says what is still to do, and it stays
// open until a person closes it with a note.
func TestServedRevocationForCompromiseOpensOneIncident(t *testing.T) {
	host := newHealingHost(t, "incident-record.test", "720h", nil)
	trackIncidents(t, host.servedHarness)
	fingerprint := host.issueFirst()
	token := seedScopedToken(t, host.store, host.tenant, "incidents:read", "incidents:write")
	if got := servedIncidentRecords(t, host.servedHarness, token, ""); len(got) != 0 {
		t.Fatalf("incidents before anything happened: %+v", got)
	}
	host.revokeServed("superseded")
	if got := servedIncidentRecords(t, host.servedHarness, token, ""); len(got) != 0 {
		t.Fatalf("an ordinary revocation opened an incident: %+v", got)
	}
	host.startRenewal("replace")
	host.pass("replace")
	replaced := host.served()
	if replaced == fingerprint {
		t.Fatal("the certificate was not replaced")
	}
	host.revokeServed("keyCompromise")
	if err := host.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	open := servedIncidentRecords(t, host.servedHarness, token, "?state=open")
	if len(open) != 1 || open[0].Source != "revocation" || open[0].Reason != "keyCompromise" || open[0].DeclaredBy == "" ||
		len(open[0].Covers) != 1 || open[0].Covers[0].Ref != replaced || !strings.Contains(open[0].Covers[0].Name, "incident-record.test") {
		t.Fatalf("open incident: %+v", open)
	}
	// The host still holds the key, and no signed report covers the incident.
	if tasks := open[0].tasks(); !strings.Contains(tasks, "host_credentials") || !strings.HasSuffix(tasks, "report") || strings.Contains(tasks, "revocation_lists") {
		t.Fatalf("still to do: %q", tasks)
	}

	code, body := secretsReq(t, host.servedHarness, http.MethodPost, "/api/v1/incidents/records/"+open[0].ID+"/close", token, map[string]any{"note": " "})
	if code != http.StatusBadRequest {
		t.Fatalf("closing without a note = %d %s", code, body)
	}
	code, body = secretsReq(t, host.servedHarness, http.MethodPost, "/api/v1/incidents/records/"+open[0].ID+"/close", token, map[string]any{"note": "key rotated by hand"})
	var closed servedIncidentRecord
	if err := json.Unmarshal(body, &closed); err != nil || code != http.StatusOK || closed.State != "closed" || closed.CloseNote != "key rotated by hand" ||
		len(closed.LeftOpen) != len(open[0].Remaining) || len(closed.Remaining) != 0 {
		t.Fatalf("close = %d %s, %v", code, body, err)
	}
	if got := servedIncidentRecords(t, host.servedHarness, token, "?state=open"); len(got) != 0 {
		t.Fatalf("still open after closing: %+v", got)
	}
	if code, body = secretsReq(t, host.servedHarness, http.MethodPost, "/api/v1/incidents/records/"+open[0].ID+"/close", token, map[string]any{"note": "again"}); code != http.StatusConflict {
		t.Fatalf("closing twice = %d %s", code, body)
	}

	code, body = secretsReq(t, host.servedHarness, http.MethodPost, "/api/v1/incidents/records", token, map[string]any{"title": "A laptop with keys was stolen"})
	var manual servedIncidentRecord
	if err := json.Unmarshal(body, &manual); err != nil || code != http.StatusCreated || manual.State != "open" || manual.Source != "manual" {
		t.Fatalf("open by hand = %d %s, %v", code, body, err)
	}
	// Closed and open incidents come back the same from the event history.
	before := servedIncidentRecords(t, host.servedHarness, token, "")
	if err := host.srv.proj.Rebuild(t.Context(), host.servedHarness.log); err != nil {
		t.Fatal(err)
	}
	after := servedIncidentRecords(t, host.servedHarness, token, "")
	want, _ := json.Marshal(before)
	got, _ := json.Marshal(after)
	if len(after) != 2 || string(want) != string(got) {
		t.Fatalf("after a rebuild: %s, want %s", got, want)
	}
}

// An agent's certificate and an SSH certificate given up as compromised go to the team's
// channels, once, and into the incident, like any other key.
func TestServedCompromisedAgentAndSSHKeysAreToldAndKeptInTheIncident(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	token := seedScopedToken(t, h.store, h.tenant, "incidents:read", "incidents:write")
	trackIncidents(t, h)
	agent := "31000000-0000-4000-8000-000000000001"
	if _, err := h.srv.orch.RevokeAgentCertificate(ctx, h.tenant, agent, "web-7", "0a1b", strings.Repeat("a", 64), "keyCompromise", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	event, err := h.log.Append(ctx, events.Event{ID: "ssh-revoked-1", Type: projections.EventSSHCertificateRevoked, TenantID: h.tenant,
		Data: []byte(`{"serial":42,"reason":"Key compromise"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.srv.proj.Apply(ctx, event); err != nil {
		t.Fatal(err)
	}
	open := servedIncidentRecords(t, h, token, "?state=open")
	if len(open) != 1 || len(open[0].Covers) != 2 || open[0].Covers[0].Kind != "agent_certificate" || open[0].Covers[0].Ref != "a1b" ||
		open[0].Covers[1].Kind != "ssh_certificate" || open[0].Covers[1].Ref != "42" {
		t.Fatalf("incident: %+v", open)
	}
	for range 2 {
		if _, err := h.srv.runKeyCompromiseNoticesAt(ctx, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	var details []string
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT convert_from(payload, 'UTF8')::jsonb ->> 'detail' FROM outbox
			 WHERE tenant_id = $1 AND idempotency_key LIKE 'compromise-act:%' ORDER BY 1`, h.tenant)
		if err != nil {
			return err
		}
		details, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(details) != 2 || !strings.Contains(details[0], "SSH certificate serial 42 was given up") || !strings.Contains(details[1], "agent certificate web-7 was given up") {
		t.Fatalf("told the team: %q", details)
	}
}

// The incident evidence names compromises, how long each checked site presented the
// certificate, and what was decided, and the customer report carries the same without names.
func TestServedIncidentEvidenceAndCustomerReportNameExposureAndDecisions(t *testing.T) {
	host := newHealingHost(t, "incident-evidence.test", "720h", nil)
	replaced := host.issueFirst()
	token := seedScopedToken(t, host.store, host.tenant, "audit:read", "incidents:read", "incidents:write")
	host.pass("seen before")
	host.revokeServed("keyCompromise")
	host.startRenewal("replace")
	host.pass("replace")
	event, err := host.servedHarness.log.Append(t.Context(), events.Event{ID: "ssh-revoked-evidence", Type: projections.EventSSHCertificateRevoked,
		TenantID: host.tenant, Actor: &events.Actor{Subject: "pat@clock.example"}, Data: []byte(`{"serial":7,"reason":"keyCompromise"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := host.srv.proj.Apply(t.Context(), event); err != nil {
		t.Fatal(err)
	}
	code, body := secretsReq(t, host.servedHarness, http.MethodGet, "/api/v1/reports/evidence/incident_response_evidence", token, nil)
	var report api.EvidenceReport
	if err := json.Unmarshal(body, &report); err != nil || code != http.StatusOK {
		t.Fatalf("evidence = %d %s, %v", code, body, err)
	}
	if len(report.Compromises) != 2 || report.Compromises[0].DecidedBy == "" {
		t.Fatalf("compromises: %+v", report.Compromises)
	}
	if len(report.Exposure) == 0 || report.Exposure[0].Fingerprint != replaced || report.Exposure[0].StoppedAt == nil {
		t.Fatalf("exposure: %+v", report.Exposure)
	}
	var ssh bool
	for _, decision := range report.Decisions {
		ssh = ssh || (decision.Event == "ssh.cert.revoked" && decision.DecidedBy == "pat@clock.example" && !decision.At.IsZero())
	}
	if !ssh {
		t.Fatalf("decisions: %+v", report.Decisions)
	}
	code, body = secretsReq(t, host.servedHarness, http.MethodGet, "/api/v1/reports/assurance", token, nil)
	var customer struct {
		Incidents struct {
			Exposure []struct{ Address string }
			Actions  []struct{ Action string }
		}
		HTML string `json:"html"`
	}
	if err := json.Unmarshal(body, &customer); err != nil || code != http.StatusOK {
		t.Fatalf("customer report = %d %s, %v", code, body, err)
	}
	if len(customer.Incidents.Exposure) == 0 || len(customer.Incidents.Actions) == 0 || strings.Contains(string(body), "pat@clock.example") ||
		!strings.Contains(customer.HTML, "Sites that presented a compromised certificate") || !strings.Contains(customer.HTML, "An SSH certificate was revoked") {
		t.Fatalf("customer report incidents: %+v", customer.Incidents)
	}
}

// Before a CA's key goes, its last revocation list is signed to last as long as its last
// certificate, and a later revocation does not shorten it. Revoking a compromised CA opens an
// incident and tells the team.
func TestServedCALastRevocationListAndCompromisedAuthority(t *testing.T) {
	ctx := t.Context()
	h := newOperatingServedHarness(t, config.Protocols{})
	trackIncidents(t, h)
	operator := seedServedAPIToken(t, ctx, h.store, h.tenant, "last-operator", []string{"issuers:write", "issuers:read", "certs:issue", "incidents:read"})
	approver := seedServedAPIToken(t, ctx, h.store, h.tenant, "last-approver", []string{"issuers:write", "issuers:read"})
	spec := map[string]any{"common_name": "last list root", "max_path_len": 0, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"last.example.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	ceremony := createCACeremony(t, h, operator, "create_root", "", spec, 1, "last-root-ceremony")
	approveCACeremony(t, h, approver, ceremony.ID, 1, "last-root-approval")
	root := createRootCA(t, h, operator, ceremony.ID, spec, "last-root-create")
	lastList := "/api/v1/ca/authorities/" + root.ID + "/last-crl"
	if code, body := secretsReq(t, h, http.MethodPost, lastList, operator, nil); code != http.StatusConflict {
		t.Fatalf("last list of a CA with nothing to cover = %d %s", code, body)
	}
	// A certificate that outlasts an ordinary list, so that the last list has to as well.
	code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/issue", operator, "last-leaf", map[string]any{
		"csr_pem":     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: hierarchyLeafCSR(t, "one.last.example.test")})),
		"ttl_seconds": int64((60 * 24 * time.Hour).Seconds())})
	if code != http.StatusCreated {
		t.Fatalf("issue = %d %s", code, body)
	}
	code, body = secretsReq(t, h, http.MethodPost, lastList, operator, nil)
	var published struct {
		NextUpdate time.Time `json:"next_update"`
	}
	if err := json.Unmarshal(body, &published); err != nil || code != http.StatusOK || time.Until(published.NextUpdate) < 59*24*time.Hour {
		t.Fatalf("publish last list = %d %s, %v", code, body, err)
	}
	// An ordinary publication afterwards keeps the horizon.
	service, err := h.srv.managedCARevocationService(ctx, h.tenant, root.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.generateCRL(ctx, h.tenant); err != nil {
		t.Fatal(err)
	}
	list, found, err := h.store.LatestCRL(ctx, h.tenant, root.ID)
	if err != nil || !found || !list.NextUpdate.Equal(published.NextUpdate) {
		t.Fatalf("the list after another publication lasts until %v, want %v (%v)", list.NextUpdate, published.NextUpdate, err)
	}

	revoke := startCARevokeCeremony(t, h, operator, root.ID, "ca_compromise", "last-revoke-ceremony")
	approveCACeremony(t, h, approver, revoke.ID, 1, "last-revoke-approval")
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/revoke", operator, "last-revoke", map[string]any{
		"ceremony_id": revoke.ID, "reason": "ca_compromise"}); code != http.StatusOK {
		t.Fatalf("revoke = %d %s", code, body)
	}
	open := servedIncidentRecords(t, h, operator, "?state=open")
	if len(open) != 1 || open[0].Reason != "cACompromise" || len(open[0].Covers) != 1 || open[0].Covers[0].Name != "last list root" {
		t.Fatalf("incident of the CA: %+v", open)
	}
	acts, err := h.store.CompromiseActs(ctx, h.tenant, time.Now().Add(-time.Hour))
	if err != nil || len(acts) != 1 || acts[0].AuthorityID != root.ID {
		t.Fatalf("acts the team is told of: %+v, %v", acts, err)
	}
}

// "Who trusts this CA" takes the authority's ID, and a host whose anchor was removed is
// listed as removed and no longer counted.
func TestServedTrustStoresByAuthorityIDAfterAnAnchorWasRemoved(t *testing.T) {
	ctx := t.Context()
	h := newOperatingServedHarness(t, config.Protocols{})
	operator := seedServedAPIToken(t, ctx, h.store, h.tenant, "trust-operator", []string{"issuers:write", "issuers:read", "certs:read", "graph:read", "incidents:read"})
	approver := seedServedAPIToken(t, ctx, h.store, h.tenant, "trust-approver", []string{"issuers:write", "issuers:read"})
	spec := map[string]any{"common_name": "trusted root", "max_path_len": 0, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"trust.example.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	ceremony := createCACeremony(t, h, operator, "create_root", "", spec, 1, "trust-root-ceremony")
	approveCACeremony(t, h, approver, ceremony.ID, 1, "trust-root-approval")
	root := createRootCA(t, h, operator, ceremony.ID, spec, "trust-root-create")
	authority, err := h.store.GetCAAuthority(ctx, h.tenant, root.ID)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect([]byte(authority.CertificatePEM))
	if err != nil {
		t.Fatal(err)
	}
	source := "35000000-0000-4000-8000-000000000001"
	record := func(eventType string, payload any) {
		t.Helper()
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		event, err := h.log.Append(ctx, events.Event{Type: eventType, TenantID: h.tenant, Data: data})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.srv.proj.Apply(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	record(projections.EventDiscoverySourceUpserted, projections.DiscoverySourceUpserted{ID: source, Kind: "network", Name: "trust scan", Config: json.RawMessage(`{}`)})
	scan := func(run string, present bool) {
		t.Helper()
		record(projections.EventDiscoveryRunQueued, projections.DiscoveryRunQueued{ID: run, SourceID: source, RequestedBy: "test"})
		if present {
			record(projections.EventDiscoveryFindingRecorded, projections.DiscoveryFindingRecorded{ID: "35000000-0000-4000-8000-0000000000f1",
				RunID: run, SourceID: source, Kind: "trust-store", Ref: "/etc/ssl/certs/root.pem", Provenance: "agent:web-1:/etc/ssl/certs/root.pem",
				Fingerprint: info.SHA256Fingerprint, Metadata: json.RawMessage(`{"agent_id":"35000000-0000-4000-8000-0000000000a1","host":"web-1"}`)})
		}
		record(projections.EventDiscoveryRunCompleted, projections.DiscoveryRunCompleted{ID: run, Status: "succeeded", Targets: 1})
	}
	type answer struct {
		HostCount int `json:"host_count"`
		Anchors   []struct{ Host string }
		Removed   []struct{ Host string } `json:"removed_anchors"`
	}
	ask := func() answer {
		t.Helper()
		code, body := secretsReq(t, h, http.MethodGet, "/api/v1/graph/trust-stores/"+root.ID, operator, nil)
		var out answer
		if err := json.Unmarshal(body, &out); err != nil || code != http.StatusOK {
			t.Fatalf("trust stores = %d %s, %v", code, body, err)
		}
		return out
	}
	scan("35000000-0000-4000-8000-000000000011", true)
	if got := ask(); got.HostCount != 1 || len(got.Anchors) != 1 || got.Anchors[0].Host != "web-1" || len(got.Removed) != 0 {
		t.Fatalf("after the first scan: %+v", got)
	}
	scan("35000000-0000-4000-8000-000000000012", false)
	if got := ask(); got.HostCount != 0 || len(got.Anchors) != 0 || len(got.Removed) != 1 {
		t.Fatalf("after the anchor was removed: %+v", got)
	}
}
