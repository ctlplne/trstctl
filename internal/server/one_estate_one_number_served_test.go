// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	agentdiscovery "trstctl.com/trstctl/internal/agent/discovery"
	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

// One small estate of known facts, read from every place that shows a number about it. A place
// that counts something else must say so in its field, or this test fails when the two drift.
//
// The estate is six web servers and five private key files. All six servers hold ECDSA keys; one
// certificate is expired, one ends in five days, and one is later exchanged by hand. The key files
// are RSA-2048, RSA-1024 (weak), ECDSA, Ed25519, and one that needs its passphrase.
func TestServedOneEstateOneNumber(t *testing.T) {
	const (
		servers, keyFiles = 6, 5
		certificates      = servers + 1 // the exchanged certificate keeps its record
		assets            = servers + keyFiles
		unknown           = 1
		weak              = 1
		vulnerable        = assets - unknown
	)
	signingKey, err := jose.GenerateRSASigningKey("one-estate")
	if err != nil {
		t.Fatal(err)
	}
	h := newDiscoveryRelayHarnessWithDeps(t, "one-estate", func(d *Deps) { d.AuditSigningKey = signingKey })
	tok := seedScopedToken(t, h.store, h.tenant, "*")

	call := func(method, path string, body any, want int, out any) {
		t.Helper()
		status, raw := secretsReq(t, h.servedHarness, method, path, tok, body)
		if status != want {
			t.Fatalf("%s %s: status %d body %s", method, path, status, raw)
		}
		if out != nil {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("%s %s: %v (%s)", method, path, err, raw)
			}
		}
	}
	command := func(out any, args ...string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if exit := cli.Run(t.Context(), args, cli.Env{Server: h.ts.URL, Token: tok, Tenant: h.tenant, HTTPClient: h.ts.Client()},
			strings.NewReader(""), &stdout, &stderr); exit != 0 {
			t.Fatalf("trstctl-cli %v: exit %d: %s", args, exit, stderr.String())
		}
		if err := json.Unmarshal(stdout.Bytes(), out); err != nil {
			t.Fatalf("trstctl-cli %v: %v (%s)", args, err, stdout.String())
		}
	}
	equal := func(where string, got, want int) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %d, want %d", where, got, want)
		}
	}

	// The web servers.
	now := time.Now()
	day := 24 * time.Hour
	var sites []*tlsprobe.ServingTestServer
	var targets []string
	for i, validity := range [servers][2]time.Time{
		{now.Add(-day), now.Add(90 * day)}, {now.Add(-day), now.Add(200 * day)}, {now.Add(-day), now.Add(3650 * day)},
		{now.Add(-90 * day), now.Add(-2 * day)}, {now.Add(-day), now.Add(5 * day)}, {now.Add(-day), now.Add(300 * day)},
	} {
		site, err := tlsprobe.NewServingTestServerWithValidity(validity[0], validity[1], "site"+string(rune('a'+i))+".estate.test")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(site.Close)
		sites = append(sites, site)
		targets = append(targets, site.Addr)
	}
	var source struct {
		ID string `json:"id"`
	}
	call(http.MethodPost, "/api/v1/discovery/sources", map[string]any{"name": "one-estate", "kind": "network",
		"config": map[string]any{"targets": targets, "allow_loopback": true, "segment": "one-estate"}}, http.StatusCreated, &source)
	scan := func() {
		t.Helper()
		// A busy machine can leave minutes between two scans; the relay is still there.
		if _, err := h.client.Heartbeat(t.Context(), &transport.HeartbeatRequest{AgentID: h.agent, Version: "one-estate", Status: "active"}); err != nil {
			t.Fatal(err)
		}
		call(http.MethodPost, "/api/v1/discovery/runs", map[string]any{"source_id": source.ID}, http.StatusCreated, nil)
		executeNextDiscoveryRelayJob(t, h)
	}
	scan()

	// The key files, as a host agent reports them. It rates every file 85, as older agents did.
	host := enrollAgentWithRoles(t, h.servedHarness, "one-estate-host", "agent.trstctl.local", []string{"host"})
	creds, err := host.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(h.channelAddr, creds)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	hostClient := transport.NewAgentClient(conn)
	registerInventoryAgent(t, hostClient)
	key := func(path, algorithm, fingerprint string, extra ...string) transport.InventoryFinding {
		meta := map[string]string{"material_class": "private-key", "key_format": "PKCS8", "key_algorithm": algorithm,
			"encrypted": "false", "key_bytes_present": "false"}
		for i := 0; i+1 < len(extra); i += 2 {
			meta[extra[i]] = extra[i+1]
		}
		return transport.InventoryFinding{Kind: "private_key", Ref: path, Provenance: agentdiscovery.SourcePrivateKey + ":" + path,
			Fingerprint: strings.Repeat(fingerprint, 32), RiskScore: 85, Metadata: meta}
	}
	const lockedPath, plainPath = "/srv/keys/locked.pem", "/srv/keys/app.pem"
	reported, err := hostClient.ReportInventory(t.Context(), &transport.InventoryRequest{SourceKind: agentdiscovery.SourcePrivateKey,
		Findings: []transport.InventoryFinding{
			key(plainPath, "RSA-2048", "a1"),
			key("/srv/keys/old.pem", "RSA-1024", "a2", "key_strength", "weak", "key_weak_reason", "RSA modulus is 1024 bits"),
			key("/srv/keys/api.pem", "ECDSA-P256", "a3"),
			key("/srv/keys/ci", "Ed25519", "a4"),
			key(lockedPath, "", "a5", "encrypted", "true"),
		}})
	if err != nil || reported.Recorded != keyFiles {
		t.Fatalf("key inventory: %+v, %v", reported, err)
	}

	// Somebody exchanges one certificate by hand, and the next scan sees it: the week's repair.
	if _, err := sites[0].Exchange(); err != nil {
		t.Fatal(err)
	}
	scan()

	// The inventory.
	var list struct {
		Items []struct {
			ID          string `json:"id"`
			Fingerprint string `json:"fingerprint"`
			Status      string `json:"lifecycle_status"`
		} `json:"items"`
	}
	call(http.MethodGet, "/api/v1/certificates", nil, http.StatusOK, &list)
	equal("certificate records", len(list.Items), certificates)
	var owner struct {
		ID string `json:"id"`
	}
	call(http.MethodPost, "/api/v1/owners", map[string]any{"kind": "team", "name": "estate-web"}, http.StatusCreated, &owner)
	for _, c := range list.Items {
		if c.Status == "active" {
			call(http.MethodPost, "/api/v1/ownership/assignments", map[string]any{"owner_id": owner.ID,
				"inventory_ids": []string{"certificate/" + c.ID}, "reason": "they run it"}, http.StatusOK, nil)
			break
		}
	}

	// The list of cryptography and the readiness page read one response; the command line too.
	type cryptography struct {
		Items []struct {
			Location string `json:"location"`
			Unknown  bool   `json:"unknown_algorithm"`
		} `json:"items"`
		Progress struct {
			Total          int `json:"total_assets"`
			Vulnerable     int `json:"quantum_vulnerable_assets"`
			NeedsAttention int `json:"needs_attention_assets"`
			Unknown        int `json:"unknown_algorithm_assets"`
		} `json:"migration_progress"`
	}
	var page, fromCLI cryptography
	call(http.MethodGet, "/api/v1/cbom/assets", nil, http.StatusOK, &page)
	command(&fromCLI, "cbom", "assets")
	for where, got := range map[string]cryptography{"list of cryptography": page, "trstctl-cli cbom assets": fromCLI} {
		equal(where+": rows", len(got.Items), assets)
		equal(where+": checked", got.Progress.Total, assets)
		equal(where+": quantum-vulnerable", got.Progress.Vulnerable, vulnerable)
		equal(where+": needs attention", got.Progress.NeedsAttention, vulnerable)
		equal(where+": unknown algorithm", got.Progress.Unknown, unknown)
	}

	// The cryptographic risk report.
	type risk struct {
		Summary struct {
			Items      int `json:"items"`
			Vulnerable int `json:"quantum_vulnerable"`
			Unknown    int `json:"unknown_algorithm"`
			Weak       int `json:"weak"`
		} `json:"summary"`
	}
	var riskPage, riskCLI risk
	call(http.MethodGet, "/api/v1/reports/crypto-risk", nil, http.StatusOK, &riskPage)
	command(&riskCLI, "reports", "crypto-risk")
	for where, got := range map[string]risk{"risk report": riskPage, "trstctl-cli reports crypto-risk": riskCLI} {
		equal(where+": keys", got.Summary.Items, assets)
		equal(where+": quantum-vulnerable", got.Summary.Vulnerable, vulnerable)
		equal(where+": unknown algorithm", got.Summary.Unknown, unknown)
		equal(where+": weak", got.Summary.Weak, weak)
	}

	// The CycloneDX export says which component is unknown.
	var export struct {
		BOM struct {
			Components []struct {
				Properties []struct{ Name, Value string } `json:"properties"`
			} `json:"components"`
		} `json:"bom"`
	}
	call(http.MethodGet, "/api/v1/cbom/export/cyclonedx", nil, http.StatusOK, &export)
	marked := 0
	for _, component := range export.BOM.Components {
		for _, p := range component.Properties {
			if p.Name == "trstctl:unknown_algorithm" && p.Value == "true" {
				marked++
			}
		}
	}
	equal("CycloneDX components with an unknown algorithm", marked, unknown)

	// The assurance report names the repair, and counts the same assets.
	type assurance struct {
		Inventory struct {
			Active  int `json:"active_certificates"`
			Owned   int `json:"owned_certificates"`
			Assets  int `json:"crypto_assets"`
			Unknown int `json:"crypto_assets_unknown_algorithm"`
		} `json:"inventory"`
		Credentials struct {
			Expired      int `json:"expired_active"`
			Replaced     int `json:"replaced"`
			Replacements []struct {
				Site, From, To string
				At             time.Time
			} `json:"replacements"`
		} `json:"credentials"`
		HTML string `json:"html"`
	}
	var assured, assuredCLI assurance
	call(http.MethodGet, "/api/v1/reports/assurance", nil, http.StatusOK, &assured)
	command(&assuredCLI, "reports", "assurance")
	for where, got := range map[string]assurance{"assurance report": assured, "trstctl-cli reports assurance": assuredCLI} {
		equal(where+": active certificates", got.Inventory.Active, servers)
		equal(where+": owned", got.Inventory.Owned, 1)
		equal(where+": cryptographic assets", got.Inventory.Assets, assets)
		equal(where+": unknown algorithm", got.Inventory.Unknown, unknown)
		equal(where+": expired", got.Credentials.Expired, 1)
		equal(where+": replaced", got.Credentials.Replaced, 1)
		if r := got.Credentials.Replacements; len(r) != 1 || r[0].Site != sites[0].Addr || r[0].From == "" || r[0].To == "" || r[0].At.IsZero() {
			t.Errorf("%s does not name the repair at %s: %+v", where, sites[0].Addr, r)
		}
	}
	if !strings.Contains(assured.HTML, sites[0].Addr) {
		t.Error("the printed assurance report does not name the repaired site")
	}
	var compliance struct {
		Summary struct {
			Assets  int `json:"crypto_assets"`
			Unknown int `json:"crypto_assets_unknown_algorithm"`
		} `json:"summary"`
	}
	call(http.MethodGet, "/api/v1/compliance/inventory-report", nil, http.StatusOK, &compliance)
	equal("compliance inventory report: cryptographic assets", compliance.Summary.Assets, assets)
	equal("compliance inventory report: unknown algorithm", compliance.Summary.Unknown, unknown)

	// What to fix first, and the list of certificate risk scores.
	var contextual struct {
		Summary struct {
			Total        int `json:"total_analyzed"`
			Certificates int `json:"certificates_analyzed"`
		} `json:"summary"`
		Urgent struct {
			Unique int `json:"unique_analyzed"`
		} `json:"urgent_summary"`
		Priorities []struct {
			Subject string   `json:"subject"`
			Base    float64  `json:"base_score"`
			Score   float64  `json:"contextual_score"`
			Reason  string   `json:"reason"`
			Places  []string `json:"places"`
		} `json:"priorities"`
	}
	call(http.MethodGet, "/api/v1/risk/contextual-priorities", nil, http.StatusOK, &contextual)
	var scores struct {
		Total int `json:"total"`
	}
	command(&scores, "risk", "credentials")
	equal("trstctl-cli risk credentials: certificates", scores.Total, servers)
	equal("what to fix first: certificates analyzed", contextual.Summary.Certificates, scores.Total)
	equal("what to fix first: items analyzed", contextual.Summary.Total, servers+keyFiles)
	equal("risk page: unique items analyzed", contextual.Urgent.Unique, contextual.Summary.Total)

	// A key file that needs its passphrase ranks below a plain one, and says why.
	var plainScore, lockedScore, plainBase, lockedBase float64
	lockedReason := ""
	for _, p := range contextual.Priorities {
		switch {
		case strings.HasSuffix(p.Subject, lockedPath):
			lockedScore, lockedBase, lockedReason = p.Score, p.Base, p.Reason
		case strings.HasSuffix(p.Subject, plainPath):
			plainScore, plainBase = p.Score, p.Base
		}
	}
	if lockedScore >= plainScore || lockedBase >= plainBase || !strings.Contains(lockedReason, "needs its passphrase") {
		t.Errorf("encrypted key = %v/%v %q, plain key = %v/%v", lockedScore, lockedBase, lockedReason, plainScore, plainBase)
	}
	var findings struct {
		Items []struct {
			Ref      string         `json:"ref"`
			Risk     int            `json:"risk_score"`
			Metadata map[string]any `json:"metadata"`
		} `json:"items"`
	}
	call(http.MethodGet, "/api/v1/discovery/findings?limit=100", nil, http.StatusOK, &findings)
	for _, f := range findings.Items {
		if f.Ref == lockedPath && (f.Risk >= 85 || f.Metadata["risk_reason"] != "needs its passphrase") {
			t.Errorf("encrypted key finding = risk %d, reason %q", f.Risk, f.Metadata["risk_reason"])
		}
	}

	// The ownership list has one record per certificate, and the health view counts the same ones.
	var attribution struct {
		Items []struct {
			Kind        string `json:"kind"`
			Fingerprint string `json:"fingerprint"`
		} `json:"items"`
	}
	command(&attribution, "owners", "attribution")
	records := map[string]int{}
	for _, item := range attribution.Items {
		for _, c := range list.Items {
			if strings.EqualFold(item.Fingerprint, c.Fingerprint) {
				records[c.Fingerprint]++
			}
		}
	}
	equal("ownership list: certificates listed", len(records), certificates)
	for fingerprint, n := range records {
		equal("ownership list: records of "+fingerprint, n, 1)
	}
	var health struct {
		Summary struct {
			Total   int `json:"total"`
			Active  int `json:"active"`
			Expired int `json:"expired"`
		} `json:"summary"`
		WithoutOwner int `json:"without_owner"`
	}
	command(&health, "certificates", "health")
	equal("certificate health: records", health.Summary.Total, certificates)
	equal("certificate health: active", health.Summary.Active, servers)
	equal("certificate health: expired", health.Summary.Expired, 1)
	equal("certificate health: without owner", health.WithoutOwner, assured.Inventory.Active-assured.Inventory.Owned)
}

// A scan's report is recorded to its end although the agent stops waiting for the answer, so the
// run does not stay "running" beside its own findings until the job is offered again.
func TestServedScanReportOutlivesTheAgentsWait(t *testing.T) {
	h := newDiscoveryRelayHarness(t, "slow-report")
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write")
	var targets []string
	for range 8 {
		site, err := tlsprobe.NewServingTestServer("slow.estate.test")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(site.Close)
		targets = append(targets, site.Addr)
	}
	status, raw := secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/sources", tok, map[string]any{"name": "slow-report", "kind": "network",
		"config": map[string]any{"targets": targets, "allow_loopback": true, "segment": "slow-report"}})
	var source, run struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal(raw, &source) != nil {
		t.Fatalf("create source: %d %s", status, raw)
	}
	status, raw = secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/discovery/runs", tok, map[string]any{"source_id": source.ID})
	if status != http.StatusCreated || json.Unmarshal(raw, &run) != nil {
		t.Fatalf("start run: %d %s", status, raw)
	}
	claimed, err := h.client.ClaimJobs(t.Context(), &transport.ClaimJobsRequest{Kinds: []string{"discovery.run"}, Limit: 1})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claim: %v", err)
	}
	job := claimed.Jobs[0]
	detail := sweptDetail(t, job.Payload)

	waiting, giveUp := context.WithCancel(t.Context())
	defer giveUp()
	answered := make(chan error, 1)
	request := h.report(t, job.JobID, job.Attempt, transport.JobOutcomeExecuted, detail, "sha256:slow-report")
	go func() {
		_, err := h.client.ReportJobResult(waiting, request)
		answered <- err
	}()
	// The agent gives up as soon as the first finding is written.
	deadline := time.Now().Add(time.Minute)
	for {
		findings, err := h.store.ListDiscoveryFindingsPage(t.Context(), h.tenant, run.ID, "00000000-0000-0000-0000-000000000000", 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no finding was written")
		}
		time.Sleep(5 * time.Millisecond)
	}
	giveUp()
	deadline = time.Now().Add(5 * time.Minute)
	if err := <-answered; err == nil {
		t.Fatal("the report was answered before the agent gave up; the test proves nothing")
	}
	for {
		got, err := h.store.GetDiscoveryRun(t.Context(), h.tenant, run.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status == "succeeded" && got.Discovered == len(targets) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("run stayed %q with %d findings", got.Status, got.Discovered)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// sweptDetail runs the claimed sweep and returns the report an agent would send.
func sweptDetail(t *testing.T, payload []byte) string {
	t.Helper()
	var intent relay.DiscoveryScanIntent
	if err := json.Unmarshal(payload, &intent); err != nil {
		t.Fatal(err)
	}
	report, err := relay.Sweep(t.Context(), intent)
	if err != nil {
		t.Fatal(err)
	}
	detail, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	return string(detail)
}
