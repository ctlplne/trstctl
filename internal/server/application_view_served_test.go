// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/ca/digicert"
	"trstctl.com/trstctl/internal/ca/digicert/digicertfake"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/acm"
	"trstctl.com/trstctl/internal/connector/acm/acmtest"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// A244 Done-when: an unfamiliar operator imports a certificate, assigns an
// owner, selects an external CA, deploys and renews twice without losing the
// CA selection; the application view shows the exact issuer, where the
// certificate goes and what was seen, and the inventory distinguishes issued
// from delivered or served (revoked and retired are proven beside it).
func TestServedApplicationViewKeepsTheExternalCAThroughTwoRenewalsA244(t *testing.T) {
	const (
		awsAccessKey = "AKIDA244"
		awsSecretKey = "A244SecretKeyForSigV4Only" // #nosec G101 -- fabricated test-only credential (CWE-798)
		acmARN       = "arn:aws:acm:us-east-1:123456789012:certificate/a244"
		hostname     = "a244-app.served.test"
	)
	provider := acmtest.New(awsAccessKey, awsSecretKey)
	t.Cleanup(provider.Close)
	registry := connector.NewRegistry(func(string) connector.Ops { return connector.NewHTTPOps(provider.Client()) })
	registry.Register(acm.New("us-east-1", acm.Credentials{AccessKeyID: awsAccessKey, SecretAccessKey: []byte(awsSecretKey)},
		acm.WithEndpoint(provider.URL())))
	dc, err := digicertfake.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dc.Close)
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) {
		d.AIRateMax = 40
		d.LifecycleRenewBefore = 31 * 24 * time.Hour
		d.ConnectorRegistry = registry
		d.ExternalCAs = []ExternalCA{{
			ID: "a244-digicert", Type: "digicert", Name: "Corporate DigiCert (A244)",
			CA: digicert.New("a244-digicert", dc.URL(), []byte(dc.APIKey()), digicert.WithHTTPClient(&http.Client{Timeout: 5 * time.Second})),
		}}
	})
	tok := seedScopedToken(t, h.store, h.tenant, "owners:read", "owners:write", "identities:read", "identities:write",
		"issuers:read", "profiles:read", "certs:read", "certs:write", "certs:issue", "certs:revoke", "connectors:read", "connectors:write", "lifecycle:read", "secrets:read")
	post := func(path, key string, body any) map[string]any {
		t.Helper()
		status, raw := secretsReqKey(t, h, http.MethodPost, path, tok, key, body)
		if status != http.StatusCreated && status != http.StatusOK {
			t.Fatalf("POST %s: %d %s", path, status, raw)
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		return out
	}

	// The operator finds the certificate the application serves today.
	imported := post("/api/v1/certificates", "a244-import", map[string]any{"pem": servedCloudCertPEM(t, hostname), "source": "import"})
	owner := post("/api/v1/owners", "a244-owner", map[string]any{"kind": "workload", "name": "a244-orders-app"})
	target := post("/api/v1/connectors/targets", "a244-target", map[string]any{
		"name": acmARN, "connector": "aws-acm", "enabled": true,
		"config": map[string]any{"region": "us-east-1", "access_key_id": awsAccessKey, "secret_access_key_ref": "secret://connectors/aws-acm/a244"},
	})
	request := map[string]any{
		"owner_id": owner["id"], "identity_name": hostname, "target_id": target["id"],
		"issuer": map[string]any{"source": "external", "id": "a244-digicert"}, "reason": "A244 application journey",
	}
	preview := post("/api/v1/lifecycle/endpoint-bindings/preview", "", request)
	request["preview_fingerprint"] = preview["request_fingerprint"]
	binding := post("/api/v1/lifecycle/endpoint-bindings", "a244-bind", request)
	identityID := binding["identity"].(map[string]any)["id"].(string)

	view := func(stage string) map[string]any {
		t.Helper()
		status, raw := secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+identityID+"/application", tok, nil)
		if status != http.StatusOK {
			t.Fatalf("%s: application view %d %s", stage, status, raw)
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		issuer := out["issuer"].(map[string]any)
		if issuer["source"] != "external" || issuer["id"] != "a244-digicert" {
			t.Fatalf("%s: the CA selection was lost: %v", stage, issuer)
		}
		if out["destination"].(map[string]any)["connector"] != "aws-acm" || out["owner"].(map[string]any)["name"] != "a244-orders-app" {
			t.Fatalf("%s: destination/owner = %v / %v", stage, out["destination"], out["owner"])
		}
		rows := readApplicationMCP(t, h, tok, identityID)
		info := rows[0].Attributes
		if len(rows) != 1 || info["issuer_source"] != "external" || info["issuer_id"] != "a244-digicert" || info["owner_id"] != owner["id"] || info["target_id"] != target["id"] || info["inventory_state"] != out["inventory_state"] {
			t.Fatalf("%s: the MCP view lost the selected issuer, owner, target or state", stage)
		}
		leaf, _ := out["certificate"].(map[string]any)
		if leaf != nil && (info["certificate_id"] != leaf["id"] || info["fingerprint"] != leaf["fingerprint"]) || leaf == nil && info["certificate_id"] != "" {
			t.Fatalf("%s: MCP certificate mismatch", stage)
		}
		served, _ := out["served"].(map[string]any)
		if served != nil && (info["observed_from"] != served["vantage"] || info["observed_fingerprint"] != served["fingerprint"]) || served == nil && info["observed_fingerprint"] != "" {
			t.Fatalf("%s: MCP observation mismatch", stage)
		}
		t.Logf("MCP retained the external issuer, target and inventory state %s", stage)
		return out
	}
	before := view("before issuance")
	if before["inventory_state"] != "issuing" || before["certificate"] != nil {
		t.Fatalf("before signing, want issuing without a certificate, got %v (certificate present %t)", before["inventory_state"], before["certificate"] != nil)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("drain issue and deploy: %v", err)
	}
	serials := map[string]bool{}
	savedCertificates := map[string]string{}
	// ACM takes the certificate but reads nothing back, so each deploy reads
	// delivered until something sees an endpoint present the certificate.
	check := func(stage string) {
		t.Helper()
		v := view(stage)
		cert := v["certificate"].(map[string]any)
		issuer := v["issuer"].(map[string]any)
		if !strings.Contains(strings.ToLower(issuer["certificate_issuer"].(string)), "digicert") {
			t.Fatalf("%s: the exact issuer is %v", stage, issuer["certificate_issuer"])
		}
		if state := v["inventory_state"]; state != "delivered" || v["served"] != nil {
			t.Fatalf("%s: the inventory reads %v (served evidence %v) after the deploy", stage, state, v["served"])
		}
		dest := v["destination"].(map[string]any)
		if dest["last_delivery_fingerprint"] != cert["fingerprint"] {
			t.Fatalf("%s: the delivery is not of the active certificate: %v vs %v", stage, dest["last_delivery_fingerprint"], cert["fingerprint"])
		}
		if serials[cert["serial"].(string)] {
			t.Fatalf("%s: the serial did not change", stage)
		}
		serials[cert["serial"].(string)] = true
		savedCertificates[cert["id"].(string)] = cert["serial"].(string)
		if len(v["actions"].([]any)) != 3 || v["renewal"].(map[string]any)["next_action"] == "" {
			t.Fatalf("%s: actions/renewal = %v / %v", stage, v["actions"], v["renewal"])
		}
	}
	check("after the first deploy")

	// A relay agent sees the endpoint present the active certificate: the
	// inventory moves to served, with the vantage that saw it.
	active, err := h.store.ListActiveIssuedCertificatesForIdentity(t.Context(), h.tenant, owner["id"].(string), hostname)
	if err != nil || len(active) != 1 || active[0].NotBefore == nil || active[0].NotAfter == nil {
		t.Fatalf("active certificate = %+v %v", active, err)
	}
	observed := transport.ProbeTranscript{Address: "127.0.0.1:443", ServerName: hostname, Vantage: transport.VantageRelay, Reached: true,
		ExpectedFingerprint: active[0].Fingerprint, ObservedFingerprint: active[0].Fingerprint,
		NotBeforeUnix: active[0].NotBefore.Unix(), NotAfterUnix: active[0].NotAfter.Unix(), ObservedAtUnix: time.Now().Unix()}
	// A second listener can serve the same certificate. Only the destination
	// this identity delivered to can satisfy its independent readback.
	neighbor := post("/api/v1/connectors/targets", "a244-neighbor", map[string]any{
		"name": "arn:aws:acm:us-east-1:123456789012:certificate/a244-neighbor", "connector": "aws-acm", "enabled": true,
		"config": map[string]any{"region": "us-east-1", "access_key_id": awsAccessKey, "secret_access_key_ref": "secret://connectors/aws-acm/a244"},
	})
	if err := h.srv.appendEndpointVerification(t.Context(), h.tenant, "a244-relay", neighbor["id"].(string), observed, ""); err != nil {
		t.Fatal(err)
	}
	if other := view("after the other listener served the certificate"); other["inventory_state"] != "delivered" || other["served"] != nil {
		t.Fatalf("another destination supplied this application's readback: state=%v served=%v", other["inventory_state"], other["served"])
	}
	if err := h.srv.appendEndpointVerification(t.Context(), h.tenant, "a244-relay", target["id"].(string), observed, ""); err != nil {
		t.Fatalf("record the relay observation: %v", err)
	}
	seen := view("after a relay saw it")
	// The value-free review plan names what the next renewal acts on: the CA,
	// the destination and the vantage that saw it last.
	// (Each step also carries its transition preview, A244-L2: the renewal
	// of the deployed certificate is previewed now and would go ahead.)
	steps := []map[string]any{}
	for _, step := range seen["review_plan"].([]any) {
		s := step.(map[string]any)
		steps = append(steps, map[string]any{"action": s["action"], "subject": s["subject"]})
	}
	plan, _ := json.Marshal(steps)
	if want := `[{"action":"issue","subject":"external:a244-digicert"},{"action":"deploy","subject":"` + acmARN + ` (aws-acm)"},{"action":"verify","subject":"relay"}]`; string(plan) != want {
		t.Fatalf("review plan = %s, want %s", plan, want)
	}
	if p, _ := seen["review_plan"].([]any)[0].(map[string]any)["preview"].(map[string]any); p["state"] != "previewed" ||
		p["from"] != "deployed" || p["to"] != "renewing" || p["ready"] != true {
		t.Fatalf("the deployed certificate's issue step previews %v, want the renewal previewed and ready", p)
	}
	if served, _ := seen["served"].(map[string]any); seen["inventory_state"] != "served" || served == nil || served["vantage"] != "relay" ||
		served["matches_current"] != true || served["fingerprint"] != active[0].Fingerprint {
		t.Fatalf("after a relay saw the certificate the view reads %v / %v", seen["inventory_state"], seen["served"])
	}

	// A working relay cannot vouch for a different vantage. A subsequent
	// local check served the wrong leaf. The list, GET and application
	// must agree, even when another vantage still has a clean result.
	mismatch := observed
	mismatch.Vantage = transport.VantageLocal
	mismatch.ObservedFingerprint = strings.Repeat("a", 64)
	mismatch.Mismatch = certinfo.MismatchFingerprint
	probe := func(tr transport.ProbeTranscript) {
		t.Helper()
		if err := h.srv.appendEndpointVerification(t.Context(), h.tenant, "a244-host", target["id"].(string), tr, ""); err != nil {
			t.Fatal(err)
		}
	}
	assertInventory := func(want string) {
		t.Helper()
		detail := view("after endpoint check")
		if detail["inventory_state"] != want || detail["identity"].(map[string]any)["inventory_state"] != want || (want == "verify_failed" && detail["served"] != nil) {
			t.Fatalf("application state=%v, served present=%t, want %s", detail["inventory_state"], detail["served"] != nil, want)
		}
		for _, suffix := range []string{"/" + identityID, "?q=" + hostname} {
			status, raw := secretsReq(t, h, http.MethodGet, "/api/v1/identities"+suffix, tok, nil)
			var doc map[string]any
			if status != http.StatusOK || json.Unmarshal(raw, &doc) != nil {
				t.Fatalf("inventory %s HTTP %d", suffix, status)
			}
			if rows, ok := doc["items"].([]any); ok && len(rows) == 1 {
				doc = rows[0].(map[string]any)
			}
			if doc["id"] != identityID || doc["inventory_state"] != want {
				t.Fatalf("inventory %s reads %v, want %s for the same identity", suffix, doc["inventory_state"], want)
			}
		}
	}
	probe(mismatch)
	assertInventory("verify_failed")
	localOK := observed
	localOK.Vantage = transport.VantageLocal
	probe(localOK)
	assertInventory("served")

	// Two renewals, each inside the certificate's signed renewal window. Each
	// renewal's new certificate reads delivered again: the relay saw the old one.
	for round := 1; round <= 2; round++ {
		certs, err := h.store.ListActiveIssuedCertificatesForIdentity(t.Context(), h.tenant, owner["id"].(string), hostname)
		if err != nil || len(certs) != 1 || certs[0].NotBefore == nil || certs[0].NotAfter == nil {
			t.Fatalf("round %d: active certificate = %+v %v", round, certs, err)
		}
		window := certs[0].NotAfter.Add(-certs[0].NotAfter.Sub(*certs[0].NotBefore) / 3)
		if queued, err := h.srv.runLifecycleOnceAt(t.Context(), window.Add(time.Second)); err != nil || queued != 1 {
			t.Fatalf("round %d: schedule renewal: queued=%d err=%v", round, queued, err)
		}
		if err := h.srv.Drain(t.Context()); err != nil {
			t.Fatalf("round %d: drain renewal: %v", round, err)
		}
		check("after renewal " + string(rune('0'+round)))
	}
	if len(savedCertificates) != 3 {
		t.Fatalf("want distinct inventory IDs before and after both renewals, got %d", len(savedCertificates))
	}
	for id, serial := range savedCertificates {
		checkSavedCertificateDownload(t, h, id, serial)
	}
	// A fresh issuance at the same DNS name cannot turn the original
	// imported observation into a saved issuance for that inventory ID.
	checkObservedCertificateDownload(t, h, imported["id"].(string))

	t.Run("operator renews only the reviewed certificate at its named target", func(t *testing.T) {
		leaf := view("before selected renewal")["certificate"].(map[string]any)
		path := "/api/v1/identities/" + identityID + "/transitions"
		body := map[string]any{"to": "renewing", "reason": "reviewed inventory renewal", "selected_certificate_id": active[0].ID}
		status, _ := secretsReqKey(t, h, http.MethodPost, path+"/preview", tok, "", body)
		if status != http.StatusConflict {
			t.Fatalf("preview of a superseded predecessor returned HTTP %d", status)
		}
		body["selected_certificate_id"] = leaf["id"]
		plan := post(path+"/preview", "", body)
		selected, ok := plan["selected_renewal"].(map[string]any)
		if !ok || selected["fingerprint"] != leaf["fingerprint"] || selected["target_id"] != target["id"] || selected["issuer_id"] != "a244-digicert" {
			t.Fatalf("renewal preview did not bind the selected predecessor, issuer and destination: %v", selected)
		}
		body["expected_version"] = plan["expected_version"]
		body["preview_fingerprint"] = strings.Repeat("0", 64)
		status, _ = secretsReqKey(t, h, http.MethodPost, path, tok, "a244-changed-selection", body)
		if status != http.StatusConflict {
			t.Fatalf("changed review returned HTTP %d", status)
		}
		body["preview_fingerprint"] = plan["request_fingerprint"]
		post(path, "a244-selected-renewal", body)
		if err := h.srv.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
		check("after the selected renewal")
		post(path, "a244-selected-renewal", body)
		if err := h.srv.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
		current := view("after retry")["certificate"].(map[string]any)
		if current["fingerprint"] == leaf["fingerprint"] || !serials[current["serial"].(string)] {
			t.Fatal("retry of the same selected renewal produced another successor")
		}
	})

	// The inventory lists the state too.
	listed := func() string {
		t.Helper()
		status, raw := secretsReq(t, h, http.MethodGet, "/api/v1/identities?q="+hostname, tok, nil)
		if status != http.StatusOK {
			t.Fatalf("identity list: %d %s", status, raw)
		}
		var list struct {
			Items []struct {
				ID             string `json:"id"`
				InventoryState string `json:"inventory_state"`
			} `json:"items"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatal(err)
		}
		for _, item := range list.Items {
			if item.ID == identityID {
				return item.InventoryState
			}
		}
		t.Fatalf("identity list misses %s: %s", identityID, raw)
		return ""
	}
	if state := listed(); state != "delivered" {
		t.Fatalf("the inventory lists %q after the renewals", state)
	}
	// Revoked and retired read as such, with the revoke and retire actions
	// following the state.
	for _, step := range []struct{ to, want string }{{"revoked", "revoked"}, {"retired", "retired"}} {
		post("/api/v1/identities/"+identityID+"/transitions", "a244-"+step.to, map[string]any{"to": step.to, "reason": "cessationOfOperation"})
		if err := h.srv.Drain(t.Context()); err != nil {
			t.Fatalf("drain %s: %v", step.to, err)
		}
		if state := listed(); state != step.want {
			t.Fatalf("after %s the inventory lists %q", step.to, state)
		}
	}
	status, raw := secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+identityID+"/application", tok, nil)
	if status != http.StatusOK || !strings.Contains(string(raw), `"inventory_state":"retired"`) ||
		!strings.Contains(string(raw), `{"action":"retire","available":false`) {
		t.Fatalf("the retired application view: %d %s", status, raw)
	}
}
