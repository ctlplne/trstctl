// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/ca/digicert"
	"trstctl.com/trstctl/internal/ca/digicert/digicertfake"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/acm"
	"trstctl.com/trstctl/internal/connector/acm/acmtest"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The buyer brings a public certificate from another manager. Inspect the
// receiving provider after each issuance, including two scheduled renewals.
func TestImportedWaveRenewsAtSelectedExternalAuthority(t *testing.T) {
	for _, path := range []string{"fresh cutover", "two DNS names", "interrupted cutover", "rollback before enrollment", "reviewed issuance policy", "resume in a new browser", "review key generation before cutover", "retain imported cutover approval", "reconcile named source route", "refuse conflicting source routes", "watch without transfer"} {
		t.Run(path, func(t *testing.T) { verifyImportedAuthority(t, path) })
	}
}

func verifyImportedAuthority(t *testing.T, path string) {
	t.Helper()
	const hostname = "orders.import.example.test"
	const arn = "arn:aws:acm:us-east-1:123456789012:certificate/orders-import"
	const authority = "import-digicert"
	target := acmtest.New("test-access", "test-fixture")
	t.Cleanup(target.Close)
	upstream, err := digicertfake.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(upstream.Close)
	root, err := crypto.NormalizeCertificateDER(upstream.RootPEM())
	if err != nil {
		t.Fatal(err)
	}
	reg := connector.NewRegistry(func(string) connector.Ops { return connector.NewHTTPOps(target.Client()) })
	reg.Register(acm.New("us-east-1", acm.Credentials{AccessKeyID: "test-access", SecretAccessKey: []byte("test-fixture")}, acm.WithEndpoint(target.URL())))
	withProfile := path == "reviewed issuance policy" || path == "resume in a new browser"
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.RequireApproval = withProfile
		d.LifecycleRenewBefore = 31 * 24 * time.Hour
		d.ConnectorRegistry = reg
		d.ExternalCAs = []ExternalCA{{ID: authority, Type: "digicert", Name: "Orders CA",
			CA: digicert.New(authority, upstream.URL(), []byte(upstream.APIKey()), digicert.WithHTTPClient(&http.Client{Timeout: 5 * time.Second}))}}
	})
	token := seedScopedTokenSubject(t, h.store, h.tenant, "import-operator", "*")
	post := func(path, key string, body any) map[string]any {
		t.Helper()
		code, raw := doBearer(t, h.ts, http.MethodPost, path, token, key, body)
		if code == http.StatusAccepted && path == "/api/v1/profiles" {
			// Beside a rule with a review, a rule without one is looked at first.
			approveServedProfileChange(t, h, seedScopedTokenSubject(t, h.store, h.tenant, "rule-reviewer", "profiles:read", "profiles:write"), raw)
			return nil
		}
		if code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("%s returned %d: %.600s", path, code, raw)
		}
		var result map[string]any
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	names := []string{hostname}
	if path == "two DNS names" {
		names = append(names, "billing.import.example.test")
	}
	original := servedCloudCertPEM(t, hostname, names[1:]...)
	imported, err := certinfo.Inspect([]byte(original))
	if err != nil {
		t.Fatal(err)
	}
	entry := map[string]string{"certificate_pem": original, "owner_email": "platform@example.test", "application": "orders"}
	if path == "retain imported cutover approval" {
		entry["cutover_approval_required"] = "true"
	}
	const sourcePolicy = "Edge TLS - approved"
	const sourceAccount = "Payments production CA account"
	const sourceTarget = "Payments production listener"
	if path == "reconcile named source route" || path == "refuse conflicting source routes" {
		entry["folder"] = "Payments"
		entry["endpoints"] = hostname + ":443"
		entry["source_policy"] = sourcePolicy
		entry["source_ca_account"] = sourceAccount
		entry["source_deployment_target"] = sourceTarget
	}
	if path == "watch without transfer" {
		entry["inventory_only"] = "true"
	}
	entries := []map[string]string{entry}
	if path == "refuse conflicting source routes" {
		entries = append(entries, map[string]string{"certificate_pem": original, "source_deployment_target": "Different production listener"})
	}
	export, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	req := map[string]any{"name": "Orders from previous manager", "export": string(export)}
	const imports = "/api/v1/switching/imports"
	review := post(imports+"/preview", "", req)
	if path == "reconcile named source route" {
		items := review["items"].([]any)
		if len(items) != 1 || items[0].(map[string]any)["outcome"] != "mapped" || items[0].(map[string]any)["source_route"].(map[string]any)["ca_account"] != sourceAccount {
			t.Fatalf("a fully mapped row hid its source route before apply: %v", items)
		}
	}
	req["preview_digest"] = review["digest"]
	batch := post(imports, "orders-import", req)
	ctx := t.Context()
	applySwitchingImportsPass(t, h, ctx)
	dest := post("/api/v1/connectors/targets", "orders-target", map[string]any{"name": arn, "connector": "aws-acm", "enabled": true,
		"config": map[string]any{"region": "us-east-1", "access_key_id": "test-access", "secret_access_key_ref": "secret://connectors/aws-acm/test"}})
	waves := imports + "/" + batch["id"].(string) + "/waves"
	cutover := map[string]any{"name": "Orders cutover", "issuer": map[string]string{"source": "external", "id": authority},
		"assignments": []map[string]any{{"row_number": 1, "target_id": dest["id"]}}}
	if path == "refuse conflicting source routes" || path == "watch without transfer" {
		probe := post(waves+"/preview", "", cutover)
		excluded := probe["excluded"].([]any)
		if len(excluded) != 1 || excluded[0].(map[string]any)["code"] != "source_route_unresolved" || len(probe["rows"].([]any)) != 0 || len(probe["stop_renewing"].([]any)) != 0 {
			t.Fatalf("inconsistent source destinations were accepted: %v", probe)
		}
		cutover["preview_digest"] = probe["digest"]
		if status, _ := doBearer(t, h.ts, http.MethodPost, waves, token, "conflicting-source", cutover); status != http.StatusBadRequest {
			t.Fatalf("applied conflicting route: HTTP %d", status)
		}
		if _, ok := target.Imported(arn); ok {
			t.Fatal("conflicting source destinations changed the receiver")
		}
		return
	}
	if path == "reconcile named source route" {
		probe := post(waves+"/preview", "", cutover)
		if len(probe["rows"].([]any)) > 0 || len(probe["stop_renewing"].([]any)) > 0 {
			t.Fatal("the operator was told to stop the original renewal without assigning a replacement for its named policy")
		}
		const profile = "payments-production"
		post("/api/v1/profiles", "explicitly-mapped-profile", map[string]any{"name": profile, "spec": map[string]any{"max_validity": "1440h"}})
		cutover["assignments"].([]map[string]any)[0]["profile_name"] = profile
		signer := cutover["issuer"]
		delete(cutover, "issuer")
		probe = post(waves+"/preview", "", cutover)
		if len(probe["rows"].([]any)) > 0 || len(probe["stop_renewing"].([]any)) > 0 {
			t.Fatal("the named source CA silently mapped to the default signer")
		}
		cutover["issuer"] = signer
		probe = post(waves+"/preview", "", cutover)
		rows := probe["rows"].([]any)
		if len(rows) != 1 {
			t.Fatalf("reviewed target, policy and CA were excluded: %v", probe["excluded"])
		}
		row := rows[0].(map[string]any)
		source, ok := row["source_route"].(map[string]any)
		if !ok || source["policy"] != sourcePolicy || source["ca_account"] != sourceAccount || source["deployment_target"] != sourceTarget {
			t.Fatalf("operator cannot compare the original policy, account and target with their replacements: %v", row)
		}
	}
	if path == "retain imported cutover approval" {
		blocked := post(waves+"/preview", "", cutover)
		if len(blocked["rows"].([]any)) != 0 || len(blocked["stop_renewing"].([]any)) != 0 || len(blocked["excluded"].([]any)) != 1 {
			t.Fatalf("an export requiring approval was eligible under the ungated destination policy")
		}
		if blocked["excluded"].([]any)[0].(map[string]any)["code"] != "imported_approval_required" {
			t.Fatalf("operator cannot identify the approval requirement: %v", blocked["excluded"])
		}
		cutover["preview_digest"] = blocked["digest"]
		if status, _ := doBearer(t, h.ts, http.MethodPost, waves, token, "unapproved-transfer", cutover); status != http.StatusBadRequest {
			t.Fatalf("cutover with every row excluded: HTTP %d", status)
		}
		if _, ok := target.Imported(arn); ok {
			t.Fatal("ungated cutover changed the external destination")
		}
		const profile = "operator-approved-handoff"
		status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/profiles", token, "imported-approval-profile", map[string]any{"name": profile, "spec": map[string]any{
			"requires_approval": true, "approval_covers": "rule", "max_validity": "72h", "allowed_protocols": []string{"api"}, "allowed_dns_suffixes": []string{"import.example.test"},
		}})
		var parked struct {
			ApprovalID string `json:"approval_id"`
		}
		if err := json.Unmarshal(body, &parked); status != http.StatusAccepted || err != nil || parked.ApprovalID == "" {
			t.Fatalf("create governed profile: HTTP %d, %s", status, body)
		}
		reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "import-profile-reviewer", "profiles:write")
		status, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/profiles/approvals/"+parked.ApprovalID+"/approvals", reviewer, "approve-import-policy", map[string]string{"reason": "Require independent review of imported renewals"})
		if status != http.StatusOK || !strings.Contains(string(body), `"state":"issued"`) {
			t.Fatalf("publish approved profile: HTTP %d, %s", status, body)
		}
		cutover["assignments"].([]map[string]any)[0]["profile_name"] = profile
		plan := post(waves+"/preview", "", cutover)
		if len(plan["rows"].([]any)) != 1 {
			t.Fatalf("approved destination profile did not reconcile the source policy: %v", plan["excluded"])
		}
		row := plan["rows"].([]any)[0].(map[string]any)
		if row["cutover_approval_required"] != true || row["approval_required"] != true {
			t.Fatal("source approval and the enforced destination approval must both be visible")
		}
		cutover["preview_digest"] = plan["digest"]
		if status, _ := doBearer(t, h.ts, http.MethodPost, waves, token, "endpoint-authority-attempt", cutover); status != http.StatusForbidden {
			t.Fatalf("cutover without required approvals: HTTP %d", status)
		}
		proveEndpointApprovalContinuation(t, h, token, cutover, waves, http.StatusCreated, false)
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		deployed, ok := target.Imported(arn)
		leaf, err := certinfo.Inspect(deployed.Certificate)
		if !ok || err != nil || leaf.CommonName != hostname || leaf.SHA256Fingerprint == imported.SHA256Fingerprint {
			t.Fatalf("approved transfer did not deliver the replacement: %v", err)
		}
		der, err := crypto.NormalizeCertificateDER(deployed.Certificate)
		if err != nil {
			t.Fatal(err)
		}
		if err := crypto.VerifyLeafSignedByCA(der, root); err != nil {
			t.Fatalf("the selected authority did not sign the delivered replacement: %v", err)
		}
		t.Run("review and approve an exact managed renewal", func(t *testing.T) {
			cert, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, leaf.SHA256Fingerprint)
			if err != nil {
				t.Fatal(err)
			}
			bindings, err := h.store.CertificateIdentityBindings(ctx, h.tenant, []string{cert.ID})
			if err != nil || len(bindings[cert.ID]) != 1 {
				t.Fatalf("missing source identity after transfer: %v", err)
			}
			id := bindings[cert.ID][0]
			path := "/api/v1/identities/" + id + "/transitions"
			command := map[string]any{"to": "renewing", "reason": "renew one reviewed certificate", "selected_certificate_id": cert.ID}
			plan := post(path+"/preview", "", command)
			if plan["selected_renewal"].(map[string]any)["approval_required"] != true {
				t.Fatal("preview omitted the required renewal approval")
			}
			command["expected_version"], command["preview_fingerprint"] = plan["expected_version"], plan["request_fingerprint"]
			key := "approved-selected-renewal"
			code, _ := doBearer(t, h.ts, http.MethodPost, path, token, key, command)
			if code != http.StatusForbidden {
				t.Fatalf("renewal before approval: %d", code)
			}
			pending, err := h.store.ListOperationApprovals(ctx, h.tenant, "pending", 100)
			if err != nil || len(pending) != 1 || pending[0].ResourceID != id || pending[0].ToState != "renewing" {
				t.Fatalf("missing exact pending renewal: %v", err)
			}
			vote := map[string]any{"action": "issue", "request_id": pending[0].ID, "intent_digest": pending[0].IntentDigest}
			for _, subject := range []string{"renewal-reviewer-one", "renewal-reviewer-two"} {
				reviewer := seedScopedTokenSubject(t, h.store, h.tenant, subject, "certs:issue")
				code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/identities/"+id+"/approvals", reviewer, subject, vote)
				if code != http.StatusOK {
					t.Fatalf("renewal decision: %d %.350s", code, body)
				}
				if subject == "renewal-reviewer-one" {
					code, _ = doBearer(t, h.ts, http.MethodPost, path, token, key, command)
					if code != http.StatusForbidden {
						t.Fatalf("a single reviewer released a two-reviewer renewal: %d", code)
					}
				}
			}
			post(path, key, command)
			if err := h.srv.Drain(ctx); err != nil {
				t.Fatal(err)
			}
			post(path, key, command)
			observed, ok := target.Imported(arn)
			newLeaf, err := certinfo.Inspect(observed.Certificate)
			if err != nil || !ok || newLeaf.SHA256Fingerprint == cert.Fingerprint {
				t.Fatalf("approved renewal did not deliver the new leaf: %v", err)
			}
			after, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, newLeaf.SHA256Fingerprint)
			if err != nil || after.ReplacesID == nil || *after.ReplacesID != cert.ID {
				t.Fatalf("new leaf did not replace the selected certificate: %v", err)
			}
		})
		if err := h.srv.proj.Rebuild(ctx, h.log); err != nil {
			t.Fatal(err)
		}
		restored, err := h.store.ListSwitchingImportRows(ctx, h.tenant, batch["id"].(string), "", "", 0, 2)
		if err != nil || len(restored) != 1 || restored[0].CutoverApprovalRequired == nil || !*restored[0].CutoverApprovalRequired {
			t.Fatalf("replaying the import lost its approval requirement: %v", err)
		}
		return
	}
	if path == "review key generation before cutover" {
		setPolicy := func(enabled bool, key string) {
			t.Helper()
			code, raw := doBearer(t, h.ts, http.MethodPut, "/api/v1/tenant/key-generation", token, key,
				map[string]any{"enabled": enabled, "reason": "Review where the replacement key for Orders can be generated"})
			if code != http.StatusOK {
				t.Fatalf("key generation policy: HTTP %d %s", code, raw)
			}
		}
		setPolicy(true, "allow-orders-key")
		allowed := post(waves+"/preview", "", cutover)
		eligible := allowed["rows"].([]any)
		if len(eligible) != 1 || eligible[0].(map[string]any)["key_origin"] != "control_plane" {
			t.Fatalf("expected the cloud destination to identify the control plane as its key generator: %v", eligible)
		}
		setPolicy(false, "restrict-orders-key")
		blocked := post(waves+"/preview", "", cutover)
		excluded := blocked["excluded"].([]any)
		if len(excluded) != 1 || excluded[0].(map[string]any)["code"] != "control_plane_keygen_off" ||
			len(blocked["rows"].([]any)) != 0 || len(blocked["stop_renewing"].([]any)) != 0 {
			t.Fatalf("cloud destination promised a replacement despite the key policy: %v", blocked)
		}
		cutover["preview_digest"] = allowed["digest"]
		if code, _ := doBearer(t, h.ts, http.MethodPost, waves, token, "blocked-orders-handoff", cutover); code != http.StatusConflict {
			t.Fatalf("preview made before policy change returned HTTP %d", code)
		}
		if saved, err := h.store.ListSwitchingWaves(ctx, h.tenant, batch["id"].(string)); err != nil || len(saved) != 0 {
			t.Fatalf("blocked transfer reserved a wave: %d, %v", len(saved), err)
		}
		host := post("/api/v1/connectors/targets", "orders-host", map[string]any{
			"name": "Orders on an enrolled host", "connector": "nginx", "enabled": true,
			"config": map[string]any{"executor": "agent", "required_agent_role": "host", "required_agent_id": seedDestinationHost(t, h.store, h.tenant),
				"cert_path": "/app/tls/orders.crt", "key_path": "/app/tls/orders.key", "verify_address": "127.0.0.1:8443", "verify_server_name": hostname},
		})
		hostPlan := post(waves+"/preview", "", map[string]any{"name": cutover["name"], "issuer": cutover["issuer"],
			"assignments": []map[string]any{{"row_number": 1, "target_id": host["id"]}}})
		hostRows := hostPlan["rows"].([]any)
		if len(hostRows) != 1 || hostRows[0].(map[string]any)["key_origin"] != "host_agent" || len(hostPlan["excluded"].([]any)) != 0 {
			t.Fatalf("an enrolled host must remain eligible to generate its own key with control-plane key generation disabled: %v", hostPlan)
		}
		setPolicy(true, "allow-reviewed-orders-key")
	}
	checkReceiptIssuer := func(receipt map[string]any) {
		t.Helper()
		issuer, ok := receipt["issuer"].(map[string]any)
		if !ok || issuer["id"] != authority || issuer["source"] != "external" {
			t.Fatalf("wave receipt has issuer %v", receipt["issuer"])
		}
	}
	const profile = "orders-short"
	// The first, ungoverned rule can publish immediately. Each later edit
	// requires its own decision, even if two revisions have the same TTL.
	reviewRevision := func(key, suffix string, previous int) {
		t.Helper()
		status, proposal := doBearer(t, h.ts, http.MethodPost, "/api/v1/profiles", token, key, map[string]any{"name": profile, "spec": map[string]any{
			"max_validity": "36h", "allowed_protocols": []string{"api"}, "allowed_dns_suffixes": []string{suffix},
		}})
		if status != http.StatusAccepted {
			t.Fatalf("%s must await independent review: HTTP %d", key, status)
		}
		if active, err := h.store.GetActiveProfile(ctx, h.tenant, profile); err != nil || active.Version != previous {
			t.Fatalf("%s changed the active profile before approval: got v%d, want v%d: %v", key, active.Version, previous, err)
		}
		reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer-"+key, "profiles:write")
		approveServedProfileChange(t, h, reviewer, proposal)
		if active, err := h.store.GetActiveProfile(ctx, h.tenant, profile); err != nil || active.Version != previous+1 {
			t.Fatalf("%s did not publish the reviewed revision: got v%d, want v%d: %v", key, active.Version, previous+1, err)
		}
	}
	waveKey := "orders-cutover"
	if withProfile {
		post("/api/v1/profiles", "orders-subday", map[string]any{"name": "six-hours", "spec": map[string]any{"max_validity": "6h"}})
		cutover["assignments"].([]map[string]any)[0]["profile_name"] = "six-hours"
		incompatible := post(waves+"/preview", "", cutover)
		excluded := incompatible["excluded"].([]any)
		if len(excluded) != 1 || !strings.Contains(excluded[0].(map[string]any)["reason"].(string), "whole days") ||
			len(incompatible["rows"].([]any)) != 0 || len(incompatible["stop_renewing"].([]any)) != 0 {
			t.Fatal("the six-hour policy must keep this certificate with its existing manager and explain the CA's limit")
		}
		post("/api/v1/profiles", "orders-profile", map[string]any{"name": profile, "spec": map[string]any{
			"max_validity": "72h", "allowed_protocols": []string{"api"}, "allowed_dns_suffixes": []string{"import.example.test"},
		}})
		cutover["assignments"].([]map[string]any)[0]["profile_name"] = profile
		plan := post(waves+"/preview", "", cutover)
		row := plan["rows"].([]any)[0].(map[string]any)
		issuance, ok := row["issuance"].(map[string]any)
		if !ok || row["approval_required"] != true || issuance["profile_name"] != profile || issuance["profile_version"] != float64(1) || issuance["effective_ttl_seconds"] != float64(72*3600) {
			t.Fatalf("operator preview did not identify the profile, validity and required approval: %v", row)
		}
		cutover["preview_digest"] = plan["digest"]
		reviewRevision("orders-profile-revision", "import.example.test", 1)
		if code, _ := doBearer(t, h.ts, http.MethodPost, waves, token, "stale-orders-policy", cutover); code != http.StatusConflict {
			t.Fatalf("changed certificate policy accepted the old preview: HTTP %d", code)
		}
		plan = post(waves+"/preview", "", cutover)
		row = plan["rows"].([]any)[0].(map[string]any)
		issuance = row["issuance"].(map[string]any)
		if issuance["profile_version"] != float64(2) || issuance["effective_ttl_seconds"] != float64(36*3600) || row["approval_required"] != true {
			t.Fatalf("fresh preview did not show the new policy: %v", row)
		}
		cutover["preview_digest"] = plan["digest"]
		waveKey = "endpoint-authority-attempt"
		if path == "resume in a new browser" {
			waveKey = "original-browser-request"
		}
		if code, _ := doBearer(t, h.ts, http.MethodPost, waves, token, waveKey, cutover); code != http.StatusForbidden {
			t.Fatalf("initial cutover requiring approval: HTTP %d", code)
		}
		if path == "resume in a new browser" {
			// Only the service survived. A new session has the public import receipt
			// and the current operator identity, but no original request or retry key.
			if err := h.srv.proj.Rebuild(ctx, h.log); err != nil {
				t.Fatal(err)
			}
			token = seedScopedTokenSubject(t, h.store, h.tenant, "import-operator", "*")
			code, raw := doBearer(t, h.ts, http.MethodGet, waves, token, "", nil)
			var listed struct {
				Items []struct {
					ID        string
					Digest    string `json:"preview_digest"`
					CanResume bool   `json:"can_resume"`
				}
			}
			if err := json.Unmarshal(raw, &listed); err != nil || code != http.StatusOK || len(listed.Items) != 1 || !listed.Items[0].CanResume || listed.Items[0].Digest != plan["digest"] {
				t.Fatalf("new operator session cannot recover its exact requested handoff: HTTP %d, listed %+v, err %v", code, listed, err)
			}
			resume := "/api/v1/switching/waves/" + listed.Items[0].ID + "/resume"
			body := map[string]any{"preview_digest": listed.Items[0].Digest}
			colleague := seedScopedTokenSubject(t, h.store, h.tenant, "second-operator", "*")
			if code, _ := doBearer(t, h.ts, http.MethodPost, resume, colleague, "colleague-resume", body); code != http.StatusForbidden {
				t.Fatalf("another operator's resume returned %d", code)
			}
			if code, _ := doBearer(t, h.ts, http.MethodPost, resume, token, "changed-review", map[string]string{"preview_digest": "different"}); code != http.StatusConflict {
				t.Fatalf("different reviewed digest returned %d", code)
			}
			proveEndpointApprovalContinuation(t, h, token, body, resume, http.StatusOK, false)
		} else {
			proveEndpointApprovalContinuation(t, h, token, cutover, waves, http.StatusCreated, false)
		}
		id := orchestrator.SwitchingRowIdentityID(h.tenant, batch["id"].(string), 1)
		requirement, err := h.srv.orch.ProfileApprovalRequirement(ctx, h.tenant, id)
		if err != nil || requirement.ProfileName != profile || requirement.ProfileVersion != 2 || requirement.EffectiveTTLSeconds != 36*3600 {
			t.Fatalf("approved identity lost its reviewed certificate policy: %+v %v", requirement, err)
		}
	} else {
		plan := post(waves+"/preview", "", cutover)
		checkReceiptIssuer(plan)
		if path == "two DNS names" {
			post("/api/v1/profiles", "orders-only-profile", map[string]any{"name": "orders-only", "spec": map[string]any{
				"max_validity": "72h", "allowed_dns_suffixes": []string{hostname},
			}})
			assignment := cutover["assignments"].([]map[string]any)[0]
			assignment["profile_name"] = "orders-only"
			limited := post(waves+"/preview", "", cutover)
			refused := limited["excluded"].([]any)
			if len(limited["rows"].([]any)) != 0 || len(limited["stop_renewing"].([]any)) != 0 || len(refused) != 1 ||
				!strings.Contains(refused[0].(map[string]any)["reason"].(string), names[1]) {
				t.Fatalf("policy allowing only the first DNS name should keep renewal with the incumbent: %+v", limited)
			}
			// The organization's only rule now governs a row that names none, so the first
			// preview no longer holds. A rule for both names takes the site over.
			post("/api/v1/profiles", "orders-both-profile", map[string]any{"name": "orders-both", "spec": map[string]any{
				"max_validity": "2160h", "allowed_dns_suffixes": []string{"import.example.test"},
			}})
			assignment["profile_name"] = "orders-both"
			plan = post(waves+"/preview", "", cutover)
			rows := plan["rows"].([]any)
			if len(rows) != 1 {
				t.Fatalf("two-name import should be eligible: %v", plan["excluded"])
			}
			reviewed, _ := rows[0].(map[string]any)["dns_names"].([]any)
			if len(reviewed) != 2 || reviewed[0] != names[0] || reviewed[1] != names[1] {
				t.Fatalf("review names %v, want the two imported names %v", reviewed, names)
			}
		}
		if stops, ok := plan["stop_renewing"].([]any); !ok || len(stops) != 1 || stops[0] != imported.SHA256Fingerprint {
			t.Fatalf("preview named the wrong certificate: %v", plan["stop_renewing"])
		}
		cutover["preview_digest"] = plan["digest"]
		cutover["issuer"] = map[string]string{"source": "external", "id": "unconfigured-orders-ca"}
		if code, _ := doBearer(t, h.ts, http.MethodPost, waves, token, "orders-unknown-ca", cutover); code != http.StatusUnprocessableEntity {
			t.Fatalf("cutover with unconfigured CA returned %d", code)
		}
		cutover["issuer"] = map[string]string{"source": "platform", "id": "trstctl-issuing-ca"}
		if code, _ := doBearer(t, h.ts, http.MethodPost, waves, token, "orders-stale-ca", cutover); code != http.StatusConflict {
			t.Fatalf("cutover with a different CA than the preview returned %d", code)
		}
		cutover["issuer"] = map[string]string{"source": "external", "id": authority}
		if path != "fresh cutover" && path != "two DNS names" && path != "reconcile named source route" {
			// Persist exactly the first event of a cutover, as if the process had
			// stopped before creating the identity or returning an HTTP result.
			importID := batch["id"].(string)
			digest := plan["digest"].(string)
			row := store.SwitchingWaveRow{Row: 1, IdentityID: orchestrator.SwitchingRowIdentityID(h.tenant, importID, 1),
				TargetID: dest["id"].(string), ImportedFingerprint: imported.SHA256Fingerprint}
			started := projections.SwitchingWaveCutOver{
				WaveID: orchestrator.SwitchingWaveID(h.tenant, importID, "orders-cutover\x00"+digest), ImportID: importID,
				Name: "Orders cutover", PreviewDigest: digest, CreatedBy: "import-operator", Rows: []store.SwitchingWaveRow{row},
			}
			if err := h.srv.orch.RecordSwitchingWaveCutOver(ctx, h.tenant, started, &store.SwitchingWaveAuthority{Source: "external", ID: authority}); err != nil {
				t.Fatal(err)
			}
			if path == "rollback before enrollment" {
				rolled := post("/api/v1/switching/waves/"+started.WaveID+"/rollback", "orders-rollback", map[string]string{"reason": "operator kept previous manager"})
				checkReceiptIssuer(rolled)
				if rolled["status"] != "rolled_back" {
					t.Fatalf("rollback status=%v", rolled["status"])
				}
				if code, _ := doBearer(t, h.ts, http.MethodPost, waves, token, "orders-cutover", cutover); code != http.StatusConflict {
					t.Fatalf("retry after rollback returned %d", code)
				}
				if _, err := h.store.GetIdentity(ctx, h.tenant, row.IdentityID); !store.IsNotFound(err) {
					t.Fatalf("rollback before enrollment created an identity or could not read inventory: %v", err)
				}
				return
			}
		}
	}
	wave := post(waves, waveKey, cutover)
	checkReceiptIssuer(wave)
	replayed := post(waves, waveKey, cutover)
	checkReceiptIssuer(replayed)
	if path == "reconcile named source route" {
		for _, record := range []map[string]any{wave, replayed} {
			row := record["rows"].([]any)[0].(map[string]any)
			source, ok := row["source_route"].(map[string]any)
			if !ok || source["policy"] != sourcePolicy || source["ca_account"] != sourceAccount || source["deployment_target"] != sourceTarget || row["reviewed_profile_name"] != "payments-production" || row["target_id"] != dest["id"] {
				t.Fatalf("durable receipt lost the original or replacement route: %v", row)
			}
		}
	}
	if replayed["id"] != wave["id"] {
		t.Fatalf("retry returned a different wave")
	}
	rows := wave["rows"].([]any)
	if len(rows) != 1 {
		t.Fatalf("cutover recorded %d rows", len(rows))
	}
	identityID := rows[0].(map[string]any)["identity_id"].(string)
	if withProfile {
		// An approved command is already queued under v2. A later profile
		// edit must not silently change that command at the external CA.
		reviewRevision("later-orders-policy", "another.example.test", 2)
	}
	if path == "resume in a new browser" {
		head, err := h.log.LastSequence(ctx)
		if err != nil {
			t.Fatal(err)
		}
		receipt := post("/api/v1/switching/waves/"+wave["id"].(string)+"/resume", "fresh-session-after-finish", map[string]any{"preview_digest": wave["preview_digest"]})
		last, err := h.log.LastSequence(ctx)
		if err != nil || last != head || receipt["id"] != wave["id"] || receipt["can_resume"] == true {
			t.Fatalf("finished handoff replay appended work or reopened the request: %d -> %d, err %v", head, last, err)
		}
	}
	seen := map[string]bool{imported.SHA256Fingerprint: true}
	for round := 0; round < 3; round++ {
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		code, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/identities/"+identityID+"/application", token, "", nil)
		var view struct {
			Issuer      struct{ Source, ID string }
			Certificate struct{ Fingerprint string }
		}
		if err := json.Unmarshal(raw, &view); err != nil || code != http.StatusOK || view.Issuer.Source != "external" || view.Issuer.ID != authority {
			t.Fatalf("round %d: application issuer=%+v status=%d err=%v", round, view.Issuer, code, err)
		}
		got, ok := target.Imported(arn)
		leaf, err := certinfo.Inspect(got.Certificate)
		if !ok || err != nil || leaf.SHA256Fingerprint != view.Certificate.Fingerprint || seen[leaf.SHA256Fingerprint] {
			t.Fatalf("round %d: provider has the expected new leaf=%t issuer=%q fingerprint=%q err=%v", round, ok, leaf.Issuer, leaf.SHA256Fingerprint, err)
		}
		if withProfile {
			version, count := 2, 1
			if round > 0 {
				version, count = 4, round
			}
			var matching int
			err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id=$1 AND destination='external-ca.issue'
					AND convert_from(payload,'UTF8')::jsonb @> jsonb_build_object('authority_id',$2::text,'profile_name','orders-short',
					'profile_revision',jsonb_build_object('version',$3::int))`, h.tenant, authority, version).Scan(&matching)
			})
			if err != nil || matching != count {
				t.Fatalf("round %d: %d CA commands pinned profile v%d, want %d: %v", round, matching, version, count, err)
			}
			if validity := leaf.NotAfter.Sub(leaf.NotBefore); validity <= 0 || validity > 36*time.Hour {
				t.Fatalf("round %d: delivered validity %v exceeds the reviewed 36-hour limit", round, validity)
			}
		}
		der, err := crypto.NormalizeCertificateDER(got.Certificate)
		if err != nil {
			t.Fatal(err)
		}
		if err := crypto.VerifyLeafSignedByCA(der, root); err != nil {
			t.Fatalf("round %d: receiving provider's leaf does not verify against the selected issuer: %v", round, err)
		}
		if !sameRenewalIdentifiers(leaf.DNSNames, names) {
			t.Fatalf("round %d: receiver has DNS names %v, want %v", round, leaf.DNSNames, names)
		}
		for _, name := range names {
			if err := certinfo.VerifyHostname(der, name); err != nil {
				t.Fatalf("round %d: receiver certificate for %s: %v", round, name, err)
			}
		}
		if path == "reconcile named source route" && round == 0 {
			current, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, leaf.SHA256Fingerprint)
			if err != nil {
				t.Fatal(err)
			}
			code, payload := doBearer(t, h.ts, http.MethodGet, "/api/v1/switching/export?certificate_ids="+current.ID, token, "", nil)
			var file portableInventoryFile
			if code != 200 || json.Unmarshal(payload, &file) != nil || len(file.Certificates) != 1 || len(file.Records) != 1 {
				t.Fatalf("export managed successor: HTTP %d", code)
			}
			exported := file.Certificates[0]
			if file.Records[0].Route != "current_identity" || exported.InventoryOnly || exported.Fingerprint != leaf.SHA256Fingerprint || exported.Account == "" || exported.Policy != "payments-production" || exported.Destination != arn {
				t.Fatalf("successor export did not retain the selected renewal route: route=%q, account=%q, policy=%q, destination=%q", file.Records[0].Route, exported.Account, exported.Policy, exported.Destination)
			}
			observed, err := certinfo.Inspect([]byte(exported.PEM))
			if err != nil || observed.SHA256Fingerprint != leaf.SHA256Fingerprint {
				t.Fatalf("exported PEM differs from the external receiver: %v", err)
			}
			check := post("/api/v1/switching/imports/preview", "", map[string]string{"name": "Reviewed successor export", "export": string(payload)})
			importedRow := check["items"].([]any)[0].(map[string]any)
			route, ok := importedRow["source_route"].(map[string]any)
			if !ok || route["ca_account"] != exported.Account || route["policy"] != exported.Policy || route["deployment_target"] != arn || importedRow["outcome"] == "withheld" {
				t.Fatal("the exported settings did not survive import review")
			}
		}
		seen[leaf.SHA256Fingerprint] = true
		if withProfile && round == 0 {
			// Future renewals use the identity's current policy. Restore the
			// approved DNS scope in v4 before starting those renewals.
			reviewRevision("renewable-orders-policy", "import.example.test", 3)
		}
		if round < 2 {
			window := leaf.NotAfter.Add(-leaf.NotAfter.Sub(leaf.NotBefore) / 3)
			if queued, err := h.srv.runLifecycleOnceAt(ctx, window.Add(time.Second)); err != nil || queued != 1 {
				t.Fatalf("round %d: scheduled %d renewals, err=%v", round, queued, err)
			}
		}
	}
	if err := h.srv.proj.Rebuild(ctx, h.log); err != nil {
		t.Fatal(err)
	}
	if path == "reconcile named source route" {
		rows, err := h.store.ListSwitchingImportRows(ctx, h.tenant, batch["id"].(string), "", "", 0, 2)
		if err != nil || len(rows) != 1 || rows[0].SourceRoute == nil || rows[0].SourceRoute.Policy != sourcePolicy || rows[0].SourceRoute.CAAccount != sourceAccount || rows[0].SourceRoute.DeploymentTarget != sourceTarget {
			t.Fatalf("event replay lost the original renewal configuration: %v", err)
		}
	}
	after, err := h.store.GetSwitchingWave(ctx, h.tenant, wave["id"].(string))
	if err != nil || after.Authority.Source != "external" || after.Authority.ID != authority || (path == "resume in a new browser" && (len(after.ReviewedAssignments) != 1 || after.CompletedAt == nil)) {
		t.Fatalf("rebuilt wave authority=%+v err=%v", after.Authority, err)
	}
}
