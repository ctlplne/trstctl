// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/agent/verify"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type installedRequesterLeaf struct {
	identityID string
	cert       store.Certificate
	leafPEM    []byte
	listener   *tlsprobe.ServingTestServer
}

// installRequesterLeaf issues a certificate for a key the requester made, as
// the first-certificate wizard does, and serves it with that same key on a
// real local TLS listener, as an operator's manual installation would.
func installRequesterLeaf(t *testing.T, h *servedHarness, token, owner, name, key string) installedRequesterLeaf {
	t.Helper()
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Destroy()
	csrDER, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: name, DNSNames: []string{name}}, signer)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := signer.PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	id := servedCreateID(t, h, token, key+"-identity", "/api/v1/identities", map[string]string{"kind": "x509_certificate", "name": name, "owner_id": owner})
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	if code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", token, key+"-issue",
		map[string]string{"to": "issued", "subject_csr_pem": string(csrPEM)}); code != http.StatusOK {
		t.Fatalf("requester issue HTTP %d %s", code, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	cert, ok, err := h.store.LatestActiveIdentityCertificate(t.Context(), h.tenant, id)
	if err != nil || !ok || cert.KeyOrigin != "requester" {
		t.Fatalf("missing requester leaf, found=%t origin=%q err=%v", ok, cert.KeyOrigin, err)
	}
	listener, err := tlsprobe.NewServingTestServerChain([][]byte{cert.CertificateDER}, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(listener.Close)
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.CertificateDER})
	return installedRequesterLeaf{identityID: id, cert: cert, leafPEM: leafPEM, listener: listener}
}

func createInstallationTarget(t *testing.T, h *servedHarness, token, agentID, name, address, serverName string) string {
	t.Helper()
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/connectors/targets", token, map[string]any{
		"name": name, "connector": "nginx", "enabled": true,
		"config": map[string]any{
			"executor": "agent", "profile": "default", "cert_path": "/etc/nginx/" + name + ".crt", "key_path": "/etc/nginx/" + name + ".key",
			"required_agent_id": agentID, "required_agent_role": mtls.AgentRoleHost,
			"verify_address": address, "verify_server_name": serverName,
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create target = %d %s", status, body)
	}
	var target struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &target); err != nil || target.ID == "" {
		t.Fatalf("decode target: %v %s", err, body)
	}
	return target.ID
}

type installationPreviewBody struct {
	Ready             bool     `json:"ready"`
	Reasons           []string `json:"reasons"`
	KeyOrigin         string   `json:"key_origin"`
	ReviewSHA256      string   `json:"review_sha256"`
	RenewalKeyOptions []struct {
		Value, Consequence string
	} `json:"renewal_key_options"`
}

func previewInstallation(t *testing.T, h *servedHarness, token, identityID, targetID, renewalKey string) installationPreviewBody {
	t.Helper()
	path := "/api/v1/identities/" + identityID + "/installation-check/preview?target_id=" + url.QueryEscape(targetID) + "&renewal_key=" + renewalKey
	status, body := secretsReq(t, h, http.MethodGet, path, token, nil)
	if status != http.StatusOK {
		t.Fatalf("installation preview = %d %s", status, body)
	}
	var preview installationPreviewBody
	if err := json.Unmarshal(body, &preview); err != nil {
		t.Fatal(err)
	}
	return preview
}

// answerInstallationCheck plays the enrolled host: it claims the job and
// reads the real listener three times, exactly as the relay's check does.
func answerInstallationCheck(t *testing.T, h *roleHarness, leaf installedRequesterLeaf) relay.InstallationCheckIntent {
	t.Helper()
	ctx := context.Background()
	claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{relay.KindEndpointInstallationCheck}, Limit: 1, LeaseSeconds: 60})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claim installation check = %+v err=%v", claimed, err)
	}
	var intent relay.InstallationCheckIntent
	if err := json.Unmarshal(claimed.Jobs[0].Payload, &intent); err != nil {
		t.Fatal(err)
	}
	expect, err := certinfo.ExpectationFromChain(leaf.leafPEM)
	if err != nil {
		t.Fatal(err)
	}
	var probes []transport.ProbeTranscript
	for range 3 {
		result, err := verify.Endpoint(ctx, verify.Request{Address: intent.Address, ServerName: intent.ServerName,
			Vantage: transport.VantageLocal, Expect: expect, Timeout: verify.DefaultTimeout})
		if err != nil || !result.OK() {
			t.Fatalf("probe the installed listener: ok=%t err=%v", result.OK(), err)
		}
		probes = append(probes, result.Transcript)
	}
	report := relay.InstallationCheckReport{RequestSHA256: intent.RequestDigest(), Probes: probes}
	if err := relay.ValidateInstallationCheckReport(intent, report, report.Digest()); err != nil {
		t.Fatalf("the probed answer is not valid evidence: %v", err)
	}
	reportRecoveryJob(t, h, claimed.Jobs[0], report, report.Digest())
	return intent
}

func installationInventoryState(t *testing.T, h *servedHarness, token, identityID string) string {
	t.Helper()
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+identityID, token, nil)
	var identity struct {
		InventoryState string `json:"inventory_state"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &identity) != nil {
		t.Fatalf("read identity = %d %s", status, body)
	}
	return identity.InventoryState
}

func renewalKeyPlan(t *testing.T, h *servedHarness, token, identityID string) (string, bool) {
	t.Helper()
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/identities/"+identityID+"/transitions/preview", token, map[string]string{"to": "renewing", "reason": "check the key plan"})
	var plan struct {
		KeyPlan *struct {
			NextKey              string `json:"next_key"`
			ReplacesRequesterKey bool   `json:"replaces_requester_key"`
			Explanation          string `json:"explanation"`
		} `json:"key_plan"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &plan) != nil || plan.KeyPlan == nil || plan.KeyPlan.Explanation == "" {
		t.Fatalf("renewal preview = %d %s, want a key plan", status, body)
	}
	return plan.KeyPlan.NextKey, plan.KeyPlan.ReplacesRequesterKey
}

func installationOutboxCount(t *testing.T, h *servedHarness, destination, identityID string) int {
	t.Helper()
	var count int
	if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM outbox WHERE tenant_id=$1 AND destination=$2
		AND convert_from(payload, 'UTF8')::jsonb->>'identity_id' = $3`, h.tenant, destination, identityID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// A requester-installed first certificate enters managed renewal only after
// its host verifies the installed pair and the served chain, and only with the
// operator's explicit choice to let the host create the next key. Without
// that choice a renewal never replaces the requester's key.
func TestServedInstallationCheckStartsManagedRenewalOnlyWithConsent(t *testing.T) {
	ctx := t.Context()
	h := newRoleHarness(t, []string{mtls.AgentRoleHost}, "endpoint.renew")
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "installation-operator", "*")
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "test-1.0", Status: "active"}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	agentID := agentRowID(h.tenant, h.agent)
	owner := servedCreateID(t, h.servedHarness, admin, "pay-owner", "/api/v1/owners", map[string]string{"kind": "workload", "name": "payments"})
	const name = "pay.example.test"
	leaf := installRequesterLeaf(t, h.servedHarness, admin, owner, name, "pay")
	targetID := createInstallationTarget(t, h.servedHarness, admin, agentID, "pay-nginx", leaf.listener.Addr, name)

	// Unbound: the preview explains the binding step and queues nothing.
	if p := previewInstallation(t, h.servedHarness, admin, leaf.identityID, targetID, "host_generated"); p.Ready || !strings.Contains(strings.Join(p.Reasons, " "), "Bind") {
		t.Fatalf("unbound preview = %+v, want not ready with the binding step", p)
	}
	if code, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/identities/"+leaf.identityID+"/connector-target", admin, "pay-bind",
		map[string]any{"target_id": targetID}); code != http.StatusOK {
		t.Fatalf("bind = %d %s", code, body)
	}
	preview := previewInstallation(t, h.servedHarness, admin, leaf.identityID, targetID, "host_generated")
	if !preview.Ready || preview.KeyOrigin != "requester" || preview.ReviewSHA256 == "" || len(preview.RenewalKeyOptions) != 2 ||
		!strings.Contains(preview.RenewalKeyOptions[1].Consequence, "replaces the key you created") {
		t.Fatalf("bound preview = %+v, want ready with an explicit key replacement statement", preview)
	}
	unchanged := previewInstallation(t, h.servedHarness, admin, leaf.identityID, targetID, "unchanged")
	if unchanged.ReviewSHA256 == preview.ReviewSHA256 {
		t.Fatal("the review digest does not bind the renewal key choice")
	}
	path := "/api/v1/identities/" + leaf.identityID + "/installation-check"
	noIssue := seedScopedToken(t, h.store, h.tenant, "connectors:read", "connectors:write", "identities:read", "identities:write")
	if code, _ := secretsReqKey(t, h.servedHarness, http.MethodPost, path, noIssue, "pay-check-denied",
		map[string]any{"target_id": targetID, "renewal_key": "host_generated", "review_sha256": preview.ReviewSHA256}); code != http.StatusForbidden {
		t.Fatalf("host-generated choice without certs:issue = %d, want 403", code)
	}
	if code, body := secretsReqKey(t, h.servedHarness, http.MethodPost, path, admin, "pay-check-stale",
		map[string]any{"target_id": targetID, "renewal_key": "host_generated", "review_sha256": unchanged.ReviewSHA256}); code != http.StatusConflict ||
		!strings.Contains(string(body), "preview again") {
		t.Fatalf("stale review = %d %s, want 409", code, body)
	}
	if code, body := secretsReqKey(t, h.servedHarness, http.MethodPost, path, admin, "pay-check",
		map[string]any{"target_id": targetID, "renewal_key": "host_generated", "review_sha256": preview.ReviewSHA256}); code != http.StatusAccepted ||
		!strings.Contains(string(body), `"status":"queued"`) {
		t.Fatalf("installation check = %d %s, want 202 queued", code, body)
	}
	if ident, err := h.store.GetIdentity(ctx, h.tenant, leaf.identityID); err != nil || ident.Status != "issued" {
		t.Fatalf("a queued check changed the lifecycle: %q err=%v", ident.Status, err)
	}
	if state := installationInventoryState(t, h.servedHarness, admin, leaf.identityID); state != "issued" {
		t.Fatalf("inventory before the host answered = %q, want issued", state)
	}
	intent := answerInstallationCheck(t, h, leaf)
	if intent.Fingerprint != strings.ToLower(leaf.cert.Fingerprint) || intent.ServerName != name {
		t.Fatalf("the host was asked about %+v", intent)
	}
	status, body := secretsReq(t, h.servedHarness, http.MethodGet, path, admin, nil)
	var check struct {
		Status, RenewalKey, Explanation string
		ManagedRenewal                  bool `json:"managed_renewal"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &check) != nil || check.Status != "verified" || !check.ManagedRenewal {
		t.Fatalf("read check = %d %s, want verified with managed renewal", status, body)
	}
	ident, err := h.store.GetIdentity(ctx, h.tenant, leaf.identityID)
	if err != nil || ident.Status != "deployed" {
		t.Fatalf("verified host-generated check left the identity %q err=%v", ident.Status, err)
	}
	if state := installationInventoryState(t, h.servedHarness, admin, leaf.identityID); state != "served" {
		t.Fatalf("inventory after the verified check = %q, want served", state)
	}
	history, err := h.srv.orch.History(ctx, h.tenant, leaf.identityID)
	if err != nil || len(history) == 0 || history[len(history)-1].Reason != orchestrator.InstallationReasonVerified {
		t.Fatalf("lifecycle history = %+v err=%v", history, err)
	}
	// 0.7.5 accepts no other destination on this edge, and skips who confirmed it.
	var recorded struct {
		SideEffect struct {
			Destination string `json:"destination"`
			ConfirmedBy string `json:"confirmed_by"`
		} `json:"side_effect"`
	}
	if err := h.log.Replay(ctx, 0, func(e events.Event) error {
		if e.Type == projections.EventIdentityDeployed && e.TenantID == h.tenant {
			return json.Unmarshal(e.Data, &recorded)
		}
		return nil
	}); err != nil || recorded.SideEffect.Destination != "connector.deploy" || recorded.SideEffect.ConfirmedBy != projections.InstallationCheckCompletedDestination {
		t.Fatalf("the record of the verified installation = %+v err=%v", recorded, err)
	}
	if n := installationOutboxCount(t, h.servedHarness, "connector.deploy", leaf.identityID); n != 0 {
		t.Fatalf("a verified installation queued %d connector deliveries", n)
	}
	if ok, err := h.store.HostKeyConsent(ctx, h.tenant, leaf.identityID, leaf.cert.ID, targetID); err != nil || !ok {
		t.Fatalf("consent ok=%t err=%v", ok, err)
	}
	if next, replaces := renewalKeyPlan(t, h.servedHarness, admin, leaf.identityID); next != "host_generated" || !replaces {
		t.Fatalf("renewal preview key plan = %s replaces=%t, want the host to replace the requester key", next, replaces)
	}
	// A manual renewal now goes to the exact host, which creates the new key.
	if err := h.srv.orch.Transition(ctx, h.tenant, leaf.identityID, orchestrator.StateRenewing, "operator renewal after verified installation"); err != nil {
		t.Fatal(err)
	}
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if n := installationOutboxCount(t, h.servedHarness, "endpoint.renew", leaf.identityID); n != 1 {
		t.Fatalf("consented renewal queued %d host key jobs, want 1", n)
	}

	// A second requester certificate keeps its key: a verified check without
	// the host-generated choice records evidence and leaves automation off.
	const kept = "keep.example.test"
	keep := installRequesterLeaf(t, h.servedHarness, admin, owner, kept, "keep")
	keepTarget := createInstallationTarget(t, h.servedHarness, admin, agentID, "keep-nginx", keep.listener.Addr, kept)
	if code, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/identities/"+keep.identityID+"/connector-target", admin, "keep-bind",
		map[string]any{"target_id": keepTarget}); code != http.StatusOK {
		t.Fatalf("bind = %d %s", code, body)
	}
	keepPreview := previewInstallation(t, h.servedHarness, admin, keep.identityID, keepTarget, "unchanged")
	if code, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/identities/"+keep.identityID+"/installation-check", admin, "keep-check",
		map[string]any{"target_id": keepTarget, "renewal_key": "unchanged", "review_sha256": keepPreview.ReviewSHA256}); code != http.StatusAccepted {
		t.Fatalf("keep check = %d %s", code, body)
	}
	answerInstallationCheck(t, h, keep)
	if ident, err := h.store.GetIdentity(ctx, h.tenant, keep.identityID); err != nil || ident.Status != "issued" {
		t.Fatalf("a check without the host-generated choice moved the lifecycle to %q err=%v", ident.Status, err)
	}
	if state := installationInventoryState(t, h.servedHarness, admin, keep.identityID); state != "served" {
		t.Fatalf("a verified manual installation reads %q, want served", state)
	}
	if ok, err := h.store.HostKeyConsent(ctx, h.tenant, keep.identityID, keep.cert.ID, keepTarget); err != nil || ok {
		t.Fatalf("an unchanged choice recorded consent ok=%t err=%v", ok, err)
	}
	// Even a legacy deployed state bound to a host-key destination cannot
	// make a renewal replace the requester's key without that choice.
	legacy, err := h.store.GetIdentity(ctx, h.tenant, keep.identityID)
	if err != nil {
		t.Fatal(err)
	}
	legacy.Status = "deployed"
	if err := h.store.UpsertIdentity(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	if next, replaces := renewalKeyPlan(t, h.servedHarness, admin, keep.identityID); next != "requester_retained" || replaces {
		t.Fatalf("renewal preview without consent = %s replaces=%t, want the requester's key kept", next, replaces)
	}
	if err := h.srv.orch.Transition(ctx, h.tenant, keep.identityID, orchestrator.StateRenewing, "legacy renewal without consent"); err != nil {
		t.Fatal(err)
	}
	_ = h.srv.Drain(ctx)
	if n := installationOutboxCount(t, h.servedHarness, "endpoint.renew", keep.identityID); n != 0 {
		t.Fatalf("a renewal without consent queued %d host key jobs", n)
	}
	if latest, ok, err := h.store.LatestActiveIdentityCertificate(ctx, h.tenant, keep.identityID); err != nil || !ok || latest.KeyOrigin != "requester" {
		t.Fatalf("the renewal without consent did not keep the requester's key: origin=%q ok=%t err=%v", latest.KeyOrigin, ok, err)
	}
}

// A refused installation check is answered with a closed reason and leaves
// the certificate exactly where it was.
func TestServedInstallationCheckFailureLeavesTheCertificateUnchanged(t *testing.T) {
	ctx := t.Context()
	h := newRoleHarness(t, []string{mtls.AgentRoleHost}, "endpoint.renew")
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "installation-operator", "*")
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "test-1.0", Status: "active"}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	agentID := agentRowID(h.tenant, h.agent)
	owner := servedCreateID(t, h.servedHarness, admin, "fail-owner", "/api/v1/owners", map[string]string{"kind": "workload", "name": "failing"})
	const name = "fail.example.test"
	leaf := installRequesterLeaf(t, h.servedHarness, admin, owner, name, "fail")
	targetID := createInstallationTarget(t, h.servedHarness, admin, agentID, "fail-nginx", leaf.listener.Addr, name)
	if code, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/identities/"+leaf.identityID+"/connector-target", admin, "fail-bind",
		map[string]any{"target_id": targetID}); code != http.StatusOK {
		t.Fatalf("bind = %d %s", code, body)
	}
	preview := previewInstallation(t, h.servedHarness, admin, leaf.identityID, targetID, "host_generated")
	path := "/api/v1/identities/" + leaf.identityID + "/installation-check"
	if code, body := secretsReqKey(t, h.servedHarness, http.MethodPost, path, admin, "fail-check",
		map[string]any{"target_id": targetID, "renewal_key": "host_generated", "review_sha256": preview.ReviewSHA256}); code != http.StatusAccepted {
		t.Fatalf("installation check = %d %s", code, body)
	}
	claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{relay.KindEndpointInstallationCheck}, Limit: 1, LeaseSeconds: 60})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claim = %+v err=%v", claimed, err)
	}
	job := claimed.Jobs[0]
	res, err := h.client.ReportJobResult(ctx, signedJobReport(t, h.identity, job.JobID, job.Attempt, transport.JobOutcomeFailed,
		"The listener did not serve the reviewed certificate and chain. Check the address, server name and loaded certificate.", ""))
	if err != nil || !res.Accepted {
		t.Fatalf("failed report = %+v err=%v", res, err)
	}
	status, body := secretsReq(t, h.servedHarness, http.MethodGet, path, admin, nil)
	var check struct {
		Status         string `json:"status"`
		FailureCode    string `json:"failure_code"`
		NextStep       string `json:"next_step"`
		ManagedRenewal bool   `json:"managed_renewal"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &check) != nil || check.Status != "failed" ||
		check.FailureCode != "listener_mismatch" || !strings.Contains(check.NextStep, "Reload") || check.ManagedRenewal {
		t.Fatalf("failed check = %d %s", status, body)
	}
	if ident, err := h.store.GetIdentity(ctx, h.tenant, leaf.identityID); err != nil || ident.Status != "issued" {
		t.Fatalf("a failed check moved the lifecycle to %q err=%v", ident.Status, err)
	}
	if state := installationInventoryState(t, h.servedHarness, admin, leaf.identityID); state != "verify_failed" {
		t.Fatalf("inventory after a failed check = %q, want verify_failed", state)
	}
	if ok, err := h.store.HostKeyConsent(ctx, h.tenant, leaf.identityID, leaf.cert.ID, targetID); err != nil || ok {
		t.Fatalf("a failed check recorded consent ok=%t err=%v", ok, err)
	}
	// The refusal is final for that job; a later claim finds nothing to retry.
	again, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{relay.KindEndpointInstallationCheck}, Limit: 1, LeaseSeconds: 60})
	if err != nil || len(again.Jobs) != 0 {
		t.Fatalf("a failed installation check was offered again: %+v err=%v", again, err)
	}
}
