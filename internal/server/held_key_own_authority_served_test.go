// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// An intruder has one host with an enrolled agent and one site of its own there. In the report of
// that site's delivery the agent says that it found an earlier certificate in the file, and sends a
// CA certificate that it made itself, with the name of the old authority. The host then signs a
// certificate for somebody else's name with its own CA, reports it, and proves its key. Nothing a
// host reported vouches for that CA, so nothing is signed.
func TestHostCannotBringItsOwnAuthority(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, withIsolatedTenant,
		func(d *Deps) { d.LifecycleRenewBefore = time.Hour })
	ctx := t.Context()
	agentID := registeredRoleAgentID(t, h)
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "test", Status: "active",
		Executors: &transport.ExecutorReport{Version: "test", Kinds: []transport.ExecutorKind{{Kind: agentJobKindEndpointRenew}, {Kind: transport.ExecutorKindHeldKeyProof}}}}); err != nil {
		t.Fatal(err)
	}
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "move-operator", "identities:read", "identities:write", "certs:issue", "certs:read", "certs:write",
		"connectors:read", "connectors:write", "owners:read", "owners:write", "profiles:read", "profiles:write",
		"discovery:read", "lifecycle:read", "issuers:read", "issuers:write")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "move-reviewer", "approvals:review", "issuers:read", "issuers:write")
	seq := 0
	call := func(token, method, path string, input any, want int, out any) {
		t.Helper()
		seq++
		status, body := secretsReqKey(t, h.servedHarness, method, path, token, "own-authority-"+strconv.Itoa(seq), input)
		if status != want {
			t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, status, want, body)
		}
		if out != nil {
			if err := json.Unmarshal(body, out); err != nil {
				t.Fatalf("decode %s: %v", body, err)
			}
		}
	}
	rootSpec := map[string]any{"common_name": "replacement root", "max_path_len": 0, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"move.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	ceremony := createCACeremony(t, h.servedHarness, operator, "create_root", "", rootSpec, 1, "own-authority-root-ceremony")
	approveCACeremony(t, h.servedHarness, reviewer, ceremony.ID, 1, "own-authority-root-approve")
	root := createRootCA(t, h.servedHarness, operator, ceremony.ID, rootSpec, "own-authority-root-create")
	var owner struct {
		ID string `json:"id"`
	}
	call(operator, http.MethodPost, "/api/v1/owners", map[string]any{"kind": "workload", "name": "payments"}, http.StatusCreated, &owner)

	type previewed struct {
		Digest  string `json:"digest"`
		Movable int    `json:"movable"`
		Items   []struct {
			Name      string   `json:"name"`
			Proof     string   `json:"proof"`
			ProofNote string   `json:"proof_note"`
			Movable   bool     `json:"movable"`
			Needs     []string `json:"needs"`
			Reason    string   `json:"reason"`
		} `json:"items"`
	}
	// move reviews and starts a move of the one site and returns the job that the host gets.
	move := func(issuer, name, certPath, keyPath string) (transport.ClaimedJob, RelayDeployIntent) {
		t.Helper()
		request := map[string]any{"issuer": issuer, "to_issuer": map[string]any{"source": "private", "id": root.ID},
			"owner_id": owner.ID, "connector": "nginx", "reason": "leave the old authority", "sites": []map[string]any{
				{"key": "file:" + agentID + ":" + certPath, "key_path": keyPath}}}
		var preview previewed
		call(operator, http.MethodPost, "/api/v1/lifecycle/issuer-moves/preview", request, http.StatusOK, &preview)
		for _, item := range preview.Items {
			if item.Name == name {
				t.Logf("the review of %s says proof=%q, movable=%v: %s %s", item.Name, item.Proof, item.Movable, item.ProofNote, item.Reason)
			}
		}
		request["preview_digest"] = preview.Digest
		call(operator, http.MethodPost, "/api/v1/lifecycle/issuer-moves", request, http.StatusCreated, nil)
		for {
			dispatched, err := h.srv.outbox.DispatchOneScoped(ctx, h.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{"ca.issue"}})
			if err != nil {
				t.Fatal(err)
			}
			if !dispatched {
				break
			}
		}
		claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 10, LeaseSeconds: 300})
		if err != nil {
			t.Fatal(err)
		}
		for _, job := range claimed.Jobs {
			var intent RelayDeployIntent
			if err := json.Unmarshal(job.Payload, &intent); err != nil {
				t.Fatal(err)
			}
			if slices.Contains(intent.SubjectDNSNames, name) {
				if intent.HeldKey == nil || !intent.HeldKey.IssuerSignatureRequired {
					t.Fatalf("setup: the job for %s asks for %+v, want a proof with the issuer's signature", name, intent.HeldKey)
				}
				return job, intent
			}
		}
		t.Fatalf("setup: no job for %s among %+v", name, claimed.Jobs)
		return transport.ClaimedJob{}, RelayDeployIntent{}
	}
	sign := func(job transport.ClaimedJob, intent RelayDeployIntent, name string, pair heldPair) (*transport.SignJobCSRResponse, error) {
		t.Helper()
		next, err := crypto.GenerateHostSubjectKey(name, []string{name})
		if err != nil {
			t.Fatal(err)
		}
		defer next.Destroy()
		signature, err := crypto.SignHeldKeyProof(pair.key, pair.der, transport.HeldKeyStatement(*intent.HeldKey, job.JobID, job.Attempt, next.CSRDER))
		if err != nil {
			t.Fatal(err)
		}
		return h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: next.CSRDER,
			HeldKeyProof: &transport.HeldKeyProof{CertificateDER: pair.der, Signature: signature}})
	}

	// 1. The host's own site: it holds this key, and everything about it is honest.
	own := issueHeldPair(t, h, ctx, "hr.move.test", crypto.ECDSAP256)
	if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{own.finding(t, "/srv/tls/hr.crt")}}); err != nil || out.Recorded != 1 {
		t.Fatalf("report: %+v %v", out, err)
	}
	job, intent := move(own.info.Issuer, "hr.move.test", "/srv/tls/hr.crt", "/srv/tls/hr.key")
	signed, err := sign(job, intent, "hr.move.test", own)
	if err != nil {
		t.Fatalf("setup: the host's own site: %v", err)
	}

	// 2. A CA of the intruder's own, with the name of the authority that the organization leaves.
	fakeKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer fakeKey.Destroy()
	fakeCA, err := crypto.SelfSignedCACert(fakeKey, strings.TrimPrefix(own.info.Issuer, "CN="), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fakeInfo, err := certinfo.Inspect(fakeCA)
	if err != nil {
		t.Fatal(err)
	}
	if fakeInfo.Subject != own.info.Issuer {
		t.Fatalf("setup: the made-up CA is called %q, the real one %q", fakeInfo.Subject, own.info.Issuer)
	}
	id := h.identity.Identity()
	record := custody.Record{Origin: custody.OriginHostAgent, Storage: custody.StorageFile, Exportable: custody.Exportable, GeneratedBy: id.CommonName()}
	report, err := transport.SignedReportWithAdoption(id, id.TenantID(), id.CommonName(), job.JobID, job.Attempt, transport.JobOutcomeExecuted, "", "",
		signed.Fingerprint, record, fakeInfo.SHA256Fingerprint, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fakeCA}), time.Now().UTC().Unix())
	if err != nil {
		t.Fatal(err)
	}
	// The delivery happened, so the report stands, but a service never presents a CA
	// certificate as its own: it is not adopted.
	if answer, err := h.client.ReportJobResult(ctx, report); err != nil || !answer.Accepted {
		t.Fatalf("setup: the report with a CA certificate: %+v %v", answer, err)
	}
	if kept, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, fakeInfo.SHA256Fingerprint); err == nil {
		t.Errorf("the host's own CA certificate was adopted into the inventory as %q", kept.Source)
	}
	// A control plane from before may have kept such a certificate already. What a host
	// reported still does not vouch for anything.
	if _, err := h.srv.orch.RecordCertificate(ctx, h.tenant, store.Certificate{
		Subject: fakeInfo.Subject, Issuer: fakeInfo.Issuer, Serial: fakeInfo.SerialNumber, Fingerprint: fakeInfo.SHA256Fingerprint,
		KeyAlgorithm: fakeInfo.KeyAlgorithm, Source: "host-adopted:nginx", ObservationOnly: true,
		CertificateDER: fakeCA, IssuanceIdempotencyKey: "host-adopted:kept:" + fakeInfo.SHA256Fingerprint,
	}); err != nil {
		t.Fatal(err)
	}

	// 3. A certificate for somebody else's name, signed by that CA, with a key that the host holds.
	leafKeyDER, err := crypto.GeneratePKCS8(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := crypto.LockedKeyFromPKCS8(leafKeyDER)
	if err != nil {
		t.Fatal(err)
	}
	defer leafKey.Destroy()
	csr, err := crypto.CreateHostSubjectCSR(crypto.CertificateRequestTemplate{CommonName: "pay.move.test", DNSNames: []string{"pay.move.test"}}, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := crypto.SignLeafFromCSR(fakeCA, fakeKey, csr, 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leafInfo, err := certinfo.Inspect(leaf)
	if err != nil {
		t.Fatal(err)
	}
	stolen := heldPair{info: leafInfo, der: leaf, key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafKeyDER})}
	if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{
		own.finding(t, "/srv/tls/hr.crt"), stolen.finding(t, "/srv/tls/pay.crt")}}); err != nil {
		t.Fatalf("second report: %+v %v", out, err)
	}

	// 4. The next move of the same authority. Nobody confirms anything.
	job, intent = move(own.info.Issuer, "pay.move.test", "/srv/tls/pay.crt", "/srv/tls/pay.key")
	got, err := sign(job, intent, "pay.move.test", stolen)
	if transport.IsHeldKeyRefused(err) {
		return
	}
	if err != nil {
		t.Fatalf("neither signed nor refused for the proof: %v", err)
	}
	info, err := certinfo.Inspect(got.CertificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	t.Errorf("agent %s, which never served pay.move.test, now holds a certificate for %v of %q with a key of its own; no person confirmed the site",
		h.agent, info.DNSNames, info.Issuer)
}
