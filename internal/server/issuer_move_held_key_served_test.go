// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/heldkey"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// heldPair is a certificate the built-in authority issued and, when the test host has it,
// its key file.
type heldPair struct {
	info     certinfo.Info
	der, key []byte
}

func issueHeldPair(t *testing.T, h *roleHarness, ctx context.Context, name string, algorithm crypto.Algorithm) heldPair {
	t.Helper()
	keyDER, err := crypto.GeneratePKCS8(algorithm)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := crypto.LockedKeyFromPKCS8(keyDER)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Destroy()
	csr, err := crypto.CreateHostSubjectCSR(crypto.CertificateRequestTemplate{CommonName: name, DNSNames: []string{name}}, signer)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := h.srv.issueLeafWithValidity(ctx, csr, 24*time.Hour, crypto.LeafProfile{ClampTTLToIssuer: true})
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(issued.DER)
	if err != nil {
		t.Fatal(err)
	}
	return heldPair{info: info, der: issued.DER, key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})}
}

func (p heldPair) finding(t *testing.T, path string) transport.InventoryFinding {
	t.Helper()
	sans, err := json.Marshal(p.info.DNSNames)
	if err != nil {
		t.Fatal(err)
	}
	return transport.InventoryFinding{Kind: "x509_certificate", Ref: path, Provenance: "filesystem:" + path,
		Fingerprint: p.info.SHA256Fingerprint, Metadata: map[string]string{"subject": p.info.Subject, "issuer": p.info.Issuer,
			"serial": p.info.SerialNumber, "key_algorithm": p.info.KeyAlgorithm, "not_after": p.info.NotAfter.Format(time.RFC3339),
			"spki_sha256": p.info.SPKISHA256, "sans": string(sans), "is_ca": "false"}}
}

// A host's agent reports two certificate files. It holds the key of the first and only the
// public certificate of the second. Nobody is asked to confirm either: the host is asked to
// prove the key, and only the first gets a certificate. The second raises an alert, and no
// proof made for something else opens it.
func TestServedAHostProvesTheKeyBeforeItGetsACertificate(t *testing.T) {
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
		status, body := secretsReqKey(t, h.servedHarness, method, path, token, "held-key-"+strconv.Itoa(seq), input)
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
	ceremony := createCACeremony(t, h.servedHarness, operator, "create_root", "", rootSpec, 1, "held-root-ceremony")
	approveCACeremony(t, h.servedHarness, reviewer, ceremony.ID, 1, "held-root-approve")
	root := createRootCA(t, h.servedHarness, operator, ceremony.ID, rootSpec, "held-root-create")
	var owner struct {
		ID string `json:"id"`
	}
	call(operator, http.MethodPost, "/api/v1/owners", map[string]any{"kind": "workload", "name": "payments"}, http.StatusCreated, &owner)

	own := issueHeldPair(t, h, ctx, "hr.move.test", crypto.RSA2048)
	foreign := issueHeldPair(t, h, ctx, "pay.move.test", crypto.ECDSAP256)
	if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{
		own.finding(t, "/srv/tls/hr.crt"), foreign.finding(t, "/srv/tls/pay.crt")}}); err != nil || out.Recorded != 2 {
		t.Fatalf("report: %+v %v", out, err)
	}

	request := map[string]any{"issuer": own.info.Issuer, "to_issuer": map[string]any{"source": "private", "id": root.ID},
		"owner_id": owner.ID, "connector": "nginx", "reason": "leave the old authority", "sites": []map[string]any{
			{"key": "file:" + agentID + ":/srv/tls/hr.crt", "key_path": "/srv/tls/hr.key"},
			{"key": "file:" + agentID + ":/srv/tls/pay.crt", "key_path": "/srv/tls/pay.key"}}}
	var preview struct {
		Digest  string `json:"digest"`
		Movable int    `json:"movable"`
		Items   []struct {
			Proof     string   `json:"proof"`
			ProofNote string   `json:"proof_note"`
			Needs     []string `json:"needs"`
		} `json:"items"`
	}
	call(operator, http.MethodPost, "/api/v1/lifecycle/issuer-moves/preview", request, http.StatusOK, &preview)
	if preview.Movable != 2 {
		t.Fatalf("review: %+v, want both sites chosen without a confirmation", preview)
	}
	for _, item := range preview.Items {
		if item.Proof != "host" || !strings.Contains(item.ProofNote, "the host proves the key before it gets a certificate. The old certificate is checked against ") {
			t.Fatalf("review says %+v", item)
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
	if err != nil || len(claimed.Jobs) != 2 {
		t.Fatalf("host jobs: %+v %v", claimed, err)
	}
	for _, job := range claimed.Jobs {
		var intent RelayDeployIntent
		if err := json.Unmarshal(job.Payload, &intent); err != nil || intent.HeldKey == nil {
			t.Fatalf("the job asks for no proof: %s %v", job.Payload, err)
		}
		demand := *intent.HeldKey
		name := intent.SubjectDNSNames[0]
		pair := own
		if name == "pay.move.test" {
			pair = foreign
		}
		if demand.CertificateSHA256 != pair.info.SHA256Fingerprint || demand.Organization != h.tenant || demand.Agent != agentID {
			t.Fatalf("demand for %s = %+v", name, demand)
		}
		next, err := crypto.GenerateHostSubjectKey(name, []string{name})
		if err != nil {
			t.Fatal(err)
		}
		defer next.Destroy()
		other, err := crypto.GenerateHostSubjectKey(name, []string{name})
		if err != nil {
			t.Fatal(err)
		}
		defer other.Destroy()
		proof := func(keyFile []byte, over transport.HeldKeyDemand, jobID int64, attempt int, csr []byte) *transport.HeldKeyProof {
			t.Helper()
			signature, err := crypto.SignHeldKeyProof(keyFile, pair.der, transport.HeldKeyStatement(over, jobID, attempt, csr))
			if err != nil {
				t.Fatal(err)
			}
			return &transport.HeldKeyProof{CertificateDER: pair.der, Signature: signature}
		}
		refused := func(why string, sent *transport.HeldKeyProof) {
			t.Helper()
			signed, err := h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: next.CSRDER, HeldKeyProof: sent})
			if !transport.IsHeldKeyRefused(err) {
				t.Fatalf("%s, %s: signed %+v, error %v", name, why, signed, err)
			}
		}
		refused("no proof", nil)
		if name == "pay.move.test" {
			// The stranger's host: all the public data, and a key of the same kind that is
			// not the certificate's.
			stranger := issueHeldPair(t, h, ctx, "pay.move.test", crypto.ECDSAP256)
			signature, err := crypto.SignHeldKeyProof(stranger.key, stranger.der, transport.HeldKeyStatement(demand, job.JobID, job.Attempt, next.CSRDER))
			if err != nil {
				t.Fatal(err)
			}
			refused("another key of the same kind", &transport.HeldKeyProof{CertificateDER: foreign.der, Signature: signature})
			refused("its own certificate", &transport.HeldKeyProof{CertificateDER: stranger.der, Signature: signature})
			continue
		}
		refused("a proof for another job", proof(pair.key, demand, job.JobID+1, job.Attempt, next.CSRDER))
		refused("a proof for another attempt", proof(pair.key, demand, job.JobID, job.Attempt+1, next.CSRDER))
		refused("a proof for another request", proof(pair.key, demand, job.JobID, job.Attempt, other.CSRDER))
		elsewhere := demand
		elsewhere.Organization = "22222222-2222-4222-8222-222222222222"
		refused("a proof made in another organization", proof(pair.key, elsewhere, job.JobID, job.Attempt, next.CSRDER))
		elsewhere = demand
		elsewhere.Agent = "22222222-2222-4222-8222-222222222222"
		refused("a proof made by another agent", proof(pair.key, elsewhere, job.JobID, job.Attempt, next.CSRDER))
		signed, err := h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: next.CSRDER,
			HeldKeyProof: proof(pair.key, demand, job.JobID, job.Attempt, next.CSRDER)})
		if err != nil || signed.Fingerprint == "" {
			t.Fatalf("the host that holds the key: %+v %v", signed, err)
		}
	}
	certificates, err := h.store.ListCertificatesPage(ctx, h.tenant, "00000000-0000-0000-0000-000000000000", nil, 500, nil)
	if err != nil {
		t.Fatal(err)
	}
	var moved []string
	for _, certificate := range certificates {
		if strings.Contains(certificate.Issuer, "replacement root") && certificate.Subject != certificate.Issuer {
			moved = append(moved, certificate.SANs...)
		}
	}
	if !slices.Equal(moved, []string{"hr.move.test"}) {
		t.Fatalf("the new authority signed for %v, want the proven site only", moved)
	}
	var alerts []notify.Alert
	rows, err := h.store.SystemPool().Query(ctx, //trstctl:system-query — cross-tenant by design: a test reads its own queued alerts
		`SELECT payload FROM outbox WHERE tenant_id = $1 AND destination = $2`, h.tenant, notify.DestinationAgentJob)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var alert notify.Alert
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &alert); err != nil {
			t.Fatal(err)
		}
		if alert.Kind == notify.KindHeldKeyNotProven {
			alerts = append(alerts, alert)
		}
	}
	if len(alerts) != 2 { // one for each job, however often it was tried
		t.Fatalf("alerts = %+v", alerts)
	}

	// A destination that a person points at a scanned file asks the same of its host, unless
	// the person says that the old key is lost, or binds another name there.
	demandOf := func(config string, names ...string) bool {
		t.Helper()
		demand, err := heldkey.ForTarget(ctx, h.store, h.tenant, store.DeploymentTarget{ID: uuid.NewString(), Type: "nginx",
			Config: json.RawMessage(config)}, agentID, names)
		if err != nil {
			t.Fatal(err)
		}
		return demand != nil && demand.CertificateSHA256 == foreign.info.SHA256Fingerprint && demand.Agent == agentID
	}
	if !demandOf(`{"cert_path":"/srv/tls/pay.crt"}`, "pay.move.test") {
		t.Fatal("a destination at a scanned file asks for no proof")
	}
	if demandOf(`{"cert_path":"/srv/tls/pay.crt","old_key_lost":true}`, "pay.move.test") || demandOf(`{"cert_path":"/srv/tls/new.crt"}`, "pay.move.test") {
		t.Fatal("a new site is held to the proof of a takeover")
	}
	// The names in the report are the host's word, so they do not decide whether it is asked.
	if !demandOf(`{"cert_path":"/srv/tls/pay.crt"}`, "new.move.test") {
		t.Fatal("a destination at a scanned file asks for no proof when the report names somebody else")
	}

	// A certificate that its holder signed itself passes only where a person confirmed the site.
	selfKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer selfKey.Destroy()
	self, err := crypto.SelfSignedHierarchyCA(selfKey, crypto.HierarchyCAProfile{CommonName: "pay.move.test", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	selfDER, err := selfKey.PKCS8()
	if err != nil {
		t.Fatal(err)
	}
	selfInfo, err := certinfo.Inspect(self.CertificateDER)
	if err != nil {
		t.Fatal(err)
	}
	for _, unconfirmed := range []bool{false, true} {
		demand := transport.HeldKeyDemand{CertificateSHA256: selfInfo.SHA256Fingerprint, IssuerSignatureRequired: unconfirmed}
		signature, err := crypto.SignHeldKeyProof(selfDER, self.CertificateDER, transport.HeldKeyStatement(demand, 1, 1, []byte("csr")))
		if err != nil {
			t.Fatal(err)
		}
		_, err = heldkey.Check(ctx, h.store, h.tenant, nil, demand, &transport.HeldKeyProof{CertificateDER: self.CertificateDER, Signature: signature},
			heldkey.Request{JobID: 1, Attempt: 1, CSRDER: []byte("csr"), DNSNames: []string{"pay.move.test"}})
		var refusal *heldkey.Refusal
		if unconfirmed != errors.As(err, &refusal) {
			t.Fatalf("signature required %v: %v", unconfirmed, err)
		}
	}
}
