// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// placeholderPair is a certificate that signed itself, as a team makes one before the web
// server has a real one.
func placeholderPair(t *testing.T, name string) heldPair {
	t.Helper()
	keyDER, err := crypto.GeneratePKCS8(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := crypto.LockedKeyFromPKCS8(keyDER)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Destroy()
	der, err := crypto.SelfSignedTransportCert(signer, name, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(der)
	if err != nil {
		t.Fatal(err)
	}
	info.DNSNames = []string{name}
	return heldPair{info: info, der: der, key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})}
}

type placeholderSite struct {
	t        *testing.T
	ctx      context.Context
	h        *roleHarness
	operator string
	issuer   map[string]any
	owner    string
	agentID  string
	seq      int
}

func newPlaceholderSite(t *testing.T) *placeholderSite {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, withIsolatedTenant,
		func(d *Deps) { d.LifecycleRenewBefore = time.Hour })
	s := &placeholderSite{t: t, ctx: t.Context(), h: h, agentID: registeredRoleAgentID(t, h)}
	if _, err := h.client.Heartbeat(s.ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "test", Status: "active",
		Executors: &transport.ExecutorReport{Version: "test", Kinds: []transport.ExecutorKind{{Kind: agentJobKindEndpointRenew}, {Kind: transport.ExecutorKindHeldKeyProof}}}}); err != nil {
		t.Fatal(err)
	}
	s.operator = seedScopedTokenSubject(t, h.store, h.tenant, "enroller", "identities:read", "identities:write", "certs:issue", "certs:read", "certs:write",
		"connectors:read", "connectors:write", "owners:read", "owners:write", "discovery:read", "lifecycle:read", "issuers:read", "issuers:write")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "root-reviewer", "approvals:review", "issuers:read", "issuers:write")
	spec := map[string]any{"common_name": "site root", "max_path_len": 0, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"site.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	ceremony := createCACeremony(t, h.servedHarness, s.operator, "create_root", "", spec, 1, "site-root-ceremony")
	approveCACeremony(t, h.servedHarness, reviewer, ceremony.ID, 1, "site-root-approve")
	root := createRootCA(t, h.servedHarness, s.operator, ceremony.ID, spec, "site-root-create")
	s.issuer = map[string]any{"source": "private", "id": root.ID}
	var owner struct {
		ID string `json:"id"`
	}
	s.call(s.operator, http.MethodPost, "/api/v1/owners", map[string]any{"kind": "workload", "name": "web"}, http.StatusCreated, &owner)
	s.owner = owner.ID
	return s
}

func (s *placeholderSite) call(token, method, path string, input any, want int, out any) string {
	s.t.Helper()
	s.seq++
	status, body := secretsReqKey(s.t, s.h.servedHarness, method, path, token, "placeholder-"+strconv.Itoa(s.seq), input)
	if status != want {
		s.t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, status, want, body)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			s.t.Fatalf("decode %s: %v", body, err)
		}
	}
	return string(body)
}

func (s *placeholderSite) report(pair heldPair, path string) {
	s.t.Helper()
	// Reports are ordered by the moment they arrive.
	time.Sleep(10 * time.Millisecond)
	if out, err := s.h.client.ReportInventory(s.ctx, &transport.InventoryRequest{SourceKind: "filesystem",
		Findings: []transport.InventoryFinding{pair.finding(s.t, path)}}); err != nil || out.Recorded != 1 {
		s.t.Fatalf("report: %+v %v", out, err)
	}
}

func (s *placeholderSite) request(name string) map[string]any {
	return map[string]any{"owner_id": s.owner, "identity_name": name, "issuer": s.issuer, "target": map[string]any{
		"name": name + " nginx", "connector": "nginx", "config": map[string]any{"executor": "agent", "required_agent_role": "host",
			"required_agent_id": s.agentID, "profile": "default", "cert_path": "/srv/tls/" + name + ".crt", "key_path": "/srv/tls/" + name + ".key"}}}
}

type placeholderPreview struct {
	Ready       bool     `json:"ready"`
	Fingerprint string   `json:"request_fingerprint"`
	Changes     []string `json:"changes"`
	Certificate *struct {
		SHA256     string `json:"certificate_sha256"`
		SelfSigned bool   `json:"self_signed"`
		Confirmed  bool   `json:"confirmed"`
		Question   string `json:"question"`
		Path       string `json:"path"`
	} `json:"destination_certificate"`
}

func (s *placeholderSite) preview(request map[string]any) placeholderPreview {
	s.t.Helper()
	var out placeholderPreview
	s.call(s.operator, http.MethodPost, "/api/v1/lifecycle/endpoint-bindings/preview", request, http.StatusOK, &out)
	return out
}

func (s *placeholderSite) create(token string, request map[string]any, confirmed, fingerprint string, want int) string {
	s.t.Helper()
	body := map[string]any{"preview_fingerprint": fingerprint}
	for k, v := range request {
		body[k] = v
	}
	if confirmed != "" {
		body["confirmed_certificate_sha256"] = confirmed
	}
	return s.call(token, http.MethodPost, "/api/v1/lifecycle/endpoint-bindings", body, want, nil)
}

func (s *placeholderSite) count(query string, args ...any) (n int) {
	s.t.Helper()
	if err := s.h.store.WithTenant(s.ctx, s.h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(s.ctx, query, append([]any{s.h.tenant}, args...)...).Scan(&n)
	}); err != nil {
		s.t.Fatal(err)
	}
	return n
}

// enroll answers the question and starts the installation.
func (s *placeholderSite) enroll(name string, pair heldPair) {
	s.t.Helper()
	request := s.request(name)
	request["confirmed_certificate_sha256"] = pair.info.SHA256Fingerprint
	preview := s.preview(request)
	if !preview.Ready {
		s.t.Fatalf("preview with the answer is not ready: %+v", preview)
	}
	delete(request, "confirmed_certificate_sha256")
	s.create(s.operator, request, pair.info.SHA256Fingerprint, preview.Fingerprint, http.StatusCreated)
}

func (s *placeholderSite) claim() (*transport.ClaimedJob, RelayDeployIntent) {
	s.t.Helper()
	if _, err := s.h.srv.DispatchIssuanceOnce(s.ctx); err != nil {
		s.t.Fatal(err)
	}
	claimed := claimOneRenewal(s.t, s.ctx, s.h)
	job := &claimed
	var intent RelayDeployIntent
	if err := json.Unmarshal(job.Payload, &intent); err != nil {
		s.t.Fatal(err)
	}
	return job, intent
}

// sign asks for the certificate as the host does, with the key file of pair.
func (s *placeholderSite) sign(job *transport.ClaimedJob, intent RelayDeployIntent, pair heldPair, name string) error {
	s.t.Helper()
	next, err := crypto.GenerateHostSubjectKey(name, []string{name})
	if err != nil {
		s.t.Fatal(err)
	}
	defer next.Destroy()
	request := &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: next.CSRDER}
	if intent.HeldKey != nil {
		signature, err := crypto.SignHeldKeyProof(pair.key, pair.der, transport.HeldKeyStatement(*intent.HeldKey, job.JobID, job.Attempt, next.CSRDER))
		if err != nil {
			s.t.Fatal(err)
		}
		request.HeldKeyProof = &transport.HeldKeyProof{CertificateDER: pair.der, Signature: signature}
	}
	_, err = s.h.client.SignJobCSR(s.ctx, request)
	return err
}

// A scan has seen the temporary certificate of a web server. The enrollment asks one
// question, queues nothing without the answer, and the host still proves the key.
func TestServedAScannedPlaceholderIsInstalledOnceAPersonSaysItIsTheirs(t *testing.T) {
	s := newPlaceholderSite(t)
	const name = "www.site.test"
	placeholder := placeholderPair(t, name)
	s.report(placeholder, "/srv/tls/"+name+".crt")
	request := s.request(name)

	preview := s.preview(request)
	if preview.Ready || preview.Certificate == nil || !preview.Certificate.SelfSigned || preview.Certificate.Confirmed ||
		preview.Certificate.SHA256 != placeholder.info.SHA256Fingerprint || preview.Certificate.Path != "/srv/tls/"+name+".crt" ||
		!strings.Contains(preview.Certificate.Question, "it signed itself. Is this certificate yours") {
		t.Fatalf("preview = %+v %+v", preview, preview.Certificate)
	}
	refusal := s.create(s.operator, request, "", preview.Fingerprint, http.StatusConflict)
	if !strings.Contains(refusal, "Is this certificate yours") {
		t.Fatalf("refusal = %s", refusal)
	}
	s.create(s.operator, request, strings.Repeat("a", 64), preview.Fingerprint, http.StatusConflict)
	viewer := seedScopedTokenSubject(t, s.h.store, s.h.tenant, "viewer", "identities:read", "certs:read", "connectors:read", "connectors:write", "owners:read")
	s.create(viewer, request, placeholder.info.SHA256Fingerprint, preview.Fingerprint, http.StatusForbidden)
	if n := s.count(`SELECT count(*) FROM identities WHERE tenant_id = $1 AND name = $2`, name); n != 0 {
		t.Fatalf("%d identities exist after refusals", n)
	}

	// The host reports another certificate after the answer: the question is about that one.
	request["confirmed_certificate_sha256"] = placeholder.info.SHA256Fingerprint
	answered := s.preview(request)
	if !answered.Ready || !strings.Contains(strings.Join(answered.Changes, " "), "Confirmed as yours") {
		t.Fatalf("answered preview = %+v", answered)
	}
	delete(request, "confirmed_certificate_sha256")
	other := placeholderPair(t, name)
	s.report(other, "/srv/tls/"+name+".crt")
	changed := s.create(s.operator, request, placeholder.info.SHA256Fingerprint, answered.Fingerprint, http.StatusConflict)
	if !strings.Contains(changed, other.info.SHA256Fingerprint) {
		t.Fatalf("the refusal does not ask about the new certificate: %s", changed)
	}
	s.report(placeholder, "/srv/tls/"+name+".crt")
	s.enroll(name, placeholder)

	job, intent := s.claim()
	if intent.HeldKey == nil || intent.HeldKey.CertificateSHA256 != placeholder.info.SHA256Fingerprint || intent.HeldKey.IssuerSignatureRequired {
		t.Fatalf("demand = %+v, want the proof of the confirmed certificate without its issuer", intent.HeldKey)
	}
	if err := s.sign(job, intent, other, name); !transport.IsHeldKeyRefused(err) {
		t.Fatalf("a proof with another key: %v", err)
	}
	if err := s.sign(job, intent, placeholder, name); err != nil {
		t.Fatalf("the host that holds the key of the confirmed certificate: %v", err)
	}
}

// The host changes its report between the enrollment and the job: the answer says nothing
// about the new certificate, the refusal is a question, and Try again asks it.
func TestServedAChangedPlaceholderIsAskedAgain(t *testing.T) {
	s := newPlaceholderSite(t)
	const name = "api.site.test"
	placeholder := placeholderPair(t, name)
	s.report(placeholder, "/srv/tls/"+name+".crt")
	s.enroll(name, placeholder)
	other := placeholderPair(t, name)
	s.report(other, "/srv/tls/"+name+".crt")

	job, intent := s.claim()
	if intent.HeldKey == nil || intent.HeldKey.CertificateSHA256 != other.info.SHA256Fingerprint || !intent.HeldKey.IssuerSignatureRequired {
		t.Fatalf("demand = %+v, want the new certificate with its issuer", intent.HeldKey)
	}
	if err := s.sign(job, intent, other, name); !transport.IsHeldKeyRefused(err) {
		t.Fatalf("a certificate that nobody answered about: %v", err)
	}
	if result, err := s.h.client.ReportJobResult(s.ctx, s.h.report(t, job.JobID, job.Attempt, transport.JobOutcomeFailed, transport.HostHeldKeyRefusedDetail, "")); err != nil || !result.Accepted {
		t.Fatalf("failure report: %v %v", result, err)
	}

	var home struct {
		Refused []struct {
			IdentityID string `json:"identity_id"`
			Detail     string `json:"detail"`
			Ended      bool   `json:"ended"`
			Question   bool   `json:"question"`
		} `json:"installations_refused"`
	}
	body := s.call(s.operator, http.MethodGet, "/api/v1/home/attention", nil, http.StatusOK, &home)
	if len(home.Refused) != 1 || !home.Refused[0].Ended || !home.Refused[0].Question || !strings.HasPrefix(home.Refused[0].Detail, "the host holds the key of the certificate that it reported, but no authority that you know signed it") {
		t.Fatalf("home = %s", body)
	}
	deliveries := s.call(s.operator, http.MethodGet, "/api/v1/connectors/deliveries", nil, http.StatusOK, nil)
	if !strings.Contains(deliveries, "choose Try again and confirm that it is yours") || strings.Contains(deliveries, "security incident until") {
		t.Fatalf("delivery history = %s", deliveries)
	}
	id := home.Refused[0].IdentityID

	// The same failed installation counts everywhere a number is read.
	view := s.call(s.operator, http.MethodGet, "/api/v1/identities/"+id+"/application", nil, http.StatusOK, nil)
	listed := s.call(s.operator, http.MethodGet, "/api/v1/identities?limit=50", nil, http.StatusOK, nil)
	for what, body := range map[string]string{"application view": view, "identity list": listed} {
		if !strings.Contains(body, `"install_refusal"`) || !strings.Contains(body, `"ended":true`) || strings.Contains(body, "tried again by itself") {
			t.Fatalf("%s = %s", what, body)
		}
	}
	health, err := s.h.store.RenewalHealth(s.ctx, time.Now())
	if err != nil || health.Uninstalled < 1 {
		t.Fatalf("monitoring counts %+v %v", health, err)
	}

	// Enrolling again continues the same installation, after the same question.
	again := s.request(name)
	preview := s.preview(again)
	if preview.Ready || preview.Certificate == nil || preview.Certificate.SHA256 != other.info.SHA256Fingerprint {
		t.Fatalf("preview of enrolling again = %+v %+v", preview, preview.Certificate)
	}

	path := "/api/v1/identities/" + id + "/issuance-retry"
	refused := s.call(s.operator, http.MethodPost, path, map[string]any{"reason": "try again"}, http.StatusConflict, nil)
	if !strings.Contains(refused, "Is this certificate yours") {
		t.Fatalf("retry without the answer = %s", refused)
	}
	s.call(s.operator, http.MethodPost, path, map[string]any{"reason": "try again", "confirmed_certificate_sha256": other.info.SHA256Fingerprint}, http.StatusAccepted, nil)
	job, intent = s.claim()
	if intent.HeldKey == nil || intent.HeldKey.CertificateSHA256 != other.info.SHA256Fingerprint || intent.HeldKey.IssuerSignatureRequired {
		t.Fatalf("demand after Try again = %+v", intent.HeldKey)
	}
	after, err := s.h.store.RenewalHealth(s.ctx, time.Now())
	if err != nil || after.Uninstalled != health.Uninstalled-1 {
		t.Fatalf("monitoring still counts the ended installation: %+v %v", after, err)
	}
	body = s.call(s.operator, http.MethodGet, "/api/v1/home/attention", nil, http.StatusOK, &struct{}{})
	if strings.Contains(body, "installations_refused") {
		t.Fatalf("home still shows the ended installation: %s", body)
	}
	if err := s.sign(job, intent, other, name); err != nil {
		t.Fatalf("after the answer: %v", err)
	}
}
