// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/ca/vaultpki"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	boundaryca "trstctl.com/trstctl/internal/crypto/ca"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// The simulated audit device returns deterministic comparisons for public
// inputs. The PKI signs the actual approved CSR with a test authority.
type vaultRecoveryLab struct {
	mu                                     sync.Mutex
	t                                      *testing.T
	authority                              *boundaryca.Authority
	calls                                  atomic.Int64
	device                                 vaultpki.RecoveryConfig
	dir, serial, result, issuer, reference string
	revoked                                atomic.Bool
	returnSignature                        bool
}

func recoveryFixtureHash(value string) string {
	return "hmac-sha256:" + crypto.SHA256Hex([]byte(value))
}

func newVaultRecoveryLab(t *testing.T) *vaultRecoveryLab {
	t.Helper()
	auth, err := boundaryca.NewAuthority("Recovery test issuer")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(auth.Destroy)
	dir := t.TempDir()
	return &vaultRecoveryLab{t: t, authority: auth, dir: dir, device: vaultpki.RecoveryConfig{Directory: dir, Device: "file", AccessorHMAC: recoveryFixtureHash("original caller")}}
}

func (l *vaultRecoveryLab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var payload map[string]string
	if r.Method == http.MethodPost {
		if json.NewDecoder(r.Body).Decode(&payload) != nil {
			l.t.Error("bad issuer input")
			w.WriteHeader(400)
			return
		}
	}
	if r.Header.Get("X-Vault-Token") != "local-fixture-only" {
		l.t.Error("unexpected caller")
		w.WriteHeader(403)
		return
	}
	data := map[string]any{}
	switch {
	case r.URL.Path == "/v1/pki/sign/orders" && r.Method == http.MethodPost:
		if l.calls.Add(1) != 1 {
			l.t.Error("duplicate signature")
			w.WriteHeader(409)
			return
		}
		csr, _ := pem.Decode([]byte(payload["csr"]))
		if csr == nil {
			l.t.Error("missing CSR")
			w.WriteHeader(400)
			return
		}
		issued, err := l.authority.IssueFromCSR(csr.Bytes, 48*time.Hour)
		if err != nil {
			l.t.Error(err)
			return
		}
		leaf, rest := pem.Decode(issued.CertificatePEM)
		if leaf == nil {
			l.t.Error("missing leaf")
			return
		}
		l.result = string(pem.EncodeToMemory(leaf))
		l.issuer = string(rest)
		serial := issued.Serial
		if len(serial)%2 != 0 {
			serial = "0" + serial
		}
		var pairs []string
		for i := 0; i < len(serial); i += 2 {
			pairs = append(pairs, serial[i:i+2])
		}
		l.serial = strings.Join(pairs, ":")
		l.reference = r.Header.Get("X-Correlation-Id")
		if len(l.reference) != 75 || strings.ContainsAny(l.reference, "/\\") {
			l.t.Error("invalid reference")
			return
		}
		fields := map[string]string{}
		for k, v := range payload {
			fields[k] = recoveryFixtureHash(v)
		}
		entry := map[string]any{
			"time": time.Now().UTC(), "type": "request", "auth": map[string]any{"accessor": l.device.AccessorHMAC, "policy_results": map[string]bool{"allowed": true}},
			"request": map[string]any{"id": "6c60efde-2106-4908-9d02-40c7e49ad4d3", "operation": "update", "path": "pki/sign/orders", "mount_type": "pki", "mount_point": "pki/", "mount_accessor": "pki_fixture", "client_token_accessor": l.device.AccessorHMAC, "namespace": map[string]string{"id": "root"}, "headers": map[string][]string{"x-correlation-id": {l.reference}}, "data": fields},
		}
		request, err := json.Marshal(entry)
		if err != nil {
			l.t.Error(err)
			return
		}
		entry["type"] = "response"
		entry["response"] = map[string]any{"mount_type": "pki", "mount_accessor": "pki_fixture", "data": map[string]any{"certificate": recoveryFixtureHash(l.result), "serial_number": recoveryFixtureHash(l.serial), "issuing_ca": recoveryFixtureHash(l.issuer), "expiration": issued.NotAfter.Unix()}}
		response, err := json.Marshal(entry)
		if err != nil {
			l.t.Error(err)
			return
		}
		if err := os.WriteFile(filepath.Join(l.dir, l.reference+".held"), []byte(l.serial+"\n"+string(request)+"\n"+string(response)+"\n"), 0600); err != nil {
			l.t.Error(err)
			return
		}
		if !l.returnSignature {
			panic(http.ErrAbortHandler)
		}
		data["certificate"] = l.result
		data["issuing_ca"] = l.issuer
		data["serial_number"] = l.serial
	case r.Method == "POST" && r.URL.Path == "/v1/sys/audit-hash/file":
		data["hash"] = recoveryFixtureHash(payload["input"])
	case r.Method == "GET" && r.URL.Path == "/v1/pki/cert/"+l.serial:
		data["certificate"] = l.result
		data["revocation_time"] = 0
		if l.revoked.Load() {
			data["revocation_time"] = 1
		}
	case r.Method == "GET" && r.URL.Path == "/v1/pki/cert/ca_chain":
		data["certificate"] = l.issuer
		data["ca_chain"] = l.issuer
		data["revocation_time"] = 0
	default:
		l.t.Error("unexpected issuer operation")
		w.WriteHeader(404)
		return
	}
	if err := json.NewEncoder(w).Encode(map[string]any{"data": data}); err != nil {
		l.t.Error(err)
	}
}

func TestServedVaultRecoveryOfLostReply(t *testing.T) {
	for _, mode := range []string{"success", "revoked", "replaced"} {
		t.Run(mode, func(t *testing.T) { checkVaultReadback(t, mode) })
	}
}

func checkVaultReadback(t *testing.T, mode string) {
	lab := newVaultRecoveryLab(t)
	up := httptest.NewTLSServer(lab)
	defer up.Close()
	h := setupVaultRecovery(t, lab, up)
	tenant, ctx, srv := h.tenant, t.Context(), h.srv
	owner, requester, issuer, opened, id := submitExternalSigningRequest(t, h)
	key := orchestrator.IssuanceRequestIssueIdempotencyKey(opened.ID)
	base := "/api/v1/identities/" + id
	reader := seedScopedToken(t, h.store, tenant, "identities:read", "certs:read")
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	lab.mu.Lock()
	ref, leaf := lab.reference, lab.result
	lab.mu.Unlock()
	if lab.calls.Load() != 1 {
		t.Fatalf("no upstream call count=%d", lab.calls.Load())
	}
	box := orchestrator.NewOutbox(h.store, orchestrator.WithMaxAttempts(2), orchestrator.WithNow(func() time.Time { return time.Now().Add(time.Hour) }))
	dispatch := func() {
		for _, d := range []string{"external-ca.issue", "ca.issue"} {
			did, err := box.DispatchOneScoped(ctx, h.srv.obHandler, orchestrator.DestinationScope{IncludeDestinations: []string{d}})
			if err != nil || !did {
				t.Fatalf("dispatch %s: %v %v", d, did, err)
			}
		}
	}
	dispatch()
	check := func(want string, allowed bool) {
		t.Helper()
		st, b := secretsReq(t, h, "GET", base+"/issuance-result?request_key="+url.QueryEscape(key), reader, nil)
		var result struct {
			State   string
			Failure string `json:"issuance_failure_code"`
			Cert    string `json:"certificate_pem"`
			Retry   struct {
				Allowed bool
				Reason  string
			}
		}
		if st != 200 || json.Unmarshal(b, &result) != nil {
			t.Fatalf("issuance state %d", st)
		}
		t.Logf("state %s retry=%t failure=%s", result.State, result.Retry.Allowed, result.Failure)
		if result.State != want || result.Retry.Allowed != allowed || lab.calls.Load() != 1 {
			t.Fatalf("unexpected state (diagnostic prefix %.40s)", result.Retry.Reason)
		}
		if want == "issued" && !strings.HasPrefix(result.Cert, leaf) {
			t.Error("certificate differs from Vault")
		}
		if want != "issued" && result.Cert != "" {
			t.Error("premature certificate")
		}
	}
	var eventID string
	retry := func(who, k string, want int) {
		t.Helper()
		st, reply := secretsReqKey(t, h, "POST", base+"/issuance-retry", who, k, map[string]any{"request_key": key, "reason": "Recover the original signed result after receipt verification"})
		if st != want {
			t.Fatalf("retry got %d want %d", st, want)
		}
		if st == http.StatusAccepted {
			var response struct {
				RetryEventID string `json:"retry_event_id"`
			}
			if json.Unmarshal(reply, &response) != nil || response.RetryEventID == "" {
				t.Fatal("missing audit reference")
			}
			if eventID != "" && eventID != response.RetryEventID {
				t.Fatal("a repeated grant created another audit record")
			}
			eventID = response.RetryEventID
			ev, found, err := h.log.EventByID(ctx, eventID)
			if err != nil || !found || ev.TenantID != tenant {
				t.Fatal("no matching grant in event log")
			}
			var proof store.FirstIssuanceRetryReceipt
			if json.Unmarshal(ev.Data, &proof) != nil || proof.IdentityID != id || proof.RequestKey != key || proof.Vault == nil || proof.OutboxRef < tenantview.RefBase || proof.Vault.OutboxRef < tenantview.RefBase || proof.Vault.OutboxRef == proof.OutboxRef || proof.Vault.Attempts != 2 || proof.ProofKind != store.VaultSignedReceipt {
				t.Fatal("recovery event must bind two distinct tenant-scoped references")
			}
			if strings.Contains(string(ev.Data), lab.device.AccessorHMAC) || strings.Contains(string(ev.Data), ":external-ca:") || strings.Contains(string(ev.Data), ref) {
				t.Fatal("grant disclosed issuer information")
			}
		}
	}
	type snapshot struct {
		Status    string
		ID        string
		Issuer    struct{ ID string }
		By        string `json:"decided_by"`
		At        string `json:"decided_at"`
		Requester string
		Identity  string `json:"identity_id"`
		Issued    string `json:"issued_at"`
	}
	st0, b0 := secretsReq(t, h, "GET", "/api/v1/issuance-requests/"+opened.ID, requester, nil)
	var before snapshot
	if st0 != 200 || json.Unmarshal(b0, &before) != nil || before.Status != "approved" || before.Issuer.ID != "request-external-ca" || before.By == "" || before.Requester == "" || before.At == "" || before.Identity != id || before.Issued != "" {
		t.Fatal("initial approval incomplete")
	}
	check("failed", false)
	retry(issuer, "missing-proof", 409)
	if err := os.Rename(filepath.Join(lab.dir, ref+".held"), filepath.Join(lab.dir, ref+".jsonl")); err != nil {
		t.Fatal(err)
	}
	check("failed", true)
	retry(reader, "not-authorized", 403)
	retry(issuer, "recover-me", 202)
	retry(issuer, "recover-me", 202)
	if mode != "success" {
		if mode == "revoked" {
			lab.revoked.Store(true)
		} else {
			root, err := os.OpenRoot(lab.dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			file := ref + ".jsonl"
			original, err := root.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if err := root.WriteFile(file, append([]byte("00:"), original...), 0600); err != nil {
				t.Fatal(err)
			}
		}
		dispatch()
		status, b := secretsReq(t, h, "GET", base+"/issuance-result?request_key="+url.QueryEscape(key), reader, nil)
		var failed struct {
			State string
			Cert  string `json:"certificate_pem"`
		}
		if status != 200 || json.Unmarshal(b, &failed) != nil || failed.State != "failed" || failed.Cert != "" || lab.calls.Load() != 1 {
			t.Fatalf("unsafe recovery %d %s", status, failed.State)
		}
		retry(issuer, "recover-me", 202)
		if did, err := box.DispatchOneScoped(ctx, srv.obHandler, orchestrator.DestinationScope{IncludeDestinations: []string{"external-ca.issue"}}); err != nil || did {
			t.Fatal("replay refunded a consumed recovery attempt")
		}
		return
	}
	dispatch()
	check("issued", false)
	retry(issuer, "recover-me", 202)
	retry(issuer, "different-attempt", 409)
	st, b := secretsReq(t, h, "GET", "/api/v1/issuance-requests/"+opened.ID, requester, nil)
	var approval snapshot
	if st != 200 || json.Unmarshal(b, &approval) != nil || approval.Status != "issued" || approval.Issued == "" || approval.ID != before.ID || approval.Identity != before.Identity || approval.By != before.By || approval.At != before.At || approval.Requester != before.Requester || approval.Issuer != before.Issuer {
		t.Fatalf("approval changed or not completed %d %s", st, approval.Status)
	}
	certs, err := h.store.ListActiveIssuedCertificatesForIdentity(ctx, h.tenant, owner, "request-ca.payments.test")
	if err != nil || len(certs) != 1 {
		t.Fatal("unexpected leaf count", len(certs))
	}
	checkSigningPreview(t, h, issuer, id, "issued")
	if lab.calls.Load() != 1 {
		t.Fatal("signed twice")
	}
	t.Log("one exact issuer leaf, original approval, unauthorized 403, repeated key replay, new key conflict")
}

func setupVaultRecovery(t *testing.T, lab *vaultRecoveryLab, up *httptest.Server) *servedHarness {
	t.Helper()
	cert := filepath.Join(lab.dir, "trust.pem")
	token := filepath.Join(lab.dir, "fixture.token")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("local-fixture-only"), 0600); err != nil {
		t.Fatal(err)
	}
	c, tenant := claimedLab(t)
	deps := c.deps
	rec := config.VaultRecoveryConfig(lab.device)
	item := config.ExternalCAConfig{ID: "request-external-ca", Type: "vaultpki", Name: "Orders Vault", TenantID: tenant, Endpoint: up.URL, Mount: "pki", Role: "orders", BearerTokenRef: "file:" + token, VaultRecovery: &rec, Network: config.ExternalCANetworkConfig{AllowPrivateEndpoint: true, PrivateEgressCIDRs: []string{"127.0.0.1/32"}, RootCAFile: cert}}
	ctx := t.Context()
	var err error
	deps.ExternalCAs, err = externalCAsFromConfig(ctx, []config.ExternalCAConfig{item}, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := Build(ctx, deps)
	if err != nil {
		t.Fatal(err)
	}
	cleanupServedServer(t, srv)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	h := &servedHarness{srv: srv, ts: ts, tenant: tenant, log: c.h.log, store: c.h.store}

	return h
}

// The simulated authority refuses the original request before it reaches
// the signing key. A different reference is required on the sole retry.
type refusalFixture struct {
	lab   *vaultRecoveryLab
	mode  string
	posts atomic.Int64
	mu    sync.Mutex
	ref   string
}

func (f *refusalFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/pki/sign/orders" || r.Method != "POST" {
		f.lab.ServeHTTP(w, r)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.posts.Add(1)
	l := f.lab
	ref := r.Header.Get("X-Correlation-Id")
	if n > 2 || len(ref) != 75 || strings.ContainsAny(ref, `/\`) || ref == f.ref || r.Header.Get("X-Vault-Token") != "local-fixture-only" {
		l.t.Error("unexpected, duplicate or unbound signing request")
		w.WriteHeader(409)
		return
	}
	if n == 2 && f.mode != "refused-twice" {
		l.ServeHTTP(w, r)
		return
	}
	f.ref = ref
	var inputs map[string]string
	if json.NewDecoder(r.Body).Decode(&inputs) != nil || len(inputs) != 4 {
		l.t.Error("bad request")
		w.WriteHeader(500)
		return
	}
	for k, v := range inputs {
		inputs[k] = recoveryFixtureHash(v)
	}
	if f.mode == "wrong-input" {
		inputs["ttl"] = recoveryFixtureHash("119s")
	}
	entry := map[string]any{
		"time": time.Now().UTC(), "type": "request", "auth": map[string]any{"accessor": l.device.AccessorHMAC, "policy_results": map[string]bool{"allowed": true}},
		"request": map[string]any{"id": "a4d51d9e-df7b-4499-9d87-a1c007e5b674", "operation": "update", "path": "pki/sign/orders", "mount_type": "pki", "mount_point": "pki/", "mount_accessor": "pki_fixture", "client_token_accessor": l.device.AccessorHMAC, "namespace": map[string]string{"id": "root"}, "headers": map[string][]string{"x-correlation-id": {ref}}, "data": inputs}}
	cause := "role requires keys of type rsa"
	if f.mode == "unknown" {
		cause = "issuer connection lost"
	}
	request, err := json.Marshal(entry)
	if err != nil {
		l.t.Error(err)
		return
	}
	entry["type"] = "response"
	entry["response"] = map[string]any{"mount_type": "pki", "mount_accessor": "pki_fixture", "data": map[string]string{"error": recoveryFixtureHash(cause)}}
	response, err := json.Marshal(entry)
	if err != nil {
		l.t.Error(err)
		return
	}
	window := "original.window"
	if n == 2 {
		window = "retry.window"
	}
	if err := os.WriteFile(filepath.Join(l.dir, window), []byte(string(request)+"\n"+string(response)+"\n"), 0600); err != nil {
		l.t.Error(err)
		return
	}
	w.WriteHeader(http.StatusBadRequest)
	if err := json.NewEncoder(w).Encode(map[string]any{"errors": []string{cause}}); err != nil {
		l.t.Error(err)
	}
}

func TestServedVaultRefusalRequiresExplicitGrant(t *testing.T) {
	for _, mode := range []string{"success", "reply-lost", "unknown", "wrong-input", "changed", "refused-twice"} {
		t.Run(mode, func(t *testing.T) {
			lab := newVaultRecoveryLab(t)
			lab.returnSignature = mode != "reply-lost"
			fixture := &refusalFixture{lab: lab, mode: mode}
			up := httptest.NewTLSServer(fixture)
			defer up.Close()
			h := setupVaultRecovery(t, lab, up)
			ctx := t.Context()
			owner, requester, issuer, opened, id := submitExternalSigningRequest(t, h)
			issueOnly := seedScopedToken(t, h.store, h.tenant, "certs:issue", "certs:read")
			key := orchestrator.IssuanceRequestIssueIdempotencyKey(opened.ID)
			base := "/api/v1/identities/" + id
			if err := h.srv.Drain(ctx); err != nil {
				t.Fatal(err)
			}
			box := orchestrator.NewOutbox(h.store, orchestrator.WithMaxAttempts(2), orchestrator.WithNow(func() time.Time { return time.Now().Add(time.Hour) }))
			dispatch := func() {
				t.Helper()
				for _, d := range []string{"external-ca.issue", "ca.issue"} {
					did, err := box.DispatchOneScoped(ctx, h.srv.obHandler, orchestrator.DestinationScope{IncludeDestinations: []string{d}})
					if err != nil || !did {
						t.Fatalf("dispatch %s %v %v", d, did, err)
					}
				}
			}
			dispatch()
			check := func(want string, allowed bool) string {
				t.Helper()
				st, b := secretsReq(t, h, "GET", base+"/issuance-result?request_key="+url.QueryEscape(key), issuer, nil)
				var state struct {
					State   string
					Cert    string `json:"certificate_pem"`
					Failure string `json:"issuance_failure_code"`
					Retry   struct {
						Allowed bool
						Pin     string `json:"vault_refusal_sha256"`
						Reason  string
					}
				}
				if st != 200 || json.Unmarshal(b, &state) != nil || state.State != want || state.Retry.Allowed != allowed {
					t.Fatalf("status %d state %s failure %s allowed %t detail %.80s", st, state.State, state.Failure, state.Retry.Allowed, state.Retry.Reason)
				}
				if (state.Cert != "") != (want == "issued") {
					t.Fatal("wrong certificate visibility")
				}
				return state.Retry.Pin
			}
			type observation struct {
				ID, Status, Requester string
				By                    string `json:"decided_by"`
				At                    string `json:"decided_at"`
				Identity              string `json:"identity_id"`
				Ref                   string `json:"vault_audit_reference"`
				Issuer                struct{ ID string }
			}
			snapshot := func() observation {
				t.Helper()
				var snap observation
				st, b := secretsReq(t, h, "GET", "/api/v1/issuance-requests/"+opened.ID, requester, nil)
				if st != 200 || json.Unmarshal(b, &snap) != nil || snap.ID != opened.ID || snap.Identity != id || snap.Issuer.ID != "request-external-ca" || snap.By == "" || snap.At == "" || snap.Requester == "" {
					t.Fatalf("wrong approval %d", st)
				}
				return snap
			}
			grant := func(actor, token, pin string, want int) string {
				t.Helper()
				body := map[string]any{"request_key": key, "reason": "Repaired the selected Vault role and checked the evidence"}
				if pin != "" {
					body["vault_refusal_sha256"] = pin
				}
				st, b := secretsReqKey(t, h, "POST", base+"/issuance-retry", actor, token, body)
				if st != want {
					t.Fatalf("grant %s HTTP %d expected %d", token, st, want)
				}
				var result struct {
					ID string `json:"retry_event_id"`
				}
				if st == 202 && (json.Unmarshal(b, &result) != nil || result.ID == "") {
					t.Fatal("missing grant event")
				}
				return result.ID
			}
			stage := func(ref, window string) {
				t.Helper()
				snap := vaultpki.AuditSnapshot{Directory: lab.dir, Mount: "pki", Role: "orders", Reference: ref, AccessorHMAC: lab.device.AccessorHMAC, Refusal: true}
				if err := snap.Prepare(filepath.Join(lab.dir, window)); err != nil {
					t.Fatal(err)
				}
			}
			before := snapshot()
			fixture.mu.Lock()
			original := fixture.ref
			fixture.mu.Unlock()
			if original == "" || before.Ref != original || before.Status != "approved" || fixture.posts.Load() != 1 || lab.calls.Load() != 0 {
				t.Fatal("original refusal was repeated or mislabeled")
			}
			check("failed", false)
			stage(original, "original.window")
			pin := check("failed", true)
			if len(pin) != 64 {
				t.Fatal("missing evidence binding")
			}
			grant(issuer, "no-consent", "", 409)
			grant(issuer, "bad-consent", "invalid", 400)
			grant(issuer, "stale-consent", strings.Repeat("0", 64), 409)
			grant(issueOnly, "missing-permission", pin, 403)
			st, b := secretsReq(t, h, "GET", base+"/issuance-result?request_key="+url.QueryEscape(key), issueOnly, nil)
			var restricted struct {
				Retry struct {
					Allowed bool
					Reason  string
					Pin     string `json:"vault_refusal_sha256"`
				}
			}
			if st != 200 || json.Unmarshal(b, &restricted) != nil || restricted.Retry.Allowed || restricted.Retry.Pin != "" || !strings.Contains(restricted.Retry.Reason, "identity write") {
				t.Fatal("readiness exposed signing to a restricted issuer")
			}
			first := grant(issuer, "authorize-one", pin, 202)
			if grant(issuer, "authorize-one", pin, 202) != first {
				t.Fatal("duplicate grant")
			}
			grant(issuer, "other-key", pin, 409)
			if mode == "changed" {
				if err := os.Rename(filepath.Join(lab.dir, original+".jsonl"), filepath.Join(lab.dir, original+".moved")); err != nil {
					t.Fatal(err)
				}
			}
			dispatch()
			if mode == "wrong-input" || mode == "unknown" || mode == "changed" {
				if fixture.posts.Load() != 1 || lab.calls.Load() != 0 {
					t.Fatal("signed despite inconclusive evidence")
				}
				if snapshot().Status != "approved" {
					t.Fatal("unconfirmed attempt reported as issued")
				}
				if mode == "changed" {
					if err := os.Rename(filepath.Join(lab.dir, original+".moved"), filepath.Join(lab.dir, original+".jsonl")); err != nil {
						t.Fatal(err)
					}
					if check("failed", true) != pin {
						t.Fatal("original refusal was lost during an evidence outage")
					}
				}
				return
			}
			if fixture.posts.Load() != 2 {
				t.Fatalf("expected refusal plus one request, got %d", fixture.posts.Load())
			}
			if mode == "reply-lost" || mode == "refused-twice" {
				after := snapshot()
				fixture.mu.Lock()
				second := fixture.ref
				fixture.mu.Unlock()
				if mode == "reply-lost" {
					lab.mu.Lock()
					second = lab.reference
					lab.mu.Unlock()
				}
				if after.Status != "approved" || after.Ref != second || after.Ref == original {
					t.Fatal("follow-up must reference only the second attempt")
				}
				check("failed", false)
				grant(issuer, "no-third", pin, 409)
				if mode == "refused-twice" {
					stage(second, "retry.window")
					check("failed", false)
					grant(issuer, "no-third-after-proof", pin, 409)
					if lab.calls.Load() != 0 || fixture.posts.Load() != 2 {
						t.Fatal("unexpected third attempt")
					}
					return
				}
				if err := os.Rename(filepath.Join(lab.dir, second+".held"), filepath.Join(lab.dir, second+".jsonl")); err != nil {
					t.Fatal(err)
				}
				if check("failed", true) != "" {
					t.Fatal("readback could authorize signing")
				}
				grant(issuer, "wrong-intent", pin, 409)
				grant(issuer, "read-second", "", 202)
				dispatch()
			}
			check("issued", false)
			grant(issuer, "authorize-one", pin, 202)
			grant(issuer, "additional", pin, 409)
			after := snapshot()
			if after.By != before.By || after.At != before.At || after.Requester != before.Requester || after.Status != "issued" || after.Ref != "" {
				t.Fatal("approval changed or never completed")
			}
			certs, err := h.store.ListActiveIssuedCertificatesForIdentity(ctx, h.tenant, owner, "request-ca.payments.test")
			if err != nil || len(certs) != 1 || lab.calls.Load() != 1 || fixture.posts.Load() != 2 {
				t.Fatal("expected one certificate after one authorized retry")
			}
		})
	}
}
