// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

func pkiEngineCSR(t *testing.T, commonName string) string {
	t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	der, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: commonName, DNSNames: []string{commonName}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

type pkiEngineAnswer struct {
	Errors []string `json:"errors"`
	Data   struct {
		Certificate  string `json:"certificate"`
		SerialNumber string `json:"serial_number"`
		PrivateKey   string `json:"private_key"`
		Keys         []string
	} `json:"data"`
	Warnings []string `json:"warnings"`
}

func pkiEngineSign(t *testing.T, h *servedHarness, token, idemKey, path string, body any) (int, pkiEngineAnswer) {
	t.Helper()
	status, raw := secretsReqKey(t, h, http.MethodPost, path, token, idemKey, body)
	var answer pkiEngineAnswer
	if err := json.Unmarshal(raw, &answer); err != nil && status < 300 {
		t.Fatalf("decode %s: %v (%s)", path, err, raw)
	}
	if answer.Errors == nil && status >= 300 {
		answer.Errors = []string{string(raw)}
	}
	return status, answer
}

// The role of the secret store's PKI engine is the certificate rule of that name.
func TestServedPKIEngineIssuesUnderCertificateRules(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	app := seedScopedToken(t, h.store, h.tenant, "secrets:read", "secrets:write", "certs:issue")
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "rule-admin", "profiles:read", "profiles:write", "secrets:read", "secrets:write", "certs:issue", "certs:read")

	// Without any rule there is nothing to go around: it works, and says so.
	status, answer := pkiEngineSign(t, h, app, "no-rule", "/v1/pki/sign/anything", map[string]any{"csr": pkiEngineCSR(t, "before.other.test"), "ttl": "1h"})
	if status != http.StatusOK || len(answer.Warnings) != 1 || !strings.Contains(answer.Warnings[0], "no certificate rule") {
		t.Fatalf("organization without rules = %d %+v", status, answer)
	}

	createServedProfileVersion(t, h, admin, "web-24h", map[string]any{
		"allowed_dns_suffixes": []string{"dev.test"}, "allowed_ekus": []string{"serverAuth"}, "max_validity": "24h",
	})

	for i, name := range []string{"bank.example.com", "*.example.com", "localhost"} {
		for _, path := range []string{"/v1/pki/sign/web-24h", "/api/v1/secrets/pki", "/api/v1/secrets/pki/preview"} {
			body := map[string]any{"csr": pkiEngineCSR(t, name)}
			if strings.HasPrefix(path, "/api/") {
				body = map[string]any{"csr_pem": pkiEngineCSR(t, name), "role": "web-24h", "ttl_seconds": 900}
			}
			status, answer := pkiEngineSign(t, h, app, "refused-"+string(rune('a'+i))+path, path, body)
			if status < 400 || status >= 500 || !strings.Contains(strings.Join(answer.Errors, " "), "DNS") {
				t.Fatalf("%s for %s = %d %v, want the rule's refusal", path, name, status, answer.Errors)
			}
		}
		status, answer := pkiEngineSign(t, h, app, "refused-issue-"+name, "/v1/pki/issue/web-24h", map[string]any{"common_name": name})
		if status != http.StatusBadRequest {
			t.Fatalf("pki/issue for %s = %d %v", name, status, answer.Errors)
		}
	}

	// The upgrade names the organizations and what their clients got.
	notices, err := pkiEngineNotices(t.Context(), h.store, time.Now())
	if err != nil || len(notices) != 1 || notices[0].Code != "pki_engine_needs_rules" ||
		!strings.Contains(notices[0].Detail, "before.other.test") || !strings.Contains(notices[0].Detail, "web-24h") {
		t.Fatalf("upgrade notices = %+v, %v", notices, err)
	}

	// An unknown role is refused; only a reader of rules learns their names.
	status, answer = pkiEngineSign(t, h, app, "unknown", "/v1/pki/sign/does-not-exist", map[string]any{"csr": pkiEngineCSR(t, "a.dev.test")})
	if status != http.StatusBadRequest || !strings.Contains(answer.Errors[0], "unknown role: does-not-exist") || strings.Contains(answer.Errors[0], "web-24h") {
		t.Fatalf("unknown role for a caller without profiles:read = %d %v", status, answer.Errors)
	}
	status, answer = pkiEngineSign(t, h, admin, "unknown-admin", "/v1/pki/sign/does-not-exist", map[string]any{"csr": pkiEngineCSR(t, "a.dev.test")})
	if status != http.StatusBadRequest || !strings.Contains(answer.Errors[0], "web-24h") {
		t.Fatalf("unknown role for a reader of rules = %d %v", status, answer.Errors)
	}

	// The rule shortens the lifetime and sets the usages.
	status, answer = pkiEngineSign(t, h, app, "good", "/v1/pki/sign/web-24h", map[string]any{"csr": pkiEngineCSR(t, "app.dev.test"), "ttl": "48h"})
	if status != http.StatusOK || len(answer.Warnings) != 1 {
		t.Fatalf("allowed request = %d %+v", status, answer)
	}
	block, _ := pem.Decode([]byte(answer.Data.Certificate))
	info, err := certinfo.Inspect(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if life := info.NotAfter.Sub(info.NotBefore); life > 25*time.Hour || !slices.Equal(info.ExtKeyUsages, []string{"serverAuth"}) {
		t.Fatalf("certificate under the rule lasts %s with usages %v", life, info.ExtKeyUsages)
	}
	inventory, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, info.SHA256Fingerprint)
	if err != nil || inventory.IssuanceProfile != "web-24h" || inventory.Source != "issued" {
		t.Fatalf("inventory = %+v, %v", inventory, err)
	}
	status, answer = pkiEngineSign(t, h, app, "good-issue", "/v1/pki/issue/web-24h", map[string]any{"common_name": "svc.dev.test"})
	if status != http.StatusOK || !strings.Contains(answer.Data.PrivateKey, "PRIVATE KEY") {
		t.Fatalf("server-side key under the rule = %d %v", status, answer.Errors)
	}
	// The only rule applies when the native API names none.
	status, answer = pkiEngineSign(t, h, app, "native-good", "/api/v1/secrets/pki", map[string]any{"csr_pem": pkiEngineCSR(t, "native.dev.test"), "ttl_seconds": 900})
	if status != http.StatusCreated {
		t.Fatalf("native request = %d %v", status, answer.Errors)
	}

	status, raw := secretsReq(t, h, "LIST", "/v1/pki/roles", admin, nil)
	if status != http.StatusOK || !bytes.Contains(raw, []byte(`"keys":["web-24h"]`)) {
		t.Fatalf("list roles = %d %s", status, raw)
	}
	status, raw = secretsReq(t, h, http.MethodGet, "/v1/pki/roles/web-24h", admin, nil)
	if status != http.StatusOK || !bytes.Contains(raw, []byte(`"allowed_domains":["dev.test"]`)) || !bytes.Contains(raw, []byte(`"max_ttl":86400`)) {
		t.Fatalf("read role = %d %s", status, raw)
	}

	// A rule that waits for a second person makes the engine wait too.
	ruleReviewer := seedScopedTokenSubject(t, h.store, h.tenant, "rule-reviewer", "profiles:read", "profiles:write")
	createServedProfileVersionWithReview(t, h, admin, ruleReviewer, "reviewed", map[string]any{
		"allowed_dns_suffixes": []string{"dev.test"}, "requires_approval": true, "max_validity": "12h",
	})
	request := map[string]any{"csr": pkiEngineCSR(t, "held.dev.test")}
	status, raw = secretsReqKey(t, h, http.MethodPost, "/v1/pki/sign/reviewed", app, "held", request)
	if status != http.StatusForbidden || !bytes.Contains(raw, []byte("send the same request again")) {
		t.Fatalf("approval-gated rule = %d %s", status, raw)
	}
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "pki-reviewer", "certs:issue", "certs:read", "approvals:review")
	status, raw = secretsReq(t, h, http.MethodGet, "/api/v1/approval-requests?status=pending", reviewer, nil)
	var queue struct {
		Items []struct {
			ID           string `json:"id"`
			IntentDigest string `json:"intent_digest"`
			ResourceKind string `json:"resource_kind"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &queue); err != nil || status != http.StatusOK || len(queue.Items) != 1 || queue.Items[0].ResourceKind != "pki_engine" {
		t.Fatalf("approval queue = %d %s", status, raw)
	}
	// This assembly asks for two approvals.
	second := seedScopedTokenSubject(t, h.store, h.tenant, "pki-second-reviewer", "certs:issue", "certs:read", "approvals:review")
	for _, approver := range []string{reviewer, second} {
		status, raw = secretsReq(t, h, http.MethodPost, "/api/v1/approval-requests/"+queue.Items[0].ID+"/approvals", approver,
			map[string]any{"intent_digest": queue.Items[0].IntentDigest})
		if status != http.StatusOK {
			t.Fatalf("approve = %d %s", status, raw)
		}
	}
	status, answer = pkiEngineSign(t, h, app, "held", "/v1/pki/sign/reviewed", request)
	if status != http.StatusOK || answer.Data.SerialNumber == "" {
		t.Fatalf("approved request = %d %v", status, answer.Errors)
	}
	first := answer.Data.SerialNumber
	status, answer = pkiEngineSign(t, h, app, "held", "/v1/pki/sign/reviewed", request)
	if status != http.StatusOK || answer.Data.SerialNumber != first {
		t.Fatalf("repeated approved request = %d %+v", status, answer)
	}
	status, answer = pkiEngineSign(t, h, app, "held-again", "/v1/pki/sign/reviewed", request)
	if status != http.StatusForbidden {
		t.Fatalf("a new request must be approved again, got %d %+v", status, answer)
	}
}

// Every way to a certificate that lets a caller choose the names asks the rule.
func TestServedEveryWayToANamedCertificateAsksTheRule(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{EST: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}}, withSecretsEnabled(t, nil))
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "rule-admin", "profiles:read", "profiles:write", "secrets:read", "secrets:write", "certs:issue", "certs:request", "certs:read", "identities:read", "identities:write")
	createServedProfileVersion(t, h, admin, "web-24h", map[string]any{
		"allowed_dns_suffixes": []string{"dev.test"}, "max_validity": "24h",
	})
	const forbidden = "bank.example.com"
	ways := []struct {
		name, path string
		body       any
	}{
		{"native engine, CSR", "/api/v1/secrets/pki", map[string]any{"csr_pem": pkiEngineCSR(t, forbidden)}},
		{"native engine, common name", "/api/v1/secrets/pki", map[string]any{"common_name": forbidden}},
		{"native engine preview", "/api/v1/secrets/pki/preview", map[string]any{"common_name": forbidden}},
		{"pki/sign", "/v1/pki/sign/web-24h", map[string]any{"csr": pkiEngineCSR(t, forbidden)}},
		{"pki/issue", "/v1/pki/issue/web-24h", map[string]any{"common_name": forbidden}},
	}
	for i, way := range ways {
		status, body := secretsReqKey(t, h, http.MethodPost, way.path, admin, "way-"+string(rune('a'+i)), way.body)
		if status < 400 || status >= 500 || !bytes.Contains(body, []byte(forbidden)) {
			t.Errorf("%s = %d %s, want the rule's refusal naming %s", way.name, status, body, forbidden)
		}
	}
	der, _ := pem.Decode([]byte(pkiEngineCSR(t, forbidden)))
	req, err := http.NewRequest(http.MethodPost, h.ts.URL+"/.well-known/est/simpleenroll", strings.NewReader(base64.StdEncoding.EncodeToString(der.Bytes)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+admin)
	req.Header.Set("Content-Type", "application/pkcs10")
	req.Header.Set("Content-Transfer-Encoding", "base64")
	resp, err := h.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 400 {
		t.Errorf("EST enrollment for %s = %d", forbidden, resp.StatusCode)
	}

	// An identity that names no rule falls under the only one there is. Where there are
	// several, one has to be named before it gets a certificate.
	owner, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "team", "web", "")
	if err != nil {
		t.Fatal(err)
	}
	issue := func(name string) (int, []byte, string) {
		t.Helper()
		identity, err := h.srv.orch.CreateIdentity(t.Context(), h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID})
		if err != nil {
			t.Fatal(err)
		}
		status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+identity.ID+"/transitions", admin, "issue-"+name,
			map[string]any{"to": "issued", "reason": "a certificate", "subject_csr_pem": pkiEngineCSR(t, name)})
		return status, body, identity.ID
	}
	if status, body, _ := issue(forbidden); status < 400 || status >= 500 || !bytes.Contains(body, []byte("web-24h")) {
		t.Errorf("an identity without a rule = %d %s, want the refusal of the only rule", status, body)
	}
	if status, body, _ := issue("shop.dev.test"); status != http.StatusOK {
		t.Errorf("an identity that fits the only rule = %d %s", status, body)
	}
	createServedProfileVersion(t, h, admin, "web-90d", map[string]any{"allowed_dns_suffixes": []string{"dev.test"}, "max_validity": "2160h"})
	if status, body, id := issue("cart.dev.test"); status != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("several certificate rules")) || !bytes.Contains(body, []byte(id)) {
		t.Errorf("an identity without a rule among several = %d %s", status, body)
	}
}
