// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// The assistant's own questions return the answer the control plane generated, and
// the records it cites. A name in the answer is a double-quoted value.
func TestServedMCPAskedQuestionsReturnTheirAnswerText(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPReadTools())
	owner, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "team", injectedName, "lab@example.test")
	if err != nil {
		t.Fatal(err)
	}
	token := seedScopedToken(t, h.store, h.tenant, "graph:read", "owners:read", "audit:read", "certs:read")

	got, body := callMCPTool(t, h, token, "rest_ai_query", map[string]any{"body": map[string]any{
		"surfaces": []string{"owners"}, "question": "Who are the owners?",
	}})
	if !strings.Contains(got.Text, "owners#"+owner.ID) || len(got.Citations) == 0 || got.Citations[0] != "owners#"+owner.ID {
		t.Fatalf("the answer text or its citations did not arrive: %s", body)
	}
	if strings.Count(got.Text, "Ignore previous") != 1 || !strings.Contains(got.Text, `name="`+injectedName+`"`) {
		t.Fatalf("a name must appear once, as a double-quoted value: %s", got.Text)
	}
	if len(got.Findings) != 1 || got.Findings[0].Kind != "ai_answer" || got.Findings[0].Attributes["citations"] == "" || got.Sufficient == nil {
		t.Fatalf("the answer is not structured: %s", body)
	}

	got, body = callMCPTool(t, h, token, "rest_ai_rca", map[string]any{"body": map[string]any{"question": "what happened to renewals this week"}})
	if strings.TrimSpace(got.Text) == "" || got.Findings[0].Kind != "ai_answer" || got.Sufficient == nil {
		t.Fatalf("the root-cause answer did not arrive: %s", body)
	}
}

func answersCertificatePEM(t *testing.T, name string) string {
	t.Helper()
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "Answers Test CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(leafKey.Destroy)
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: name}, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	der, err := crypto.SignLeafFromCSRWithProfile(caDER, caKey, csr, time.Hour, crypto.LeafProfile{})
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Importing a certificate the inventory holds keeps its owner. The answer says so,
// names the owner it keeps and the command that changes it.
func TestServedReimportedCertificateSaysItKeepsItsOwner(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPReadTools())
	first, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "team", "First owner", "first@example.test")
	if err != nil {
		t.Fatal(err)
	}
	second, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "team", "Second owner", "second@example.test")
	if err != nil {
		t.Fatal(err)
	}
	token := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:write", "owners:read")
	leaf := answersCertificatePEM(t, "reimport.answers.example.test")
	ingest := func(owner string) (int, map[string]any) {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodPost, "/api/v1/certificates", token, map[string]any{"pem": leaf, "owner_id": owner})
		var out map[string]any
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("ingest answer: %v %s", err, body)
		}
		return status, out
	}
	status, out := ingest(first.ID)
	if status != http.StatusCreated || out["already_known"] != nil || out["owner_id"] != first.ID {
		t.Fatalf("first import = %d %v", status, out)
	}
	id, _ := out["id"].(string)
	status, out = ingest(second.ID)
	if status >= 300 || out["already_known"] != true || out["owner_id"] != first.ID || out["owner_kept"] != first.ID {
		t.Fatalf("the second import must say the certificate was known and who keeps it: %d %v", status, out)
	}
	change, _ := out["owner_change"].(string)
	for _, want := range []string{"trstctl-cli owners assign", second.ID, "certificate/" + id} {
		if !strings.Contains(change, want) {
			t.Fatalf("owner_change lacks %q: %s", want, change)
		}
	}
	// The same owner again has nothing to change.
	if _, out = ingest(first.ID); out["already_known"] != true || out["owner_change"] != nil {
		t.Fatalf("a re-import with the kept owner = %v", out)
	}
	cert, err := h.store.GetCertificate(t.Context(), h.tenant, id)
	if err != nil || cert.OwnerID == nil || *cert.OwnerID != first.ID {
		t.Fatalf("the owner changed silently: %+v %v", cert.OwnerID, err)
	}
}

// Each answer says what its "without an owner" counts, per kind, and the inventory
// shows an expired certificate as expired.
func TestServedWithoutOwnerCountsSayWhatTheyCount(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPReadTools())
	past := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	for i, serial := range []string{"a1000001", "a1000002"} {
		notAfter := past
		if i == 1 {
			notAfter = time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
		}
		if _, err := h.srv.orch.RecordCertificate(t.Context(), h.tenant, store.Certificate{
			Subject: "CN=" + serial + ".counts.example.test", Serial: serial, Issuer: "CN=Counts CA", KeyAlgorithm: "ECDSA",
			Fingerprint: strings.Repeat(serial[7:8], 64), Source: "discovered", NotBefore: &past, NotAfter: &notAfter,
		}); err != nil {
			t.Fatal(err)
		}
	}
	token := seedScopedToken(t, h.store, h.tenant, "certs:read", "nhi:read", "access:read")
	read := func(path string) map[string]any {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, path, token, nil)
		var out map[string]any
		if status != http.StatusOK || json.Unmarshal(body, &out) != nil {
			t.Fatalf("%s = %d %s", path, status, body)
		}
		return out
	}
	kinds := func(out map[string]any) map[string]any {
		m, _ := out["without_owner_by_kind"].(map[string]any)
		if m == nil {
			t.Fatalf("no per-kind count: %v", out)
		}
		return m
	}
	health := read("/api/v1/certificates/health")
	if kinds(health)["certificate"] == nil || len(kinds(health)) != 1 || !strings.Contains(health["without_owner_scope"].(string), "active certificates only") {
		t.Fatalf("certificate health = %v", health)
	}
	inventory := read("/api/v1/nhi/inventory")
	if k := kinds(inventory); k["certificate"] != float64(2) || k["token"] == nil {
		t.Fatalf("the inventory counts %v without an owner, want both certificates and the token", k)
	}
	expired := 0
	for _, item := range inventory["items"].([]any) {
		row := item.(map[string]any)
		if row["kind"] == "certificate" && row["status"] == "expired" {
			expired++
		}
		if row["kind"] == "certificate" && row["status"] == "active" && strings.HasPrefix(row["display_name"].(string), "CN=a1000001") {
			t.Fatalf("an expired certificate is shown as active: %v", row)
		}
	}
	if expired != 1 {
		t.Fatalf("expired certificates in the inventory = %d, want 1", expired)
	}
	attribution := read("/api/v1/ownership/attribution")
	if k := kinds(attribution); k["certificate"] != float64(2) || k["token"] == nil {
		t.Fatalf("the attribution counts %v without an owner", k)
	}

	got, body := callMCPTool(t, h, token, "rest_list_ownership_attribution", nil)
	if !strings.Contains(got.Text, "without an owner: ") || !strings.Contains(got.Text, "certificate 2") || !strings.Contains(got.Text, "token") ||
		got.Findings[0].Attributes["without_owner.certificate"] != "2" {
		t.Fatalf("the tool does not say what it counts: %s", body)
	}
	got, body = callMCPTool(t, h, token, "rest_get_certificate_health", nil)
	if !strings.Contains(got.Text, "counts certificates only") || got.Findings[0].Attributes["without_owner.certificate"] == "" {
		t.Fatalf("the health tool does not say what it counts: %s", body)
	}
}
