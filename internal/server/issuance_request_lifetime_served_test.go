// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/orchestrator"
)

// A requester cannot pick a TTL in the wizard. Preview and admission must
// apply the same cap as the signing command, including for a caller-held key.
func TestRequesterPreviewAndSignerAgreeOnShortRule(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "author", "owners:write", "profiles:write")
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "app-owner", "certs:request", "certs:read")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer", "certs:issue", "certs:read", "certs:write", "identities:read", "identities:write", "profiles:write", "profiles:read")
	owner := servedCreateID(t, h, admin, "owner", "/api/v1/owners", map[string]any{"kind": "user", "name": "app-owner"})
	const path = "/api/v1/issuance-requests"
	const name = "shop.example.test"
	csr := string(subjectCSR(t, name))
	rule := func(ttl string) map[string]any {
		return map[string]any{"name": "shop-web", "spec": map[string]any{
			"max_validity": ttl, "allowed_protocols": []string{"api"},
			"allowed_dns_suffixes": []string{"example.test"}, "allowed_key_algorithms": []string{"ECDSA"},
		}}
	}
	servedCreateID(t, h, admin, "initial", "/api/v1/profiles", rule("24h"))
	code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", admin, "proposed", rule("48h"))
	if code != http.StatusAccepted {
		t.Fatalf("review required: %d %s", code, body)
	}
	approveServedProfileChange(t, h, reviewer, body)
	input := map[string]any{
		"subject": name, "owner_id": owner, "profile": "shop-web:2", "csr_pem": csr,
		"issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"},
	}
	code, body = secretsReq(t, h, http.MethodPost, path+"/preview", requester, input)
	var preview struct {
		Ready    bool
		Warnings []string
		Limited  int64 `json:"profile_limited_ttl_seconds"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &preview) != nil || !preview.Ready || len(preview.Warnings) == 0 || !bytes.Contains(body, []byte("48h")) {
		t.Fatalf("expected a ready preview naming the 48h cap: %d %s", code, body)
	}
	id := servedCreateID(t, h, requester, "open", path, input)
	if preview.Limited != 172800 {
		t.Fatalf("preview limit: %d", preview.Limited)
	}
	// Reviewers can read the exact ceiling without needing the full profile
	// catalog. Every live response must distinguish it from the intake default.
	checkLimit := func(where string, raw []byte) {
		t.Helper()
		var row struct {
			ID        string
			Requested int64 `json:"requested_ttl_seconds"`
			Limited   int64 `json:"profile_limited_ttl_seconds"`
			Inactive  bool  `json:"profile_inactive"`
		}
		if err := json.Unmarshal(raw, &row); err != nil || row.ID != id || row.Requested != 2592000 || row.Limited != 172800 || row.Inactive {
			t.Errorf("%s: expected 30-day request with 48-hour ceiling, got %+v (%v)", where, row, err)
		}
	}
	read := func(route string) []byte {
		t.Helper()
		status, raw := secretsReq(t, h, http.MethodGet, route, requester, nil)
		if status != http.StatusOK {
			t.Fatalf("read %s: %d %s", route, status, raw)
		}
		return raw
	}
	var queue struct{ Items []json.RawMessage }
	if err := json.Unmarshal(read(path+"?status=requested"), &queue); err != nil || len(queue.Items) != 1 {
		t.Fatalf("read review queue: %v, count %d", err, len(queue.Items))
	}
	checkLimit("queue", queue.Items[0])
	checkLimit("detail", read(path+"/"+id))
	code, body = secretsReqKey(t, h, http.MethodPost, path, requester, "open", input)
	if code != http.StatusCreated {
		t.Fatalf("open replay: %d %s", code, body)
	}
	checkLimit("open replay", body)
	command := func(route, key string, input any) []byte {
		t.Helper()
		status, raw := secretsReqKey(t, h, http.MethodPost, route, reviewer, key, input)
		if status != http.StatusOK {
			t.Fatalf("%s: %d %s", route, status, raw)
		}
		return raw
	}
	checkLimit("approval", command(path+"/"+id+"/approve", "approve", nil))
	var prepared struct {
		Identity struct{ ID string }
		Request  json.RawMessage
	}
	if err := json.Unmarshal(command(path+"/"+id+"/prepare", "prepare", nil), &prepared); err != nil || prepared.Identity.ID == "" {
		t.Fatalf("prepare request: %v", err)
	}
	checkLimit("prepared", prepared.Request)
	command("/api/v1/identities/"+prepared.Identity.ID+"/transitions", orchestrator.IssuanceRequestIssueIdempotencyKey(id), map[string]any{
		"to": "issued", "subject_csr_pem": csr, "reason": "fulfill approved issuance request " + id,
	})
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	certs, err := h.store.ListCertificatesByIssuanceIdempotencyKey(t.Context(), h.tenant, orchestrator.IssuanceRequestCertificateIdempotencyKey(id))
	if err != nil || len(certs) != 1 {
		t.Fatalf("want one signed leaf, got %d: %v", len(certs), err)
	}
	info, err := certinfo.InspectDER(certs[0].CertificateDER)
	if err != nil || info.NotAfter.Sub(info.NotBefore) != 48*time.Hour {
		t.Fatalf("signed lifetime %v: %v", info.NotAfter.Sub(info.NotBefore), err)
	}
	command(path+"/"+id+"/complete", "complete", nil)
	if raw := read(path + "/" + id); bytes.Contains(raw, []byte("ttl_seconds")) || !bytes.Contains(raw, []byte(`"status":"issued"`)) {
		t.Fatalf("historical certificate must not inherit a prospective limit: %s", raw)
	}
}

func TestRequestPreviewRefusesProfileInsideSignerBackdate(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "author", "owners:write", "profiles:write")
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "requester", "certs:request")
	owner := servedCreateID(t, h, admin, "owner", "/api/v1/owners", map[string]any{"kind": "user", "name": "requester"})
	servedCreateID(t, h, admin, "too-short", "/api/v1/profiles", map[string]any{"name": "tiny", "spec": map[string]any{"max_validity": "5m"}})
	const path = "/api/v1/issuance-requests"
	for key, csr := range map[string]string{"caller": string(subjectCSR(t, "shop.example.test")), "generated": ""} {
		t.Run(key, func(t *testing.T) {
			input := map[string]any{"subject": "shop.example.test", "owner_id": owner, "profile": "tiny:1", "csr_pem": csr}
			before, err := h.log.LastSequence(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			code, body := secretsReq(t, h, http.MethodPost, path+"/preview", requester, input)
			if code != http.StatusOK || !bytes.Contains(body, []byte(`"ready":false`)) || !bytes.Contains(body, []byte("leaves no usable lifetime")) {
				t.Fatalf("preview should explain backdate: %d %s", code, body)
			}
			code, body = secretsReqKey(t, h, http.MethodPost, path, requester, key, input)
			if code != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("leaves no usable lifetime")) {
				t.Fatalf("unusable request: %d %s", code, body)
			}
			if after, err := h.log.LastSequence(t.Context()); err != nil || after != before {
				t.Fatalf("unusable request created work: %d -> %d, %v", before, after, err)
			}
		})
	}
}
