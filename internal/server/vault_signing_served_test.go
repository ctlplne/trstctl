// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/ca/vaultpki"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/orchestrator"
)

// Approval authorizes a signature. A receipt from the issuer proves it.
// Keep that distinction while automatic attempts exhaust and through a
// repeated admin read, without re-signing. Vault's own sentence is shown in its
// own field, without the token, and decides nothing.
func TestServedVaultSigningRefusalSurvivesRedelivery(t *testing.T) {
	var calls atomic.Int32
	var reference atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reference.Store(r.Header.Get("X-Correlation-Id"))
		calls.Add(1)
		if r.URL.Path != "/v1/pki/sign/orders" || r.Method != "POST" {
			t.Errorf("unexpected request to Vault")
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("{\"errors\":[\"untrusted-provider-text test-only-placeholder external_ca_vault_request_refused\"]}"))
	}))
	t.Cleanup(upstream.Close)
	authority := vaultpki.New(vaultpki.Config{Name: "test Vault", BaseURL: upstream.URL, Token: []byte("test-only-placeholder"), Role: "orders"}, vaultpki.WithHTTPClient(upstream.Client()))
	t.Cleanup(authority.Destroy)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ExternalCAs = []ExternalCA{{ID: "request-external-ca", Type: "vaultpki", Name: "Orders Vault", CA: authority}}
	})
	_, requester, issuer, opened, id := submitExternalSigningRequest(t, h)
	ctx := t.Context()
	key := orchestrator.IssuanceRequestIssueIdempotencyKey(opened.ID)
	identityPath := "/api/v1/identities/" + id
	reader := seedScopedToken(t, h.store, h.tenant, "identities:read", "certs:read")
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	const code = "external_ca_vault_access_denied"
	ref, _ := reference.Load().(string)
	if !strings.HasPrefix(ref, "trstctl-v1-") || strings.Contains(ref, key) {
		t.Error("Vault did not receive an opaque audit reference")
	}
	check := func(phase, result string) {
		t.Helper()
		for _, q := range []struct{ name, path, token string }{
			{"request", "/api/v1/issuance-requests/" + opened.ID, requester},
			{"list", "/api/v1/issuance-requests?status=approved", requester},
			{"identity", identityPath, reader},
			{"result", identityPath + "/issuance-result?request_key=" + url.QueryEscape(key), reader},
		} {
			status, body := secretsReq(t, h, http.MethodGet, q.path, q.token, nil)
			if status != http.StatusOK || strings.Contains(string(body), "test-only-placeholder") {
				t.Fatalf("%s gives the token away or answers HTTP %d", q.name, status)
			}
			if q.name == "list" {
				var list struct{ Items []json.RawMessage }
				if json.Unmarshal(body, &list) != nil || len(list.Items) != 1 {
					t.Fatal("approved request missing from queue")
				}
				body = list.Items[0]
			}
			var got struct {
				Status, State string
				Signing       string `json:"issuance_status"`
				Failure       string `json:"issuance_failure_code"`
				Detail        string `json:"issuance_failure_detail"`
				AuditRef      string `json:"vault_audit_reference"`
				Retry         *struct {
					Allowed bool
					Reason  string
				}
			}
			if json.Unmarshal(body, &got) != nil {
				t.Fatalf("%s invalid JSON", q.name)
			}
			if got.Failure != code {
				t.Errorf("%s lost Vault evidence in %s", q.name, phase)
			}
			if q.name != "result" && !strings.Contains(got.Detail, "untrusted-provider-text") {
				t.Errorf("%s does not say what Vault answered in %s", q.name, phase)
			}
			if rest := strings.ReplaceAll(string(body), got.Detail, ""); got.Detail != "" && strings.Contains(rest, "untrusted-provider-text") ||
				got.Detail == "" && strings.Contains(string(body), "untrusted-provider-text") {
				t.Errorf("%s shows Vault's text outside its field in %s", q.name, phase)
			}
			switch q.name {
			case "identity":
				if got.Status != phase {
					t.Errorf("wrong identity status %s", got.Status)
				}
			case "result":
				if got.State != result || result == "failed" && (got.Retry == nil || got.Retry.Allowed) {
					t.Errorf("wrong result or unsafe retry in %s", result)
				}
				if result == "failed" && (got.Retry == nil || ref == "" || !strings.Contains(got.Retry.Reason, "X-Correlation-Id "+ref) ||
					!strings.Contains(got.Retry.Reason, "missing entry") || strings.Contains(got.Retry.Reason, key)) {
					t.Error("failed result must guide the operator to the exact Vault audit entry without implying a missing entry permits retry")
				}
			default:
				if got.AuditRef != ref || ref == "" {
					t.Errorf("%s must expose the exact Vault audit reference for the approved request", q.name)
				}
				if got.Status != "approved" || got.Signing != phase {
					t.Errorf("%s failed to separate approval from %s", q.name, phase)
				}
			}
		}
		checkSigningPreview(t, h, issuer, id, phase)
		if calls.Load() != 1 {
			t.Fatalf("submitted %d signing requests", calls.Load())
		}
	}
	check("issuing", "pending")
	other, err := h.store.ApprovedRequestIssuanceStates(ctx, h.tenant, map[string]string{id: "a-different-signing-operation"})
	if err != nil || len(other) != 0 {
		t.Fatalf("unrelated approval inherited another signature's failure: %v", err)
	}
	if status, _ := secretsReq(t, h, http.MethodGet, identityPath, requester, nil); status != http.StatusForbidden {
		t.Fatalf("request status widened identity access: %d", status)
	}
	// Advance only the isolated workers' scheduling clock to dispatch the
	// same two intents. Neither this nor reading the result permits a new mint.
	box := orchestrator.NewOutbox(h.store, orchestrator.WithMaxAttempts(2), orchestrator.WithNow(func() time.Time { return time.Now().Add(time.Hour) }))
	for _, destination := range []string{"external-ca.issue", "ca.issue"} {
		did, err := box.DispatchOneScoped(ctx, h.srv.obHandler, orchestrator.DestinationScope{IncludeDestinations: []string{destination}})
		if err != nil || !did {
			t.Fatalf("dispatch %s: %v, %v", destination, did, err)
		}
	}
	check("issuance_failed", "failed")
	status, _ := secretsReqKey(t, h, http.MethodPost, identityPath+"/issuance-retry", issuer, "no-retry-without-evidence", map[string]any{"request_key": key, "reason": "test authority refused the operation"})
	if status != http.StatusConflict {
		t.Fatalf("unproven replay returned %d", status)
	}
	check("issuance_failed", "failed")
}

// An accepted event remains the internal approval edge. The human review
// must match the signing evidence without contacting the issuer again.
func checkSigningPreview(t *testing.T, h *servedHarness, token, id, observed string) {
	t.Helper()
	before, err := h.log.LastSequence(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions/preview", token, map[string]any{"to": "revoked", "reason": "cessationOfOperation"})
	var preview struct {
		From, To                string
		Observed                string `json:"observed_status"`
		Version                 uint64 `json:"expected_version"`
		Prerequisites, Warnings []string
		Writes                  []string `json:"execution_writes"`
		Steps                   []string `json:"verification_steps"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &preview) != nil || preview.From != "issued" || preview.To != "revoked" || preview.Version == 0 {
		t.Fatalf("invalid revocation preview for %s, status %d", observed, status)
	}
	if preview.Observed != observed {
		t.Errorf("signing preview: got %q, want %q", preview.Observed, observed)
	}
	if observed != "issued" {
		if strings.Contains(strings.Join(preview.Prerequisites, " "), "in issued state") || strings.Contains(strings.Join(preview.Writes, " "), "from issued") ||
			!strings.Contains(strings.Join(preview.Warnings, " "), "original signing request") || !strings.Contains(strings.Join(preview.Steps, " "), "issuing CA") {
			t.Errorf("preview missing verification steps or assuming signing succeeded during %s", observed)
		}
	} else if strings.Contains(strings.Join(preview.Warnings, " "), "original signing request") {
		t.Error("confirmed certificate shown as unresolved")
	}
	if after, err := h.log.LastSequence(t.Context()); err != nil || after != before {
		t.Errorf("preview changed event head %d -> %d, %v", before, after, err)
	}
}
