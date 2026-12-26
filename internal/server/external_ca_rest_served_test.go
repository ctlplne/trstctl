// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/config"
	cryptoca "trstctl.com/trstctl/internal/crypto/ca"
)

// slowStrictCA signs after it has once failed to answer, and refuses to revoke
// until its account has the right.
type slowStrictCA struct {
	*ownLifetimeCA
	mu        sync.Mutex
	slow      bool
	mayRevoke bool
}

func (c *slowStrictCA) Issue(ctx context.Context, req ca.IssueRequest) (ca.Certificate, error) {
	c.mu.Lock()
	slow := c.slow
	c.slow = false
	c.mu.Unlock()
	if slow {
		return ca.Certificate{}, fmt.Errorf("%w: %w", ca.ErrIssuanceNotSubmitted, ca.Answered(errors.New("not ready"), "the CA has not signed the order yet"))
	}
	return c.ownLifetimeCA.Issue(ctx, req)
}

func (c *slowStrictCA) Revoke(ctx context.Context, req ca.RevokeRequest) error {
	c.mu.Lock()
	allowed := c.mayRevoke
	c.mu.Unlock()
	if !allowed {
		return ca.Refusal(http.StatusForbidden, "permission denied for pki/revoke")
	}
	return c.ownLifetimeCA.Revoke(ctx, req)
}

// The check of a CA records its answer for the list; a certificate that the CA
// fills after the request was answered is read where the answer said; and a
// revocation that the CA refuses is shown on the certificate until the CA
// confirms it.
func TestServedExternalCACheckLateCertificateAndRefusedRevocation(t *testing.T) {
	issuer, err := cryptoca.NewAuthority("Strict CA")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuer.Destroy)
	upstream := &slowStrictCA{ownLifetimeCA: &ownLifetimeCA{issuer: issuer, lifetime: 3600e9}}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ExternalCAs = []ExternalCA{{ID: "strict", Type: "vaultpki", TenantID: servedTestTenant, CA: upstream,
			Probe: func(context.Context) error { return errors.New("connection reset") }}}
	})
	token := seedScopedToken(t, h.store, h.tenant, "issuers:read", "issuers:write", "certs:issue", "certs:read", "certs:revoke", "identities:write")
	call := func(method, path, key string, body any, want int) []byte {
		t.Helper()
		code, out := secretsReqKey(t, h, method, path, token, key, body)
		if code != want {
			t.Fatalf("%s %s: %d %s, want %d", method, path, code, out, want)
		}
		return out
	}

	if out := call(http.MethodPost, "/api/v1/external-cas/strict/check", "check-1", nil, http.StatusOK); !strings.Contains(string(out), `"ok":false`) || !strings.Contains(string(out), "No answer came from the CA") {
		t.Fatalf("check: %s", out)
	}
	if out := call(http.MethodGet, "/api/v1/external-cas", "", nil, http.StatusOK); !strings.Contains(string(out), `"last_answer":{"to":"check","ok":false`) {
		t.Fatalf("the list does not show the last answer: %s", out)
	}

	upstream.slow = true
	request := map[string]any{"csr_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: externalCACSR(t, "late.example.test")})),
		"dns_names": []string{"late.example.test"}}
	out := call(http.MethodPost, "/api/v1/external-cas/strict/issue", "late-order", request, http.StatusBadGateway)
	_, after, found := strings.Cut(string(out), "certificate ")
	for found && len(after) > 0 && !strings.HasPrefix(after[min(8, len(after)):], "-") {
		_, after, found = strings.Cut(after, "certificate ")
	}
	if !found || len(after) < 36 {
		t.Fatalf("the waiting answer does not say where the certificate will be: %s", out)
	}
	id := after[:36]
	drainServedOutbox(t, h)
	issued := call(http.MethodGet, "/api/v1/certificates/"+id+"?include_public_chain=true", "", nil, http.StatusOK)
	if !strings.Contains(string(issued), "BEGIN CERTIFICATE") {
		t.Fatalf("the late certificate cannot be fetched: %s", issued)
	}

	call(http.MethodPost, "/api/v1/certificates/bulk-revoke", "revoke-1", map[string]any{"certificate_ids": []string{id}, "reason": "keyCompromise"}, http.StatusOK)
	drainServedOutbox(t, h)
	read := func() (status string, pending bool, answer string) {
		t.Helper()
		var v struct {
			Status  string `json:"status"`
			Pending bool   `json:"revocation_pending"`
			Refusal *struct {
				Answer string `json:"answer"`
			} `json:"revocation_refusal"`
		}
		if err := json.Unmarshal(call(http.MethodGet, "/api/v1/certificates/"+id, "", nil, http.StatusOK), &v); err != nil {
			t.Fatal(err)
		}
		if v.Refusal != nil {
			answer = v.Refusal.Answer
		}
		return v.Status, v.Pending, answer
	}
	status, pending, answer := read()
	if status != "active" || !pending || !strings.Contains(answer, "permission denied for pki/revoke") {
		t.Fatalf("refused revocation: status %q pending %v answer %q", status, pending, answer)
	}
	var alerts int
	if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND idempotency_key LIKE 'revocation-refused:%'`,
		h.tenant).Scan(&alerts); err != nil || alerts != 1 {
		t.Fatalf("alerts %d %v, want one", alerts, err)
	}

	upstream.mu.Lock()
	upstream.mayRevoke = true
	upstream.mu.Unlock()
	drainServedOutbox(t, h)
	if status, pending, answer = read(); status != "revoked" || pending || answer != "" {
		t.Fatalf("after the right was granted: status %q pending %v answer %q", status, pending, answer)
	}
}
