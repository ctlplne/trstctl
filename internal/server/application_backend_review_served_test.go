// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

func TestServedApplicationBackendReviewSurvivesMissingReceiptsAndDrift(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedToken(t, h.store, h.tenant, "owners:write", "identities:read", "identities:write", "connectors:read", "connectors:write", "certs:read", "certs:issue", "risk:read")
	owner := servedCreateID(t, h, token, "cart-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "Cart team"})
	const name = "cart.example.test"
	id := servedCreateID(t, h, token, "cart-identity", "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": name, "owner_id": owner})
	base := "/api/v1/identities/" + id
	ctx := t.Context()
	var targets []store.DeploymentTarget
	var refs []map[string]string
	for i := 1; i <= 3; i++ {
		target := store.DeploymentTarget{TenantID: h.tenant, ID: uuid.NewString(), Name: fmt.Sprintf("cart-%d", i), Type: "file", Config: json.RawMessage(fmt.Sprintf(`{"verify_address":"cart-%d.example.test:443"}`, i))}
		if err := h.store.UpsertDeploymentTarget(ctx, target); err != nil {
			t.Fatal(err)
		}
		got, err := h.store.GetDeploymentTarget(ctx, h.tenant, target.ID)
		if err != nil {
			t.Fatal(err)
		}
		targets = append(targets, got)
		refs = append(refs, map[string]string{"target_id": target.ID, "revision": got.RevisionID})
	}
	review := func(key string) string {
		t.Helper()
		status, raw := secretsReqKey(t, h, http.MethodPost, base+"/application/backends", token, key, map[string]any{"backends": refs})
		var out struct {
			ReviewID string `json:"review_id"`
		}
		if status != http.StatusOK || json.Unmarshal(raw, &out) != nil || out.ReviewID == "" {
			t.Fatalf("review status %d %s", status, raw)
		}
		return out.ReviewID
	}
	first := review("review-cart")
	if replay := review("review-cart"); replay != first {
		t.Fatal("replay changed the review")
	}
	for _, previous := range []string{"", uuid.NewString()} {
		code, _ := secretsReqKey(t, h, http.MethodPost, base+"/application/backends", token, "cart-conflict-"+previous, map[string]any{"previous_review_id": previous, "backends": refs})
		if code != http.StatusConflict {
			t.Fatalf("concurrent edit with previous review %q returned %d", previous, code)
		}
	}
	status, raw := secretsReqKey(t, h, http.MethodPost, base+"/transitions", token, "issue-cart", map[string]any{"to": "issued", "reason": "initial certificate", "subject_csr_pem": string(subjectCSR(t, name))})
	if status != http.StatusOK {
		t.Fatalf("issue status %d %s", status, raw)
	}
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	leaf, ok, err := h.store.LatestActiveIdentityCertificate(ctx, h.tenant, id)
	if err != nil || !ok || leaf.NotBefore == nil || leaf.NotAfter == nil {
		t.Fatalf("no active leaf %v", err)
	}
	read := func(tok string) *cbom.ApplicationVerification {
		t.Helper()
		status, raw := secretsReq(t, h, http.MethodGet, base+"/application", tok, nil)
		var view struct {
			Verification *cbom.ApplicationVerification `json:"backend_verification"`
		}
		if status != http.StatusOK || json.Unmarshal(raw, &view) != nil {
			t.Fatalf("application status %d", status)
		}
		return view.Verification
	}
	assert := func(count int, state string) {
		t.Helper()
		got := read(token)
		if got == nil || got.Verified != count || got.Expected != 3 || got.State != state || len(got.Backends) != 3 {
			t.Fatalf("expected %d of 3 %s, got %+v", count, state, got)
		}
	}
	assert(0, "open")
	if read(seedScopedToken(t, h.store, h.tenant, "identities:read")) != nil {
		t.Fatal("identity reader received backend evidence")
	}
	// The transcript records whole seconds. Wait for an observation strictly
	// after the review and issuance rather than rounding either down.
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
	observe := func(i int, reached bool) {
		t.Helper()
		tr := transport.ProbeTranscript{Address: fmt.Sprintf("cart-%d.example.test:443", i+1), ServerName: name, Vantage: transport.VantageRelay, Reached: reached, ExpectedFingerprint: leaf.Fingerprint, ObservedAtUnix: time.Now().Unix()}
		if reached {
			tr.ObservedFingerprint = leaf.Fingerprint
			tr.NotBeforeUnix = leaf.NotBefore.Unix()
			tr.NotAfterUnix = leaf.NotAfter.Unix()
		}
		if err := h.srv.appendEndpointVerification(ctx, h.tenant, "cart-relay", targets[i].ID, tr, ""); err != nil {
			t.Fatal(err)
		}
	}
	observe(0, true)
	observe(0, true)
	observe(1, true)
	assert(2, "open")
	observe(2, false)
	assert(2, "open")
	observe(2, true)
	assert(3, "verified")
	observe(1, false)
	assert(2, "open")
	observe(1, true)
	targets[2].Config = json.RawMessage(`{"verify_address":"moved.example.test:443"}`)
	if err := h.store.UpsertDeploymentTarget(ctx, targets[2]); err != nil {
		t.Fatal(err)
	}
	assert(2, "open")
	if got := read(token); got.Backends[2].State != "revision_changed" {
		t.Fatalf("moved backend %+v", got.Backends[2])
	}
	status, _ = secretsReqKey(t, h, http.MethodPost, base+"/application/backends", token, "stale-review", map[string]any{"previous_review_id": first, "backends": refs})
	if status != http.StatusConflict {
		t.Fatalf("old revision accepted, status %d", status)
	}
}
