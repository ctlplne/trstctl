// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

type reviewedTemporaryProvider struct{ leaseRotationDouble }

func (*reviewedTemporaryProvider) DynamicSecretProviderType() string { return "ldap" }

func TestServedMCPSecretReviews(t *testing.T) {
	provider := &staticRotationProviderDouble{name: "pg-main", role: "db/reporting", initialRef: "role:old"}
	temporary := &reviewedTemporaryProvider{}
	h := newServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled(), withSecretsEnabled(t, nil), func(d *Deps) {
		d.AIRateMax = 80
		d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{servedTestTenant: {provider, temporary}}
	})
	registerServedTenant(t, h, "Reviewed secrets")
	startServedExternalCADispatcher(t, h)
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "operator", "secrets:read", "secrets:write")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer", "*")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "observer", "secrets:read")
	const queue = "/api/v1/approval-requests"
	const tools = "/api/v1/mcp/tools/rest_"
	const leases = "/api/v1/secrets/leases"
	const rotate = tools + "rotate_static_secret"
	const renew = tools + "renew_dynamic_secret_lease"
	const revoke = tools + "revoke_dynamic_secret_lease"
	call := func(t *testing.T, method, path, token, key string, args any, want int) []byte {
		t.Helper()
		code, raw := doBearer(t, h.ts, method, path, token, key, args)
		if code != want {
			t.Fatalf("%s %s returned %d, want %d", method, key, code, want)
		}
		return raw
	}
	type secretReview struct {
		mcpReviewRow
		Reason        string   `json:"reason"`
		Refs          []string `json:"evidence_refs"`
		TargetVersion string   `json:"target_version"`
	}
	propose := func(t *testing.T, tool, key string, args any) secretReview {
		t.Helper()
		raw := call(t, http.MethodPost, tool, operator, key, args, http.StatusAccepted)
		var proposed struct {
			ID string `json:"approval_request_id"`
		}
		if json.Unmarshal(raw, &proposed) != nil || proposed.ID == "" {
			t.Fatal("no pending review")
		}
		raw = call(t, http.MethodGet, queue+"?status=pending", reviewer, "", nil, 200)
		for _, private := range []string{provider.role, provider.initialRef, "dsn-for-", provider.name, temporary.Name(), "orders/app", "role-lease-", "backend_ref", "old_ref"} {
			if bytes.Contains(raw, []byte(private)) {
				t.Fatal("review included a private field")
			}
		}
		var q struct{ Items []secretReview }
		if json.Unmarshal(raw, &q) != nil {
			t.Fatal("invalid review queue")
		}
		for _, row := range q.Items {
			if row.ID == proposed.ID {
				return row
			}
		}
		t.Fatal("missing pending review")
		return secretReview{}
	}
	approve := func(t *testing.T, row secretReview) {
		t.Helper()
		call(t, http.MethodPost, queue+"/"+row.ID+"/approvals", reviewer, "approve-"+row.ID, map[string]string{"intent_digest": row.IntentDigest}, 200)
	}
	t.Run("lease", func(t *testing.T) {
		var lease struct {
			ID      string
			Expires time.Time `json:"expires_at"`
		}
		raw := call(t, http.MethodPost, leases, operator, "lease", map[string]any{"provider": temporary.Name(), "role": "reporting", "ttl_seconds": 600}, 201)
		if json.Unmarshal(raw, &lease) != nil || lease.ID == "" || lease.Expires.IsZero() {
			t.Fatal("missing issued lease")
		}
		path := map[string]string{"lease_id": lease.ID}
		renewal := map[string]any{"path_params": path, "body": map[string]int{"extend_seconds": 120}}
		call(t, http.MethodPost, renew, reader, "read-only", renewal, 403)
		for _, seconds := range []int{0, -1} {
			call(t, http.MethodPost, renew, operator, "invalid-"+strconv.Itoa(seconds), map[string]any{"path_params": path, "body": map[string]int{"extend_seconds": seconds}}, 400)
		}
		call(t, http.MethodPost, renew, operator, "over-ceiling", map[string]any{"path_params": path, "body": map[string]int{"extend_seconds": 3600}}, 422)
		first := propose(t, renew, "extend", renewal)
		if !strings.Contains(first.ResourceName, lease.ID) || !strings.Contains(first.ResourceName, "120 seconds") || !slices.Contains(first.Refs, "lease:"+lease.ID) {
			t.Fatal("extension omits the lease or duration")
		}
		duplicate := propose(t, renew, "extend", renewal)
		if duplicate.ID != first.ID || duplicate.IntentDigest != first.IntentDigest {
			t.Fatal("identical retries created another proposal")
		}
		approve(t, first)
		// A separate operator changes the effective expiry after approval.
		call(t, http.MethodPost, leases+"/"+lease.ID+"/renew", operator, "native-extension", map[string]int{"extend_seconds": 60}, 200)
		fresh := propose(t, renew, "extend", renewal)
		if fresh.ID == first.ID || fresh.IntentDigest == first.IntentDigest {
			t.Fatal("stale extension reused")
		}
		check := func(want time.Time) {
			t.Helper()
			row, err := h.store.GetDynamicSecretLease(t.Context(), h.tenant, lease.ID)
			if err != nil || !row.ExpiresAt.Equal(want) {
				t.Fatal("unexpected lease expiry")
			}
		}
		check(lease.Expires.Add(time.Minute))
		approve(t, fresh)
		for range 2 {
			call(t, http.MethodPost, renew, operator, "extend", renewal, 200)
			check(lease.Expires.Add(3 * time.Minute))
		}
		removal := map[string]any{"path_params": path}
		end := propose(t, revoke, "end", removal)
		if !strings.Contains(end.ResourceName, lease.ID) || !slices.Contains(end.Refs, "lease:"+lease.ID) {
			t.Fatal("revocation omits the lease")
		}
		approve(t, end)
		for range 2 {
			call(t, http.MethodPost, revoke, operator, "end", removal, 200)
		}
		row, err := h.store.GetDynamicSecretLease(t.Context(), h.tenant, lease.ID)
		if err != nil || row.State == "active" {
			t.Fatal("lease remained active")
		}
	})
	t.Run("rotation", func(t *testing.T) {
		const store = "/api/v1/secrets/store"
		call(t, http.MethodPost, store, operator, "original", map[string]string{"name": provider.role, "value": "dsn-for-role:old"}, 201)
		current, err := h.store.GetSecret(t.Context(), h.tenant, provider.role)
		if err != nil || current.ID == "" {
			t.Fatal("missing current secret")
		}
		draft := map[string]any{"provider": provider.name, "key": provider.role, "old_ref": provider.initialRef, "consumers": []string{"orders/app"}, "retire_after_seconds": 3600}
		args := map[string]any{"body": draft}
		call(t, http.MethodPost, rotate, reader, "read-only-rotation", args, 403)
		var preview struct {
			Fingerprint string `json:"request_fingerprint"`
		}
		raw := call(t, http.MethodPost, "/api/v1/secrets/rotations/preview", operator, "", draft, 200)
		if json.Unmarshal(raw, &preview) != nil || preview.Fingerprint == "" {
			t.Fatal("missing independent preview")
		}
		call(t, http.MethodPost, rotate, operator, "blocked", map[string]any{"body": map[string]any{"provider": provider.name, "key": provider.role, "old_ref": provider.initialRef, "ttl_seconds": 120}}, 409)
		first := propose(t, rotate, "rotate", args)
		if !slices.Contains(first.Refs, "secret-record:"+current.ID) || first.TargetVersion != "1" || !slices.Contains(first.Refs, "preview:"+preview.Fingerprint) || !strings.Contains(first.ResourceName, "3600 seconds") {
			t.Fatal("rotation omits the version, deadline or independent preview")
		}
		for _, instruction := range []string{"independent of the requester", "secrets:write", "write access to the target environment", "POST /api/v1/secrets/rotations/preview", "request_fingerprint", "both versions", "Do not approve"} {
			if !strings.Contains(first.Reason, instruction) {
				t.Errorf("the queued review lacks %q", instruction)
			}
		}
		approve(t, first)
		call(t, http.MethodPut, store+"/"+provider.role, operator, "independent-update", map[string]string{"value": "dsn-for-role:old"}, 200)
		fresh := propose(t, rotate, "rotate", args)
		if fresh.TargetVersion != "2" || fresh.ID == first.ID || fresh.IntentDigest == first.IntentDigest {
			t.Fatal("stale rotation reused")
		}
		if minted, _, _ := provider.snapshot(); len(minted) != 0 {
			t.Fatal("rotation ran before fresh approval")
		}
		approve(t, fresh)
		for range 2 {
			call(t, http.MethodPost, rotate, operator, "rotate", args, 200)
		}
		raw = call(t, http.MethodGet, "/api/v1/secrets/rotations", operator, "", nil, 200)
		var commands struct{ Items []json.RawMessage }
		if json.Unmarshal(raw, &commands) != nil || len(commands.Items) != 1 {
			t.Fatal("expected one durable rotation")
		}
	})
}
