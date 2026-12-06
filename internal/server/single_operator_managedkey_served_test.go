// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// TestServedSingleOperatorApprovesOwnManagedKeyAction: a managed-key rotate,
// revoke or zeroize needs two approvals, and a tenant's only operator can still
// run one once single-operator mode is on. The self-approval is refused without
// the explicit mark and while the mode is off; with both it stands for the whole
// quorum (on the shared approval route and on the managed-key approval route),
// is recorded as sole_operator, and the key operation then executes. A second
// operator ends the standing, and nobody but the requester can use the mark.
func TestServedSingleOperatorApprovesOwnManagedKeyAction(t *testing.T) {
	var service *dualControlManagedKeyService
	h := newServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ManagedKeyCustody = api.ManagedKeyCustodyConfiguration{Enabled: true, Provider: config.ManagedKeyProviderAWS}
		d.ManagedKeyFactory = func(md ManagedKeyServiceDeps) (api.ManagedKeyService, error) {
			service = &dualControlManagedKeyService{checker: md.ApprovalChecker, calls: map[string]int{}}
			return service, nil
		}
	})
	registerServedTenant(t, h, "managed-key single-operator tenant")
	const soloSubject = "solo-keys@example.test"
	solo := seedScopedTokenSubject(t, h.store, h.tenant, soloSubject, "*")
	outsider := seedScopedTokenSubject(t, h.store, h.tenant, "outsider-keys@example.test", "keys:approve", "keys:read")
	setMode := func(enabled bool) {
		t.Helper()
		if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, enabled, soloSubject); err != nil {
			t.Fatalf("set single-operator mode: %v", err)
		}
	}

	type pending struct {
		key               api.ManagedKey
		requestID, digest string
	}
	// request generates an active key and makes the requester-side attempt that
	// opens the exact approval request (refused 403 while unapproved).
	request := func(name, path, action string) pending {
		t.Helper()
		status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/managed-keys", solo, "mk-solo-generate-"+name, map[string]string{
			"provider": config.ManagedKeyProviderAWS, "algorithm": string(crypto.RSA2048),
		})
		var key api.ManagedKey
		if status != http.StatusCreated || json.Unmarshal(body, &key) != nil {
			t.Fatalf("generate %s key: %d %s", name, status, body)
		}
		projectDualControlManagedKey(t, h, key, name)
		if status, body = doBearer(t, h.ts, http.MethodPost, path, solo, "mk-solo-"+name, map[string]string{"key_id": key.KeyID}); status != http.StatusForbidden {
			t.Fatalf("%s before approval: %d %s; want 403", name, status, body)
		}
		requests, err := h.store.ListOperationApprovals(context.Background(), h.tenant, store.ApprovalStatusPending, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, candidate := range requests {
			if candidate.ResourceKind == "managed_key" && candidate.ResourceID == key.KeyID && candidate.Action == action {
				return pending{key: key, requestID: candidate.ID, digest: candidate.IntentDigest}
			}
		}
		t.Fatalf("no approval request for %s: %+v", name, requests)
		return pending{}
	}
	generic := func(token, idem string, p pending, single bool) (int, string) {
		t.Helper()
		status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/approval-requests/"+p.requestID+"/approvals", token, idem,
			map[string]any{"intent_digest": p.digest, "single_operator": single})
		return status, string(body)
	}
	dedicated := func(token, idem, name string, p pending, single bool) (int, string) {
		t.Helper()
		body := map[string]any{"key_id": p.key.KeyID, "action": name, "request_id": p.requestID, "intent_digest": p.digest}
		if single {
			body["single_operator"] = true
		}
		status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/managed-keys/approvals", token, idem, body)
		return status, string(raw)
	}
	recordedSole := func(p pending) bool {
		t.Helper()
		var sole bool
		if err := h.store.SystemPool().QueryRow(t.Context(),
			`SELECT sole_operator FROM operation_approval_decisions WHERE tenant_id = $1 AND request_id = $2 AND approver = $3`,
			h.tenant, p.requestID, soloSubject).Scan(&sole); err != nil {
			t.Fatalf("read recorded decision: %v", err)
		}
		return sole
	}
	execute := func(path, idem string, p pending, action string) {
		t.Helper()
		status, body := doBearer(t, h.ts, http.MethodPost, path, solo, idem, map[string]string{"key_id": p.key.KeyID})
		if status != http.StatusOK || service.calls[action] != 1 {
			t.Fatalf("approved %s: %d %s (provider calls %d)", action, status, body, service.calls[action])
		}
	}

	// Rotate through the shared approval route.
	rotate := request("rotate", "/api/v1/managed-keys/rotate", api.ManagedKeyActionRotate)
	if st, body := generic(solo, "mk-plain", rotate, false); st != http.StatusForbidden || !strings.Contains(body, "cannot approve their own request") {
		t.Fatalf("own approval without the mark: %d %s", st, body)
	}
	if st, body := generic(solo, "mk-mode-off", rotate, true); st != http.StatusForbidden || !strings.Contains(body, "single-operator approval is not available") {
		t.Fatalf("single-operator approval while the mode is off: %d %s", st, body)
	}
	setMode(true)
	if st, body := generic(outsider, "mk-outsider", rotate, true); st != http.StatusForbidden || !strings.Contains(body, "single_operator is for the requester") {
		t.Fatalf("another subject using the mark: %d %s", st, body)
	}
	if st, body := generic(solo, "mk-solo-approve", rotate, true); st != http.StatusOK {
		t.Fatalf("single-operator rotate approval: %d %s", st, body)
	}
	if !recordedSole(rotate) {
		t.Fatal("rotate approval was not recorded as sole_operator")
	}
	execute("/api/v1/managed-keys/rotate", "mk-solo-rotate", rotate, api.ManagedKeyActionRotate)

	// Revoke through the managed-key approval route.
	revoke := request("revoke", "/api/v1/managed-keys/revoke", api.ManagedKeyActionRevoke)
	if st, body := dedicated(solo, "mk-d-plain", "revoke", revoke, false); st != http.StatusForbidden {
		t.Fatalf("managed-key route own approval without the mark: %d %s; want 403", st, body)
	}
	if st, body := dedicated(outsider, "mk-d-outsider", "revoke", revoke, true); st != http.StatusForbidden || !strings.Contains(body, "single_operator is for the requester") {
		t.Fatalf("managed-key route, another subject using the mark: %d %s", st, body)
	}
	if st, body := dedicated(solo, "mk-d-solo", "revoke", revoke, true); st != http.StatusOK {
		t.Fatalf("managed-key route single-operator approval: %d %s", st, body)
	}
	if !recordedSole(revoke) {
		t.Fatal("revoke approval was not recorded as sole_operator")
	}
	execute("/api/v1/managed-keys/revoke", "mk-solo-revoke", revoke, api.ManagedKeyActionRevoke)

	// A second operator ends the standing for the next request.
	zeroize := request("zeroize", "/api/v1/managed-keys/zeroize", api.ManagedKeyActionZeroize)
	if st, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/members/second-keys-operator", solo, "mk-second",
		map[string]any{"display_name": "second", "email": "second-keys@solo.example.test", "roles": []string{"operator"}, "source": "manual"}); st != http.StatusOK {
		t.Fatalf("add a second operator: %d %s", st, body)
	}
	if st, body := generic(solo, "mk-after-second", zeroize, true); st != http.StatusForbidden || !strings.Contains(body, "single-operator approval is not available") {
		t.Fatalf("single-operator approval with a second operator present: %d %s", st, body)
	}
}
