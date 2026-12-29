// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestServedBrowserKubernetesMinimumOnKind(t *testing.T) {
	c := startKindPAMCluster(t, "trstctl-pam-min")
	f, h := c.f, c.f.h
	for _, ttl := range []int{0, 599} {
		request := map[string]any{"target_type": "kubernetes", "target_id": "k8s-gw", "role": "operator", "ttl_seconds": ttl, "browser": true, "method": "stub_pam", "reason": "minimum window", "payload_base64": base64.StdEncoding.EncodeToString([]byte("genuine")), "request_id": uuid.NewString()}
		status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/session-requests", f.requester, "min-"+uuid.NewString(), request)
		if status != http.StatusUnprocessableEntity || !strings.Contains(string(body), "600 seconds") {
			t.Fatalf("ttl_seconds %d entered review with HTTP %d, want 422 explaining the 600 seconds minimum", ttl, status)
		}
	}
	if len(c.serviceAccounts()) != 0 {
		t.Fatal("invalid request created an account")
	}
	opened := f.open("pam-minimum-kubernetes", map[string]any{"target_type": "kubernetes", "target_id": "k8s-gw", "role": "operator", "ttl_seconds": 600, "browser": true})
	if opened.Gateway == nil || opened.Gateway.Ticket != "" {
		t.Fatal("expected browser delivery without a ticket")
	}
	assertPAMCredentialWindow(t, h.servedHarness, opened.ID, 10*time.Minute)
	if status, _ := secretsReq(t, h.servedHarness, http.MethodGet, "/api/v1/access/sessions/"+opened.ID+"/pods", f.requester, nil); status != http.StatusOK {
		t.Fatalf("minimum session cannot list its pods: %d", status)
	}
	if status, _ := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/access/sessions/"+opened.ID+"/terminate", f.operator, "pam-minimum-end", map[string]any{"reason": "end test"}); status != http.StatusAccepted {
		t.Fatalf("terminate: %d", status)
	}
	a201Await(t, "minimum lifetime session account removed", func() bool { return len(c.serviceAccounts()) == 0 })
}

func assertPAMCredentialWindow(t *testing.T, h *servedHarness, sessionID string, lifetime time.Duration) {
	t.Helper()
	session, err := h.store.GetPAMSession(t.Context(), h.tenant, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := h.store.GetDynamicSecretLease(t.Context(), h.tenant, session.BackendRef)
	if err != nil {
		t.Fatal(err)
	}
	// The active row records when the provider returned. The retained pending
	// event records the start of the reviewed window, even across retries.
	pending, ok, err := h.log.EventByID(t.Context(), dynamicSecretEventID(h.tenant, lease.TenantEpoch, "issue-requested", lease.ID))
	if err != nil || !ok || !pending.Time.Equal(session.StartedAt) || lease.IssuedAt.Before(pending.Time) || !lease.IssuedAt.Before(lease.ExpiresAt) {
		t.Fatal("lease did not begin from the reviewed activation")
	}
	if !lease.ExpiresAt.Equal(session.ExpiresAt) || !lease.HardExpiresAt.Equal(session.ExpiresAt) || session.ExpiresAt.Sub(session.StartedAt) != lifetime {
		t.Fatalf("credential window %v..%v (hard %v), approved session %v..%v", lease.IssuedAt, lease.ExpiresAt, lease.HardExpiresAt, session.StartedAt, session.ExpiresAt)
	}

}
