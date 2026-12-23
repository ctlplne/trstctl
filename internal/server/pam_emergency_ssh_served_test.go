// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/projections"
)

// Emergency access straight to an SSH server (no gateway) signs a certificate
// for a named responder at once. The opening records its signing before it
// starts, so the session completes and the responder receives the certificate;
// an opening the target refuses leaves no active session and a grant that says
// no access was given.
func TestServedEmergencyAccessToSSHTarget(t *testing.T) {
	h := newOperatingServedHarness(t, sshServedProtocols(), func(d *Deps) {
		d.PAM = PAMConfig{Enabled: true, DefaultTTL: 2 * time.Minute, MaxTTL: 3 * time.Minute,
			ExpiryInterval: 10 * time.Millisecond, Attestors: []attest.Attestor{servedPAMAttestor{}},
			SSHTargets: []PAMSSHTarget{{TenantID: servedTestTenant, ID: "ssh-edge", Host: "127.0.0.1", Port: 22, Principals: []string{"deploy"}}}}
	})
	go h.srv.RunPAMSessionExpiry(t.Context())
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "emergency-admin", "access:read", "access:write", "access:targets.write", "access:approve")
	responder := seedScopedTokenSubject(t, h.store, h.tenant, "oncall@ops.example", "access:read", "access:sessions.open")
	if status, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/emergency/responders", admin, "ssh-responders",
		map[string]any{"subjects": []string{"oncall@ops.example"}}); status != http.StatusOK {
		t.Fatalf("name the responder = %d %s", status, body)
	}
	open := func(key, principal string) (int, []byte) {
		return secretsReqKey(t, h, http.MethodPost, "/api/v1/access/emergency-sessions", responder, key, map[string]any{
			"target_type": "ssh", "target_id": "ssh-edge", "role": "user", "reason": "primary host refusing logins",
			"method": "stub_pam", "payload_base64": "Z2VudWluZQ==", "ssh_public_key": sshTestPublicKey(t),
			"ssh_principal": principal, "ttl_seconds": 120})
	}

	status, body := open("ssh-emergency-ok", "deploy")
	var opened struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		SSH    *struct {
			Certificate string `json:"certificate"`
			Serial      uint64 `json:"serial"`
		} `json:"ssh"`
		Emergency struct {
			Review struct {
				Status string `json:"status"`
			} `json:"review"`
		} `json:"emergency"`
	}
	if status != http.StatusCreated || json.Unmarshal(body, &opened) != nil || opened.SSH == nil || opened.SSH.Certificate == "" || opened.Status != "active" {
		t.Fatalf("emergency SSH open = %d %s", status, body)
	}
	activation, err := h.store.GetPAMSSHActivation(t.Context(), h.tenant, opened.ID)
	if err != nil || activation.Status != "completed" {
		t.Fatalf("signing record = %+v, %v; want completed", activation, err)
	}

	// The signer fails after the grant is recorded.
	h.srv.pam.afterSSHSign = func([]byte, uint64) error { return errors.New("injected signer failure") }
	status, body = open("ssh-emergency-refused", "deploy")
	h.srv.pam.afterSSHSign = nil
	if status == http.StatusCreated {
		t.Fatalf("an opening whose signing failed was granted: %s", body)
	}
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/access/emergency-sessions", admin, nil)
	var grants struct {
		Items []struct {
			SessionID string `json:"session_id"`
			Review    struct {
				Status string `json:"status"`
			} `json:"review"`
		} `json:"items"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &grants) != nil {
		t.Fatalf("list grants = %d %s", status, body)
	}
	pending, notOpened := 0, 0
	for _, g := range grants.Items {
		switch g.Review.Status {
		case "pending":
			pending++
		case "not_opened":
			notOpened++
		}
	}
	if pending != 1 || notOpened != 1 {
		t.Fatalf("grants: %d pending, %d not opened; want one each: %s", pending, notOpened, body)
	}
	if n := pamEventCount(t, h, projections.EventPAMEmergencyFailed); n != 1 {
		t.Fatalf("failure events = %d, want 1", n)
	}
	sessions, err := h.store.ListPAMSessions(t.Context(), h.tenant, 10, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sessions {
		if s.ID != opened.ID && s.Status == "active" {
			t.Fatalf("the refused opening left session %s active", s.ID)
		}
	}
}
