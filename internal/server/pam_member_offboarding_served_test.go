// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// Offboarding a person ends every way in that the platform controls: their
// open privileged session, their unexpired SSH certificate, their waiting
// request and their place on the emergency responder list. Another member's
// objects stay as they were, and reactivating the person brings nothing back.
func TestServedMemberOffboardEndsEveryWayIn(t *testing.T) {
	protocols := sshServedProtocols()
	protocols.SSHUserPrincipals = []string{"deploy"}
	h := newOperatingServedHarness(t, protocols, func(d *Deps) {
		d.PAM = PAMConfig{Enabled: true, DefaultTTL: 5 * time.Minute, MaxTTL: 10 * time.Minute,
			ExpiryInterval: 10 * time.Millisecond, Attestors: []attest.Attestor{servedPAMAttestor{}},
			SSHTargets: []PAMSSHTarget{{TenantID: servedTestTenant, ID: "ssh-edge", Host: "127.0.0.1", Port: 22, Principals: []string{"alice"}}}}
	})
	admin := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "member-admin", []string{string(authz.Wildcard)})
	reviewerOne := seedScopedTokenSubject(t, h.store, h.tenant, "pam-reviewer-one", "access:approve")
	reviewerTwo := seedScopedTokenSubject(t, h.store, h.tenant, "pam-reviewer-two", "access:approve")
	for _, subject := range []string{"bob", "carol"} {
		upsertMember(t, h.ts, admin, subject, []string{"operator"})
	}
	bob := seedScopedTokenSubject(t, h.store, h.tenant, "bob", "access:read", "access:write", "access:sessions.open", "certs:issue")
	carol := seedScopedTokenSubject(t, h.store, h.tenant, "carol", "access:read", "access:write", "access:sessions.open", "certs:issue")

	// bob and carol each hold a session, a certificate and a waiting request.
	type holdings struct {
		sessionID, requestID string
		serial               uint64
	}
	hold := func(token, name string) holdings {
		var out holdings
		session := servedPAMReviewedOpen(t, h, token, reviewerOne, reviewerTwo, name+"-session", map[string]any{
			"target_type": "ssh", "target_id": "ssh-edge", "role": "user", "reason": "maintenance", "method": "stub_pam",
			"payload_base64": "Z2VudWluZQ==", "ssh_public_key": sshTestPublicKey(t), "ssh_principal": "alice", "ttl_seconds": 300,
		})
		out.sessionID = session.ID
		code, text := sshPost(t, h.ts, "/ssh/issue/user", token, name+"-cert", map[string]any{
			"public_key": sshTestPublicKey(t), "key_id": name + "-direct", "principals": []string{"deploy"}, "ttl_seconds": 600})
		var cert struct {
			Serial uint64 `json:"serial"`
		}
		if code != http.StatusOK || json.Unmarshal([]byte(text), &cert) != nil || cert.Serial == 0 {
			t.Fatalf("%s direct certificate = %d %s", name, code, text)
		}
		out.serial = cert.Serial
		code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/access/session-requests", token, name+"-waiting", map[string]any{
			"request_id": uuid.NewString(), "target_type": "ssh", "target_id": "ssh-edge", "role": "user", "reason": "later",
			"method": "stub_pam", "payload_base64": "Z2VudWluZQ==", "ssh_public_key": sshTestPublicKey(t), "ssh_principal": "alice", "ttl_seconds": 300})
		var pending struct {
			ApprovalRequestID string `json:"approval_request_id"`
		}
		if code != http.StatusAccepted || json.Unmarshal(body, &pending) != nil {
			t.Fatalf("%s waiting request = %d %s", name, code, body)
		}
		out.requestID = pending.ApprovalRequestID
		return out
	}
	bobs, carols := hold(bob, "bob"), hold(carol, "carol")
	if code, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/emergency/responders", admin, "responders",
		map[string]any{"subjects": []string{"bob", "carol"}}); code != http.StatusOK {
		t.Fatalf("name the responders = %d %s", code, body)
	}

	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/access/members/bob/offboard", admin, "offboard-bob",
		map[string]string{"reason": "left the company"})
	var out struct {
		Ended struct {
			PAMSessions         int `json:"pam_sessions"`
			SSHCertificates     int `json:"ssh_certificates"`
			ApprovalRequests    int `json:"approval_requests"`
			EmergencyResponders int `json:"emergency_responders"`
			SSHReach            *struct {
				NoAgentKeepsList bool   `json:"no_agent_keeps_list"`
				FetchCommand     string `json:"fetch_command"`
			} `json:"ssh_reach"`
		} `json:"ended"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &out) != nil {
		t.Fatalf("offboard = %d %s", code, body)
	}
	// No host agent reports a list here, so the answer says every host must fetch it.
	if out.Ended.SSHReach == nil || !out.Ended.SSHReach.NoAgentKeepsList || !strings.Contains(out.Ended.SSHReach.FetchCommand, "/ssh/krl") {
		t.Fatalf("offboarding did not say which hosts hold the revocation list: %s", body)
	}
	if out.Ended.PAMSessions != 1 || out.Ended.SSHCertificates != 1 || out.Ended.ApprovalRequests != 1 || out.Ended.EmergencyResponders != 1 {
		t.Fatalf("offboard ended %+v, want one session, certificates, one request and one responder: %s", out.Ended, body)
	}

	settled := func(id string) string {
		session, err := h.store.GetPAMSession(t.Context(), h.tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		return session.Status
	}
	// The expiry worker finishes the session revocation.
	go h.srv.RunPAMSessionExpiry(t.Context())
	a201Await(t, "bob's session ends", func() bool { return settled(bobs.sessionID) == store.PAMSessionStatusRevoked })
	if status := settled(carols.sessionID); status != "active" {
		t.Fatalf("carol's session is %s after bob's offboarding", status)
	}
	if err := h.srv.protocols.ssh.syncRevocations(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if !h.srv.protocols.ssh.krl.IsRevoked(bobs.serial, "") {
		t.Fatal("bob's direct SSH certificate is not in the key revocation list")
	}
	if h.srv.protocols.ssh.krl.IsRevoked(carols.serial, "") {
		t.Fatal("carol's SSH certificate was revoked")
	}
	for id, want := range map[string]string{bobs.requestID: "superseded", carols.requestID: "pending"} {
		request, err := h.store.GetOperationApproval(t.Context(), h.tenant, id)
		if err != nil || request.Status != want {
			t.Fatalf("request %s = %+v, %v; want %s", id, request.Status, err, want)
		}
	}
	responders, err := h.store.ListPAMEmergencyResponders(t.Context(), h.tenant)
	if err != nil || !slices.Equal(responders, []string{"carol"}) {
		t.Fatalf("responders = %v, %v; want only carol", responders, err)
	}

	// A repeated offboarding ends nothing more, and rehiring brings nothing back.
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/access/members/bob/offboard", admin, "offboard-bob-again", map[string]string{"reason": "again"})
	if code != http.StatusOK || json.Unmarshal(body, &out) != nil || out.Ended.PAMSessions+out.Ended.SSHCertificates+out.Ended.ApprovalRequests+out.Ended.EmergencyResponders != 0 {
		t.Fatalf("repeated offboard = %d %s", code, body)
	}
	upsertMember(t, h.ts, admin, "bob", []string{"operator"})
	if status := settled(bobs.sessionID); status != store.PAMSessionStatusRevoked {
		t.Fatalf("bob's session came back as %s after rehiring", status)
	}
	if responders, _ := h.store.ListPAMEmergencyResponders(t.Context(), h.tenant); slices.Contains(responders, "bob") {
		t.Fatal("bob is a responder again after rehiring")
	}
}
