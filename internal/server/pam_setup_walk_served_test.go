// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// The whole way a person sets privileged access up and uses it, with nothing
// but the calls the console makes: template, folder, target, a change to the
// target, request, approval, session, check-in and the record of it. Both with
// a second person approving and with one operator alone.
func TestServedPrivilegedAccessSetupWalk(t *testing.T) {
	for _, tc := range []struct {
		name string
		sole bool
	}{{"another person approves", false}, {"single operator", true}} {
		t.Run(tc.name, func(t *testing.T) { walkPrivilegedAccessSetup(t, tc.sole) })
	}
}

func walkPrivilegedAccessSetup(t *testing.T, sole bool) {
	pgDSN, stopPG := startPAMPostgres(t)
	t.Cleanup(stopPG)
	seedPAMPostgresTable(t, pgDSN)
	ref := pamPostgresAdminFileRef(t, pgDSN)
	const clientID = "trstctl-ui"
	idp := newMockIdP(t, clientID)
	console := httptest.NewUnstartedServer(nil)
	t.Cleanup(console.Close)
	baseURL := "http://" + console.Listener.Addr().String()
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.OIDC = config.OIDC{Enabled: true, Issuer: idp.issuer, ClientID: clientID,
			AuthEndpoint: idp.issuer + "/authorize", TokenEndpoint: idp.issuer + "/token", RedirectURI: baseURL + "/auth/callback",
			JWKSJSON: idp.jwksJSON(t), SessionSecretFile: t.TempDir() + "/session.secret", SessionTTL: "1h", TenantClaim: "tenant", ClaimIsTenant: true, DefaultRoles: []string{"operator"}}
		wirePAMPostgresProvider(d, ref, 10*time.Minute)
		d.PAM = PAMConfig{Enabled: true, MaxTTL: 5 * time.Minute, ExpiryInterval: 250 * time.Millisecond}
	})
	startServedExternalCADispatcher(t, h)
	console.Config.Handler = h.ts.Config.Handler
	console.Start()

	idp.registerUser("walk", "person", map[string]any{"tenant": h.tenant, "auth_time": time.Now().Unix()})
	jar := newJar()
	servedOIDCLoginF263(t, baseURL, idp, jar, "walk")
	session := func(method, path string, body any, want int) []byte {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		code, reply := mutateViaSession(t, baseURL, jar, method, path, raw, uuid.NewString())
		if code != want {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, code, want, reply)
		}
		return reply
	}
	registrar := seedScopedTokenSubject(t, h.store, h.tenant, "person", "access:read", "access:write", "access:approve", "access:targets.write")
	call := func(token, method, path string, body any, want int) []byte {
		t.Helper()
		code, reply := secretsReqKey(t, h, method, path, token, uuid.NewString(), body)
		if code != want {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, code, want, reply)
		}
		return reply
	}
	if sole {
		if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, true, "person"); err != nil {
			t.Fatalf("set single-operator mode: %v", err)
		}
	}

	var template api.PAMAccessTemplate
	decodeWalk(t, call(registrar, http.MethodPost, "/api/v1/access/templates",
		map[string]any{"name": "on-call", "reason": "On-call database access", "required_approvals": 1, "max_ttl_seconds": 120}, http.StatusCreated), &template)
	call(registrar, http.MethodPut, "/api/v1/access/folders/on-call", map[string]any{"template_id": template.ID, "revision": 0, "description": ""}, http.StatusOK)

	// Registered without personal sessions, as a first try often is.
	var target api.PAMTarget
	decodeWalk(t, call(registrar, http.MethodPost, "/api/v1/access/targets",
		map[string]any{"id": "orders", "target_type": "postgres", "provider_id": "pam-pg-provider", "allowed_roles": []string{"readonly"}, "folder": "on-call"},
		http.StatusCreated), &target)
	if target.Revision != 1 || target.AllowPersonalSessions {
		t.Fatalf("registered target = %+v", target)
	}
	ask := func(want int) (map[string]any, api.PAMApprovalRequest) {
		t.Helper()
		command := map[string]any{"request_id": uuid.NewString(), "target_type": "postgres", "target_id": "orders", "role": "readonly",
			"method": "browser_session", "payload_base64": "", "reason": "Check a stuck order", "ttl_seconds": 60}
		var pending api.PAMApprovalRequest
		raw := session(http.MethodPost, "/api/v1/access/session-requests", command, want)
		if want == http.StatusAccepted {
			decodeWalk(t, raw, &pending)
			command["approval_request_id"], command["intent_digest"] = pending.ApprovalRequestID, pending.IntentDigest
		}
		return command, pending
	}
	ask(http.StatusForbidden)

	// The setting can be changed now.
	const path = "/api/v1/access/targets/postgres/orders"
	change := map[string]any{"revision": 1, "provider_id": "pam-pg-provider", "allowed_roles": []string{"readonly"}, "folder": "on-call", "allow_personal_sessions": true}
	viewer := seedScopedTokenSubject(t, h.store, h.tenant, "viewer", "access:read", "access:write")
	call(viewer, http.MethodPut, path, change, http.StatusForbidden)
	call(registrar, http.MethodPut, "/api/v1/access/targets/postgres/nothing", change, http.StatusNotFound)
	call(registrar, http.MethodPut, path, map[string]any{"revision": 1, "dry_run": true, "provider_id": "pam-pg-provider", "allowed_roles": []string{"readonly"}}, http.StatusBadRequest)
	key, beforeChange := uuid.NewString(), time.Now()
	code, first := secretsReqKey(t, h, http.MethodPut, path, registrar, key, change)
	decodeWalk(t, first, &target)
	if code != http.StatusOK || target.Revision != 2 || !target.AllowPersonalSessions || target.Folder != "on-call" {
		t.Fatalf("change target = %d %s", code, first)
	}
	if code, again := secretsReqKey(t, h, http.MethodPut, path, registrar, key, change); code != http.StatusOK || string(again) != string(first) {
		t.Fatalf("replayed change = %d %s", code, again)
	}
	call(registrar, http.MethodPut, path, change, http.StatusConflict) // stale revision
	// A retry that finds no stored reply, as after a crash, still finds the
	// change it made; the same key cannot make another one.
	retried := api.PAMTarget{ID: "orders", TargetType: "postgres", ProviderID: "pam-pg-provider", AllowedRoles: []string{"readonly"},
		Folder: "on-call", AllowPersonalSessions: true, Revision: 1}
	if again, err := h.srv.UpdatePAMTarget(t.Context(), h.tenant, "person", key, retried); err != nil || again.Revision != 2 {
		t.Fatalf("retried change = %+v, %v", again, err)
	}
	retried.AllowPersonalSessions = false
	if _, err := h.srv.UpdatePAMTarget(t.Context(), h.tenant, "person", key, retried); !errors.Is(err, api.ErrPAMTargetConflict) {
		t.Fatalf("other settings under a used key: %v", err)
	}
	if pamEventCount(t, h, "pam.target.updated") != 1 {
		t.Fatal("expected exactly one recorded change")
	}
	// A session that began to open before the change does not go to the new destination.
	if err := h.srv.pam.requireTargetUnchangedSince(t.Context(), h.tenant, "postgres", "orders", beforeChange); !errors.Is(err, api.ErrPAMRejected) {
		t.Fatalf("a session from before the change: %v", err)
	}
	if err := h.srv.pam.requireTargetUnchangedSince(t.Context(), h.tenant, "postgres", "orders", time.Now()); err != nil {
		t.Fatalf("a session from after the change: %v", err)
	}
	if sole {
		// The tokens above belong to nobody who can sign in; the signed-in
		// person stays the only operator.
		var standing struct {
			Enabled bool `json:"enabled"`
		}
		decodeWalk(t, call(registrar, http.MethodGet, "/api/v1/tenant/single-operator", nil, http.StatusOK), &standing)
		if !standing.Enabled {
			t.Fatal("single-operator mode is off")
		}
	}

	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer", "access:read", "access:approve")
	approve := func(pending api.PAMApprovalRequest) {
		t.Helper()
		review := "/api/v1/approval-requests/" + pending.ApprovalRequestID + "/approvals"
		if sole {
			session(http.MethodPost, review, map[string]any{"intent_digest": pending.IntentDigest, "single_operator": true}, http.StatusOK)
			return
		}
		call(reviewer, http.MethodPost, review, map[string]any{"intent_digest": pending.IntentDigest}, http.StatusOK)
	}
	if sole {
		// Seeding a second approver would end the single-operator standing.
		reviewer = ""
	}

	// A change made after the review voids it: the reviewers saw other settings.
	command, pending := ask(http.StatusAccepted)
	if pending.RequiredApprovals != 1 {
		t.Fatalf("required approvals = %d, want the template's 1", pending.RequiredApprovals)
	}
	approve(pending)
	change["revision"], change["allow_personal_sessions"] = 2, true
	change["folder"] = ""
	call(registrar, http.MethodPut, path, change, http.StatusOK)
	session(http.MethodPost, "/api/v1/access/sessions", command, http.StatusForbidden)

	command, pending = ask(http.StatusAccepted)
	approve(pending)
	var opened servedPAMSessionResponse
	decodeWalk(t, session(http.MethodPost, "/api/v1/access/sessions", command, http.StatusCreated), &opened)
	if opened.Postgres == nil || opened.Status != "active" {
		t.Fatalf("opened session = %+v", opened)
	}
	assertPAMPostgresAccess(t, opened.Postgres.DSN, pgDSN, true)

	// The destination cannot move under a session that is open.
	change["revision"] = 3
	if reply := call(registrar, http.MethodPut, path, change, http.StatusConflict); !strings.Contains(string(reply), "end it, then change the target") {
		t.Fatalf("change under an open session: %s", reply)
	}

	// Check in: end the session.
	session(http.MethodPost, "/api/v1/access/sessions/"+opened.ID+"/revoke", map[string]any{"reason": "Done"}, http.StatusAccepted)
	ctx := t.Context()
	go h.srv.RunPAMSessionExpiry(ctx)
	var record store.PAMSession
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(150 * time.Millisecond) {
		var err error
		if record, err = h.store.GetPAMSession(ctx, h.tenant, opened.ID); err != nil {
			t.Fatal(err)
		}
		if record.Status == store.PAMSessionStatusRevoked {
			break
		}
	}
	if record.Status != store.PAMSessionStatusRevoked || record.RequestedBy != "person" || record.RevocationReason != "Done" {
		t.Fatalf("session record = %s by %s (%s)", record.Status, record.RequestedBy, record.RevocationReason)
	}
	assertPAMPostgresAccess(t, opened.Postgres.DSN, pgDSN, false)
	call(registrar, http.MethodPut, path, change, http.StatusOK)
	for _, event := range []string{"pam.target.registered", "pam.target.updated", "pam.session.started", "pam.session.revoked"} {
		if !h.hasEvent(t, event) {
			t.Errorf("the record lacks %s", event)
		}
	}
}

func decodeWalk(t *testing.T, raw []byte, out any) {
	t.Helper()
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
}
