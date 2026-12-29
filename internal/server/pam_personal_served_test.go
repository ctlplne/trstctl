// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
)

func TestServedPersonalPAMRequiresARealSignInAndDistinctReview(t *testing.T) {
	pgDSN, stopPG := startPAMPostgres(t)
	defer stopPG()
	seedPAMPostgresTable(t, pgDSN)
	ref := pamPostgresAdminFileRef(t, pgDSN)
	const clientID = "trstctl-ui"
	idp := newMockIdP(t, clientID)
	console := httptest.NewUnstartedServer(nil)
	defer console.Close()
	baseURL := "http://" + console.Listener.Addr().String()
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.OIDC = config.OIDC{Enabled: true, Issuer: idp.issuer, ClientID: clientID,
			AuthEndpoint: idp.issuer + "/authorize", TokenEndpoint: idp.issuer + "/token", RedirectURI: baseURL + "/auth/callback",
			JWKSJSON: idp.jwksJSON(t), SessionSecretFile: t.TempDir() + "/session.secret", SessionTTL: "1h", TenantClaim: "tenant", ClaimIsTenant: true, DefaultRoles: []string{"operator"}}
		wirePAMPostgresProvider(d, ref, time.Minute)
		d.PAM = PAMConfig{Enabled: true, RequiredApprovals: 2, MaxTTL: time.Minute, ExpiryInterval: 250 * time.Millisecond,
			PostgresTargets: []PAMPostgresTarget{{TenantID: servedTestTenant, ID: "approval-pg", ProviderID: "pam-pg-provider", AllowedRoles: []string{"readonly"}}}}
	})
	startServedExternalCADispatcher(t, h)

	console.Config.Handler = h.ts.Config.Handler
	console.Start()
	// Same operator, two independent sessions. The sign-in time comes from
	// the signed identity provider claim, never from a field in the command.
	login := func(code, subject string, age time.Duration) http.CookieJar {
		t.Helper()
		idp.registerUser(code, subject, map[string]any{"tenant": h.tenant, "auth_time": time.Now().Add(-age).Unix()})
		jar := newJar()
		servedOIDCLoginF263(t, baseURL, idp, jar, code)
		return jar
	}
	fresh := login("new", "person", 0)
	stale := login("old", "person", time.Hour)
	other := login("other", "colleague", 0)
	token := seedScopedTokenSubject(t, h.store, h.tenant, "person", "access:read", "access:write", "access:approve")
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "registrar", "access:read", "access:write", "access:targets.write")
	const proposal = "/api/v1/access/session-requests"
	const activate = "/api/v1/access/sessions"
	send := func(jar http.CookieJar, path, key string, command any, want int) []byte {
		t.Helper()
		raw, err := json.Marshal(command)
		if err != nil {
			t.Fatal(err)
		}
		code, reply := mutateViaSession(t, baseURL, jar, http.MethodPost, path, raw, key)
		if code != want {
			t.Fatalf("%s status %d, want %d", key, code, want)
		}
		return reply
	}
	cmd := map[string]any{"request_id": uuid.NewString(), "target_type": "postgres", "target_id": "approval-pg", "role": "readonly", "method": "browser_session", "payload_base64": "", "reason": "Inspect reporting replica", "ttl_seconds": 8}
	send(fresh, proposal, "personal-off", cmd, http.StatusForbidden)
	withoutReason := maps.Clone(cmd)
	delete(withoutReason, "reason")
	send(fresh, proposal, "personal-reason", withoutReason, http.StatusUnprocessableEntity)
	code, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/access/targets", admin, "register-personal", map[string]any{"id": "staff", "target_type": "postgres", "provider_id": "pam-pg-provider", "allowed_roles": []string{"readonly"}, "allow_personal_sessions": true})
	var target struct {
		Personal bool `json:"allow_personal_sessions"`
	}
	if code != http.StatusCreated || json.Unmarshal(raw, &target) != nil || !target.Personal {
		t.Fatalf("register personal target: status %d, personal %t", code, target.Personal)
	}
	cmd["target_id"] = "staff"
	send(stale, proposal, "personal-stale", cmd, http.StatusUnauthorized)
	bad := maps.Clone(cmd)
	bad["payload_base64"] = "YWJj"
	send(fresh, proposal, "personal-evidence", bad, http.StatusBadRequest)
	bad["payload_base64"] = ""
	bad["method"] = "stub_pam"
	send(fresh, proposal, "workload-no-proof", bad, http.StatusBadRequest)
	if code, _ := secretsReqKey(t, h, http.MethodPost, proposal, token, "personal-api", cmd); code != http.StatusUnauthorized {
		t.Fatalf("bearer proposal status %d", code)
	}
	var pending api.PAMApprovalRequest
	raw = send(fresh, proposal, "personal-review", cmd, http.StatusAccepted)
	if json.Unmarshal(raw, &pending) != nil || pending.Subject != "person" || pending.Status != "pending" || pending.RequiredApprovals != 2 || pending.ApprovalRequestID == "" {
		t.Fatal("expected pending review of the signed-in person")
	}
	if code, _ := secretsReqKey(t, h, http.MethodPost, proposal, token, "personal-review", cmd); code != http.StatusUnauthorized {
		t.Fatalf("bearer proposal replay status %d", code)
	}
	decision := map[string]any{"intent_digest": pending.IntentDigest}
	review := "/api/v1/approval-requests/" + pending.ApprovalRequestID + "/approvals"
	send(fresh, review, "personal-self", decision, http.StatusForbidden)
	marked := maps.Clone(decision)
	marked["single_operator"] = true
	send(fresh, review, "personal-self-sole", marked, http.StatusForbidden)
	denied := maps.Clone(cmd)
	denied["request_id"] = uuid.NewString()
	denied["reason"] = "Denied request"
	var refused api.PAMApprovalRequest
	if json.Unmarshal(send(fresh, proposal, "personal-refusal", denied, http.StatusAccepted), &refused) != nil || refused.ApprovalRequestID == "" {
		t.Fatal("missing refusal receipt")
	}
	denier := seedScopedTokenSubject(t, h.store, h.tenant, "denier", "access:read", "access:approve")
	if code, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+refused.ApprovalRequestID+"/denials", denier, "personal-deny", map[string]any{"intent_digest": refused.IntentDigest, "reason": "Outside maintenance window"}); code != http.StatusOK {
		t.Fatalf("denial status %d", code)
	}
	denied["approval_request_id"], denied["intent_digest"] = refused.ApprovalRequestID, refused.IntentDigest
	send(fresh, activate, "personal-denied", denied, http.StatusConflict)

	cmd["approval_request_id"], cmd["intent_digest"] = pending.ApprovalRequestID, pending.IntentDigest
	for i, subject := range []string{"reviewer-a", "reviewer-b"} {
		if i == 1 {
			send(fresh, activate, "personal-early", cmd, http.StatusConflict)
		}
		reviewer := seedScopedTokenSubject(t, h.store, h.tenant, subject, "access:read", "access:approve")
		if code, _ := secretsReqKey(t, h, http.MethodPost, review, reviewer, subject, decision); code != http.StatusOK {
			t.Fatalf("review %d status %d", i, code)
		}
	}
	send(stale, activate, "personal-stale-open", cmd, http.StatusUnauthorized)
	send(other, activate, "personal-other-open", cmd, http.StatusForbidden)
	changed := maps.Clone(cmd)
	changed["ttl_seconds"] = 9
	send(fresh, activate, "personal-changed", changed, http.StatusForbidden)
	if pamEventCount(t, h, "pam.session.started") != 0 {
		t.Fatal("premature start")
	}
	var opened servedPAMSessionResponse
	raw = send(fresh, activate, "personal-open", cmd, http.StatusCreated)
	if json.Unmarshal(raw, &opened) != nil || opened.Postgres == nil || opened.Attestation == nil || opened.Attestation.Method != "browser_session" || opened.Subject != "person" || opened.Status != "active" {
		t.Fatal("expected one active personal session and browser evidence")
	}
	assertPAMPostgresAccess(t, opened.Postgres.DSN, pgDSN, true)
	send(stale, activate, "personal-open", cmd, http.StatusUnauthorized)
	if code, _ := secretsReqKey(t, h, http.MethodPost, activate, token, "personal-open", cmd); code != http.StatusUnauthorized {
		t.Fatalf("bearer cached activation status %d", code)
	}
	if !bytes.Equal(raw, send(fresh, activate, "personal-open", cmd, http.StatusCreated)) || pamEventCount(t, h, "pam.session.started") != 1 {
		t.Fatal("activation replay changed the grant")
	}
	// With the cleanup worker stopped, PostgreSQL itself must enforce the
	// deadline. An HTTP replay must also refuse to return the old password.
	if until := pamPostgresRoleValidUntil(t, pgDSN, opened.Postgres.Username); until.After(opened.ExpiresAt.Add(time.Second)) {
		t.Fatal("password exceeds personal session deadline")
	}
	time.Sleep(time.Until(opened.ExpiresAt.Add(250 * time.Millisecond)))
	assertPAMPostgresAccess(t, opened.Postgres.DSN, pgDSN, false)
	send(fresh, activate, "personal-open", cmd, http.StatusConflict)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); h.srv.RunPAMSessionExpiry(ctx) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) && (pamPostgresRoleExists(t, pgDSN, opened.Postgres.Username) || !h.hasEvent(t, "pam.session.expired")) {
		time.Sleep(150 * time.Millisecond)
	}
	if pamPostgresRoleExists(t, pgDSN, opened.Postgres.Username) || !h.hasEvent(t, "pam.session.expired") {
		t.Fatal("grant did not expire and remove the database role")
	}
	assertPAMPostgresAccess(t, opened.Postgres.DSN, pgDSN, false)
	send(fresh, activate, "personal-open", cmd, http.StatusConflict)
}

func TestPersonalSessionTargetsRequireExplicitConfiguration(t *testing.T) {
	cfg := config.PAM{Enabled: true,
		PostgresTargets:   []config.PAMPostgresTarget{{ID: "old"}, {ID: "new", AllowPersonalSessions: true}},
		DatabaseTargets:   []config.PAMDatabaseTarget{{ID: "service", AllowPersonalSessions: true}},
		KubernetesTargets: []config.PAMKubernetesTarget{{ID: "cluster", AllowPersonalSessions: true}},
		SSHTargets:        []config.PAMSSHTarget{{ID: "host", AllowPersonalSessions: true}},
	}
	saved, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var decoded config.PAM
	if err := json.Unmarshal(saved, &decoded); err != nil {
		t.Fatal(err)
	}
	targets := pamFromConfig(decoded)
	if targets.PostgresTargets[0].AllowPersonalSessions || !targets.PostgresTargets[1].AllowPersonalSessions ||
		!targets.DatabaseTargets[0].AllowPersonalSessions || !targets.DatabaseTargets[1].AllowPersonalSessions || !targets.SSHTargets[0].AllowPersonalSessions {
		t.Fatal("personal target opt-in lost or unexpectedly enabled")
	}
	// Keep pre-upgrade workload command digests stable for default targets.
	for _, target := range []any{targets.PostgresTargets[0], PAMSSHTarget{}, PAMDatabaseTarget{}} {
		legacy, err := json.Marshal(target)
		if err != nil || bytes.Contains(legacy, []byte("allow_personal_sessions")) {
			t.Fatal("legacy approval encoding changed")
		}
	}
}

func TestServedPersonalPAMGatewayRecordsReviewedDatabaseUse(t *testing.T) {
	const clientID = "trstctl-ui"
	idp := newMockIdP(t, clientID)
	console := httptest.NewUnstartedServer(nil)
	defer console.Close()
	baseURL := "http://" + console.Listener.Addr().String()
	f := startGatewayFixture(t, gatewayFixtureOptions{personalOIDC: &config.OIDC{
		Enabled: true, Issuer: idp.issuer, ClientID: clientID, AuthEndpoint: idp.issuer + "/authorize", TokenEndpoint: idp.issuer + "/token",
		RedirectURI: baseURL + "/auth/callback", JWKSJSON: idp.jwksJSON(t), SessionSecretFile: t.TempDir() + "/session.secret",
		SessionTTL: "1h", TenantClaim: "tenant", ClaimIsTenant: true, DefaultRoles: []string{"operator"},
	}})
	h := f.h
	console.Config.Handler = h.srv.Handler()
	console.Start()
	idp.registerUser("console", "analyst", map[string]any{"tenant": h.tenant, "auth_time": time.Now().Unix()})
	jar := newJar()
	servedOIDCLoginF263(t, baseURL, idp, jar, "console")
	send := func(path, key string, command any, want int) []byte {
		t.Helper()
		raw, err := json.Marshal(command)
		if err != nil {
			t.Fatal(err)
		}
		status, reply := mutateViaSession(t, baseURL, jar, http.MethodPost, path, raw, key)
		if status != want {
			t.Fatalf("%s returned %d, want %d", key, status, want)
		}
		return reply
	}
	cmd := map[string]any{"request_id": uuid.NewString(), "target_type": "postgres", "target_id": "pg-gw", "role": "readonly", "ttl_seconds": 50,
		"browser": true, "method": api.PAMPersonalMethod, "payload_base64": "", "reason": "Check aggregate totals"}
	var pending api.PAMApprovalRequest
	if json.Unmarshal(send("/api/v1/access/session-requests", "personal-gateway-review", cmd, http.StatusAccepted), &pending) != nil ||
		pending.ApprovalRequestID == "" || pending.Subject != "analyst" || pending.RequiredApprovals != 2 {
		t.Fatal("expected independent personal review")
	}
	for i, reviewer := range []string{f.reviewerOne, f.reviewerTwo} {
		if code, _ := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/approval-requests/"+pending.ApprovalRequestID+"/approvals", reviewer,
			"personal-gateway-"+uuid.NewString(), map[string]any{"intent_digest": pending.IntentDigest}); code != http.StatusOK {
			t.Fatalf("review %d status %d", i, code)
		}
	}
	cmd["approval_request_id"], cmd["intent_digest"] = pending.ApprovalRequestID, pending.IntentDigest
	var opened api.PAMSession
	if json.Unmarshal(send("/api/v1/access/sessions", "personal-gateway-open", cmd, http.StatusCreated), &opened) != nil ||
		opened.Delivery != "gateway" || opened.Gateway == nil || len(opened.Gateway.Ticket) != 0 || opened.Postgres != nil || opened.Subject != "analyst" || opened.ID == "" {
		t.Fatal("expected a personal gateway session without upstream credentials")
	}
	path := "/api/v1/access/sessions/" + opened.ID
	const sql = "SELECT count(*) AS seeded FROM public.pam_smoke"
	read := map[string]any{"sql": sql}
	var rows api.PAMQueryResult
	if json.Unmarshal(send(path+"/queries", "personal-gateway-query", read, http.StatusOK), &rows) != nil ||
		len(rows.Rows) != 1 || len(rows.Rows[0]) != 1 || rows.Rows[0][0] == nil || *rows.Rows[0][0] != "1" {
		t.Fatal("personal gateway did not read the seeded row")
	}
	a201Await(t, "record the reviewed personal query", func() bool { return strings.Contains(recordingText(t, h, opened.ID), sql) })
	if code, _ := secretsReqKey(t, h.servedHarness, http.MethodPost, path+"/terminate", f.operator, "personal-stop", map[string]any{"reason": "Review complete"}); code != http.StatusAccepted {
		t.Fatalf("terminate status %d", code)
	}
	a201Await(t, "ended personal gateway stops handling new queries", func() bool {
		raw, err := json.Marshal(read)
		if err != nil {
			t.Fatal(err)
		}
		code, _ := mutateViaSession(t, baseURL, jar, http.MethodPost, path+"/queries", raw, uuid.NewString())
		return code == http.StatusForbidden || code == http.StatusConflict
	})
}
