// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
)

// Asking for browser delivery must not create a direct login. The requester
// can choose the transport on activation, after approval, so check both steps.
func TestServedPAMDirectTargetDeclinesBrowserBeforeGrant(t *testing.T) {
	pgDSN, stopPG := startPAMPostgres(t)
	defer stopPG()
	seedPAMPostgresTable(t, pgDSN)
	admin := pamPostgresAdminFileRef(t, pgDSN)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		wirePAMPostgresProvider(d, admin, time.Minute)
		d.PAM = PAMConfig{Enabled: true, MaxTTL: time.Minute, Attestors: []attest.Attestor{servedPAMAttestor{}}, PostgresTargets: []PAMPostgresTarget{{TenantID: servedTestTenant, ID: "direct-report", ProviderID: "pam-pg-provider", AllowedRoles: []string{"readonly"}}}}
	})
	startServedExternalCADispatcher(t, h)
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "reporter", "access:write", "access:read")
	one := seedScopedTokenSubject(t, h.store, h.tenant, "reports-reviewer-1", "access:approve")
	two := seedScopedTokenSubject(t, h.store, h.tenant, "reports-reviewer-2", "access:approve")
	const path = "/api/v1/access/"
	body := map[string]any{
		"request_id": "0d120156-5d9d-4fc5-9bd6-890498b18130", "target_type": "postgres", "target_id": "direct-report", "role": "readonly",
		"reason": "read a report", "method": "stub_pam", "payload_base64": base64.StdEncoding.EncodeToString([]byte("genuine")), "ttl_seconds": 30, "browser": true,
	}
	if code, _ := secretsReqKey(t, h, http.MethodPost, path+"session-requests", requester, "direct-browser-request", body); code != http.StatusUnprocessableEntity {
		t.Errorf("browser review on direct target returned %d, want 422", code)
	}
	delete(body, "browser")
	servedPAMApproveOpen(t, h, requester, one, two, "review-direct", body)
	body["browser"] = true
	if code, _ := secretsReqKey(t, h, http.MethodPost, path+"sessions", requester, "direct-browser-activation", body); code != http.StatusUnprocessableEntity {
		t.Fatalf("browser activation on direct target returned %d, want 422", code)
	}
	if pamEventCount(t, h, "pam.session.started") != 0 {
		t.Fatal("an unusable browser request opened a direct session")
	}
	delete(body, "browser")
	direct := servedPAMOpen(t, h, requester, "direct-activation", body)
	if direct.Postgres == nil || pamEventCount(t, h, "pam.session.started") != 1 {
		t.Fatal("valid direct activation did not create exactly one login")
	}
	assertPAMPostgresAccess(t, direct.Postgres.DSN, pgDSN, true)
}

// prepare-source provisions "reader". A target must keep that exact role
// through registration, approval, the actual PostgreSQL grant and cleanup.
func TestServedPAMGuidedPostgresReader(t *testing.T) {
	checkGuidedPostgresReader(t, 10*time.Millisecond)
}

// An operator should not have to wait for one periodic sweep to queue a
// revocation and another to discover the result. Start the worker before
// registration, just as the installed service does.
func TestServedPAMRevocationBetweenSweeps(t *testing.T) {
	checkGuidedPostgresReader(t, 0)
}

func checkGuidedPostgresReader(t *testing.T, interval time.Duration) {
	t.Helper()
	pgDSN, stopPG := startPAMPostgres(t)
	defer stopPG()
	seedPAMPostgresTable(t, pgDSN)
	ref := pamPostgresAdminFileRef(t, pgDSN)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		wirePAMPostgresProvider(d, ref, time.Minute)
		providers := d.TenantDynamicSecretProviders[servedTestTenant]
		base := providers[0].(*configuredDynamicProvider)
		for _, id := range []string{"guided-pg", "misleading-pg", "misleading-legacy"} {
			cfg := base.cfg
			cfg.ID = id
			role := "reader"
			if id == "misleading-legacy" {
				role = "readonly"
			}
			cfg.AllowedRoles = []string{role}
			if id != "guided-pg" {
				cfg.RoleAccess = map[string]string{role: "readwrite"}
			}
			providers = append(providers, newConfiguredDynamicProvider(cfg, map[string]bool{role: true}, time.Minute, base.credentials, nil))
		}
		d.TenantDynamicSecretProviders[servedTestTenant] = providers
		d.PAM = PAMConfig{Enabled: true, MaxTTL: time.Minute, ExpiryInterval: interval, Attestors: []attest.Attestor{servedPAMAttestor{}}}
	})
	startServedExternalCADispatcher(t, h)
	startWorker := func() func() {
		worker, stop := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); h.srv.RunPAMSessionExpiry(worker) }()
		return func() { stop(); <-done }
	}
	if interval == 0 {
		if h.srv.pam.expiryInterval != defaultPAMExpiryInterval {
			t.Fatal("expected the installed expiry interval")
		}
		defer startWorker()()
	}
	registrar := seedScopedTokenSubject(t, h.store, h.tenant, "guided-registrar", "access:read", "access:targets.write")
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "guided-requester", "access:write", "access:read")
	register := func(id, provider, role string, want int) {
		t.Helper()
		code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/access/targets", registrar, "register-"+id, map[string]any{"id": id, "target_type": "postgres", "provider_id": provider, "allowed_roles": []string{role}})
		if code != want {
			t.Fatalf("register %s returned HTTP %d, want %d", id, code, want)
		}
		if code == http.StatusCreated {
			var target api.PAMTarget
			if json.Unmarshal(body, &target) != nil || !target.Enabled || target.ProviderID != provider || len(target.AllowedRoles) != 1 || target.AllowedRoles[0] != role {
				t.Fatal("registration changed provider or role")
			}
		}
	}
	register("not-offered", "pam-pg-provider", "reader", 422)
	register("no-alias", "guided-pg", "readonly", 422)
	register("no-writer", "guided-pg", "writer", 422)
	register("legacy-class", "misleading-legacy", "readonly", 422)
	register("wrong-class", "misleading-pg", "reader", 422)
	register("reports", "guided-pg", "reader", 201)
	register("reports", "guided-pg", "reader", 201)
	if pamEventCount(t, h, "pam.target.registered") != 1 {
		t.Fatal("unexpected number of registrations")
	}
	one := seedScopedTokenSubject(t, h.store, h.tenant, "guided-one", "access:approve")
	two := seedScopedTokenSubject(t, h.store, h.tenant, "guided-two", "access:approve")
	issued := servedPAMReviewedOpen(t, h, requester, one, two, "guided-reader", map[string]any{
		"target_type": "postgres", "target_id": "reports", "role": "reader", "method": "stub_pam", "reason": "review reports",
		"payload_base64": base64.StdEncoding.EncodeToString([]byte("genuine")), "ttl_seconds": 30,
	})
	if issued.Postgres == nil {
		t.Fatal("approved request did not issue a login")
	}
	assertPAMPostgresAccess(t, issued.Postgres.DSN, pgDSN, true)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, pgDSN)
	if err != nil {
		t.Fatal("cannot verify temporary role")
	}
	defer func() { _ = conn.Close(context.Background()) }()
	var writes bool
	if err := conn.QueryRow(ctx, "SELECT has_table_privilege($1, 'public.pam_smoke', 'INSERT,UPDATE,DELETE,TRUNCATE')", issued.Postgres.Username).Scan(&writes); err != nil || writes {
		t.Fatal("could not confirm read-only grant on test table")
	}
	if code, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/access/sessions/"+issued.ID+"/revoke", requester, "end-guided", map[string]any{"reason": "finished review"}); code != http.StatusAccepted {
		t.Fatalf("revoke returned HTTP %d", code)
	}
	if interval != 0 {
		defer startWorker()()
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if h.hasEvent(t, "pam.session.revoked") && !pamPostgresRoleExists(t, pgDSN, issued.Postgres.Username) {
			assertPAMPostgresAccess(t, issued.Postgres.DSN, pgDSN, false)
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("missing revocation event or role still present")
}
