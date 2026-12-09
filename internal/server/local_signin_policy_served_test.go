// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/store"
)

// Each browser cookie in this test is obtained through its own login route.
func TestServedLocalSigninPolicyRequiresWorkingIndependentIDPAdmins(t *testing.T) {
	c, tenant := claimedLab(t)
	local := newJar()
	if status, _, _ := c.login(t, claimUser, claimPass, postOpts{jar: local}); status != http.StatusOK {
		t.Fatalf("initial local login = %d", status)
	}
	const path = "/api/v1/tenant/local-signin"
	change := func(base string, jar http.CookieJar, enabled bool, key string, want int) {
		t.Helper()
		payload, err := json.Marshal(map[string]bool{"enabled": enabled})
		if err != nil {
			t.Fatal(err)
		}
		status, body := mutateViaSession(t, base, jar, http.MethodPut, path, payload, key)
		if status != want {
			t.Fatalf("policy %s = %d %s, want %d", key, status, body, want)
		}
	}
	change(c.h.ts.URL, local, false, "without-idp", http.StatusConflict)

	const clientID = "signin-policy-console"
	idp := newMockIdP(t, clientID)
	for _, user := range []string{"primary-sso", "backup-sso"} {
		idp.registerUser(user, user, map[string]any{"tenant": tenant})
		if _, err := c.h.srv.orch.UpsertTenantMember(t.Context(), tenant, store.TenantMember{Subject: user, Roles: []string{"admin"}, Source: "local"}); err != nil {
			t.Fatal(err)
		}
	}
	ts := httptest.NewUnstartedServer(nil)
	t.Cleanup(ts.Close)
	base := "http://" + ts.Listener.Addr().String()
	d := c.deps
	d.FirstRun = nil
	d.APIOptions = nil
	d.OIDC = config.OIDC{Enabled: true, Issuer: idp.issuer, ClientID: clientID, AuthEndpoint: idp.issuer + "/authorize", TokenEndpoint: idp.issuer + "/token", RedirectURI: base + "/auth/callback", JWKSJSON: idp.jwksJSON(t), SessionSecretFile: c.secrets, SessionTTL: "1h", TenantClaim: "tenant", ClaimIsTenant: true, DefaultRoles: []string{"viewer"}}
	d.AuthHTTPClient = &http.Client{Timeout: 5 * time.Second}
	srv, err := Build(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	cleanupServedServer(t, srv)
	ts.Config.Handler = srv.Handler()
	ts.Start()
	change(ts.URL, local, false, "from-local", http.StatusForbidden)
	primary, backup := newJar(), newJar()
	servedOIDCLoginF263(t, ts.URL, idp, primary, "primary-sso")
	change(ts.URL, primary, false, "unbound-second-admin", http.StatusConflict)
	servedOIDCLoginF263(t, ts.URL, idp, backup, "backup-sso")
	for range 2 {
		change(ts.URL, primary, false, "disable", http.StatusOK)
	}
	if code, _, _ := c.login(t, claimUser, claimPass, postOpts{}); code != http.StatusUnauthorized {
		t.Fatalf("disabled local login = %d", code)
	}
	if code, _ := c.me(t, local); code != http.StatusUnauthorized {
		t.Fatalf("disabled active local session = %d", code)
	}
	if code := servedSessionGetF263(t, ts.URL, backup, path); code != http.StatusOK {
		t.Fatalf("independent IdP session = %d", code)
	}
	change(ts.URL, backup, true, "enable", http.StatusOK)
	if code, _ := c.me(t, local); code != http.StatusUnauthorized {
		t.Fatalf("old local session after re-enable = %d", code)
	}
	if code, _, _ := c.login(t, claimUser, claimPass, postOpts{}); code != http.StatusOK {
		t.Fatalf("new local login = %d", code)
	}
	change(ts.URL, primary, false, "before-host-recovery", http.StatusOK)
	for range 2 {
		if err := enableHostLocalSignin(t.Context(), srv.orch, tenant); err != nil {
			t.Fatalf("host re-enable: %v", err)
		}
	}
	if code, _, _ := c.login(t, claimUser, claimPass, postOpts{}); code != http.StatusOK {
		t.Fatalf("new local login after host re-enable = %d", code)
	}
	var actors []string
	if err := c.h.log.Replay(t.Context(), 0, func(ev events.Event) error {
		if ev.TenantID == tenant && ev.Type == "tenant.local_signin.set" && ev.Actor != nil {
			actors = append(actors, ev.Actor.Subject)
		}
		return nil
	}); err != nil || len(actors) != 4 || actors[0] != "primary-sso" || actors[1] != "backup-sso" || actors[2] != "primary-sso" || actors[3] != eventspec.LocalRecoveryActor {
		t.Fatalf("policy change actors = %v, err=%v", actors, err)
	}
	t.Run("administrator changes role while policy command waits", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		result := make(chan int, 1)
		err := srv.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			if _, err := srv.store.LockLocalSigninSettingTx(ctx, tx, tenant); err != nil {
				return err
			}
			go func() {
				defer close(result)
				status, _ := mutateViaSession(t, ts.URL, primary, http.MethodPut, path, []byte(`{"enabled":false}`), "role-changed-in-queue")
				result <- status
			}()
			// Await the served command's exact advisory lock. It has now
			// passed the browser middleware, with the administrator role.
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				var waiting bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks held JOIN pg_locks waiter
					USING(locktype,database,classid,objid,objsubid) WHERE held.pid=pg_backend_pid()
					AND held.locktype='advisory' AND held.granted AND NOT waiter.granted)`).Scan(&waiting); err != nil {
					return err
				}
				if waiting {
					break
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-result:
					return errors.New("policy returned before obtaining its lock")
				case <-ticker.C:
				}
			}
			_, err := srv.orch.UpsertTenantMember(ctx, tenant, store.TenantMember{Subject: "primary-sso", Roles: []string{"viewer"}, Source: "local"})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		select {
		case code := <-result:
			if code != http.StatusForbidden {
				t.Fatalf("policy after member demotion = %d, want 403", code)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		policy, err := srv.store.LocalSigninPolicyFor(ctx, tenant)
		if err != nil || !policy.Enabled {
			t.Fatalf("policy after demotion = %+v, %v", policy, err)
		}
	})
}
