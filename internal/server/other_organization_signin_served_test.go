// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// Local sign-in belongs to the installation's first organization. Someone who
// belongs to a further one is told, by the invitation route and by the host
// reset command, that an identity provider is how that organization signs in.
func TestServedOtherOrganizationIsPointedToAnIdentityProvider(t *testing.T) {
	c, first := claimedLab(t)
	second := uuid.NewString()
	if err := c.h.srv.orch.RegisterTenant(t.Context(), second, "second", "register-"+second); err != nil {
		t.Fatal(err)
	}
	const person = "dana@example.com"
	if _, err := c.h.srv.orch.UpsertTenantMember(t.Context(), second, store.TenantMember{Subject: person, Roles: []string{"viewer"}, Source: "oidc"}); err != nil {
		t.Fatal(err)
	}

	secret, err := loadOrCreateNamedSessionSecret("auth.session_secret_file", c.secrets)
	if err != nil {
		t.Fatal(err)
	}
	token, err := newBrowserSessionIssuer(secret, time.Hour, c.h.store).IssueSignIn(t.Context(), auth.SignIn{
		Subject: person, TenantID: second, Roles: []string{"admin"}, AuthTime: time.Now(), Source: "oidc"})
	if err != nil {
		t.Fatal(err)
	}
	jar := newJar()
	base, _ := url.Parse(c.h.ts.URL)
	jar.SetCookies(base, []*http.Cookie{
		{Name: "trstctl_session", Value: token, Path: "/"}, // #nosec G124 -- test client cookie for the test's own plain-HTTP loopback server (CWE-614)
		{Name: "trstctl_csrf", Value: "csrf", Path: "/"},   // #nosec G124 -- test client cookie, same server (CWE-614)
	})
	status, body, _ := c.post(t, "/auth/local/invitations", map[string]string{"username": "someone-new", "role": "operator"},
		postOpts{jar: jar, headers: map[string]string{"X-CSRF-Token": "csrf"}})
	if status != http.StatusForbidden || !strings.Contains(string(body), "identity provider") || !strings.Contains(string(body), "onboard-a-team") {
		t.Fatalf("invitation from another organization = %d %s; want 403 naming the identity provider and the page", status, body)
	}

	resetCfg := config.Default()
	_, err = issueHostReset(t.Context(), resetCfg, c.h.store, c.h.srv.orch, first, person, time.Hour)
	if err == nil || !strings.Contains(err.Error(), "identity provider") {
		t.Fatalf("reset for a name without a local passphrase beside two organizations = %v; want the identity provider named", err)
	}
}
