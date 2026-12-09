// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Keep the clock fixed across the claim and recovery. The durable credential
// event distinguishes the two even on replicas that observe the same time.
func TestServedRecoveryOrdersCredentialProofAndSessionCreation(t *testing.T) {
	c, tenant := claimedLab(t)
	ctx := t.Context()
	before := c.credentialRevision(t, tenant, claimUser)
	code := c.issueResetLink(t, tenant, claimUser)
	const command = "first-recovery"
	if st, b := c.reset(t, code, claimUser, otherPass, command, "198.51.100.4"); st != http.StatusOK {
		t.Fatalf("recovery = %d %s", st, b)
	}
	after := c.credentialRevision(t, tenant, claimUser)
	if after == before {
		t.Fatal("recovery kept the old credential revision")
	}
	secret, err := loadOrCreateNamedSessionSecret("auth.session_secret_file", c.secrets)
	if err != nil {
		t.Fatal(err)
	}
	issuer := newBrowserSessionIssuer(secret, time.Hour, c.h.store)
	proof := auth.SignIn{Subject: claimUser, TenantID: tenant, Source: "local", Roles: []string{"admin"}, LocalCredentialRevision: before, AuthTime: c.clock()}
	if token, err := issuer.IssueSignIn(ctx, proof); token != "" || !errors.Is(err, store.ErrLocalCredentialChanged) {
		t.Fatalf("session admission accepted obsolete proof: token issued=%v err=%v", token != "", err)
	}
	jar := newJar()
	if st, b, _ := c.login(t, claimUser, otherPass, postOpts{jar: jar}); st != http.StatusOK {
		t.Fatalf("recovered sign-in = %d %s", st, b)
	}
	site, err := url.Parse(c.h.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	var session auth.Session
	for _, ck := range jar.Cookies(site) {
		if ck.Name == "trstctl_session" {
			session, err = issuer.VerifyContext(ctx, ck.Value)
		}
	}
	if err != nil || session.ID == "" {
		t.Fatalf("read the recovered session: %v", err)
	}
	// A real, fresh session cannot complete a replacement prepared against the
	// previous revision. The input otherwise meets every command precondition.
	err = c.h.srv.orch.SetLocalCredential(ctx, orchestrator.ChangeLocalCredentialInput{TenantID: tenant, Subject: claimUser, SessionHash: crypto.SHA256Hex([]byte(session.ID)), FreshUntil: time.Unix(session.AuthTime, 0).Add(10 * time.Minute), ExpectedRevision: before, Credential: c.sealedHash(t, tenant, claimUser, claimPass), ChangeDigest: "second-change", Now: c.clock()})
	if !errors.Is(err, store.ErrLocalCredentialChanged) || c.credentialRevision(t, tenant, claimUser) != after {
		t.Fatalf("stale replacement changed recovery: %v", err)
	}
	ref := privacy.SubjectRef(tenant, claimUser)
	for i := 0; i < store.LocalFreeFailures+1; i++ {
		if _, err := c.h.store.NoteLocalAccountFailure(ctx, tenant, ref, c.clock()); err != nil {
			t.Fatal(err)
		}
	}
	// Rebuild replays the credential events into empty read models. It must
	// retain the runtime receipt beside the browser sessions it protects.
	if err := projections.New(c.h.store).Rebuild(ctx, c.h.log); err != nil {
		t.Fatal(err)
	}
	if st, b := c.reset(t, code, claimUser, otherPass, command, "198.51.100.4"); st != http.StatusOK {
		t.Fatalf("same recovery receipt = %d %s", st, b)
	}
	if st, _ := c.me(t, jar); st != http.StatusOK {
		t.Fatalf("recovery replay ended a newer session: %d", st)
	}
	until, err := c.h.store.LocalSigninBlockedUntil(ctx, tenant, store.LocalScopeAccount, ref, c.clock())
	if err != nil || !until.After(c.clock()) {
		t.Fatalf("recovery replay cleared newer failures: %v %v", until, err)
	}
	c.advance(time.Hour)
	if st, _ := c.reset(t, code, claimUser, otherPass, command, "198.51.100.4"); st != http.StatusUnauthorized {
		t.Fatalf("expired recovery receipt = %d", st)
	}
}

// Simulate a slow custody operation with a controllable clock. Both commands
// must make their final expiry decision after preparing the new verifier.
func TestServedSetupAndRecoveryCheckExpiryAtCommit(t *testing.T) {
	var c *claimLab
	var advance atomic.Bool
	c = newClaimLabWith(t, claimLabOptions{local: func(config *api.LocalSignInConfig) {
		seal := config.Seal
		config.Seal = func(ctx context.Context, tenant string, plain, aad []byte) ([]byte, error) {
			result, err := seal(ctx, tenant, plain, aad)
			if advance.Swap(false) {
				c.advance(48 * time.Hour)
			}
			return result, err
		}
	}})
	tenant := c.soleTenant(t)
	code := c.readLinkSecret(t)
	advance.Store(true)
	if st, _, _ := c.claim(t, code, claimUser, claimPass, postOpts{}); st != http.StatusUnauthorized || c.claimed(t, tenant) {
		t.Fatalf("claim expiry during preparation = %d", st)
	}
	if err := c.runner().Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st, b, _ := c.claim(t, c.readLinkSecret(t), claimUser, claimPass, postOpts{}); st != http.StatusOK {
		t.Fatalf("fresh claim = %d %s", st, b)
	}
	before := c.credentialRevision(t, tenant, claimUser)
	reset := c.issueResetLink(t, tenant, claimUser)
	advance.Store(true)
	if st, _ := c.reset(t, reset, claimUser, otherPass, "expired-during-custody", "198.51.100.3"); st != http.StatusUnauthorized || c.credentialRevision(t, tenant, claimUser) != before {
		t.Fatalf("reset expiry during preparation = %d", st)
	}
}
