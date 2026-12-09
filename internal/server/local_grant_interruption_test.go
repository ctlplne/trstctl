// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func TestServedLocalBrowserAuthorityRequiresCompletedAccountGrant(t *testing.T) {
	c, tenant := claimedLab(t)
	ctx := t.Context()
	const unfinished = "legacy.partial"
	// This is the membership and verifier prefix an older installation could
	// retain. Its account has no completed install claim or invitation.
	if _, err := c.h.srv.orch.UpsertTenantMember(ctx, tenant, store.TenantMember{Subject: unfinished, Roles: []string{"admin"}, Source: "local"}); err != nil {
		t.Fatal(err)
	}
	if err := c.h.srv.orch.BindMemberLoginSource(ctx, tenant, unfinished, "local", ""); err != nil {
		t.Fatal(err)
	}
	c.stageLegacyCredential(t, tenant, unfinished, claimPass, "", c.clock())
	for subject, want := range map[string]bool{claimUser: true, unfinished: false} {
		got, err := c.h.store.LocalBrowserAuthority(ctx, tenant, subject, "", "")
		if err != nil || got != want {
			t.Fatalf("completed grant for %s = %v, want %v, err=%v", subject, got, want, err)
		}
	}
}

func TestServedFirstAdministratorSurvivesInterruptedCompanionEvents(t *testing.T) {
	c := newClaimLab(t)
	tenant := c.soleTenant(t)
	pool := c.h.store.SystemPool()
	// Stop the later membership evidence update. The first grant inserts the
	// member and binds the source at one sequence. Its JetStream ACK survives.
	const stopClaim = `CREATE FUNCTION qa_claim_companion_stop() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN RAISE EXCEPTION 'fixture stopped the membership evidence update'; END $$;
 CREATE TRIGGER qa_claim_companion_stop BEFORE UPDATE ON tenant_members FOR EACH ROW
 WHEN (NEW.last_event_sequence>OLD.last_event_sequence) EXECUTE FUNCTION qa_claim_companion_stop()`
	const startClaim = `DROP TRIGGER IF EXISTS qa_claim_companion_stop ON tenant_members;
 DROP FUNCTION IF EXISTS qa_claim_companion_stop()`
	install := func(stop, start string) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), stop); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := pool.Exec(context.Background(), start); err != nil {
				t.Error(err)
			}
		})
	}
	resume := func(start string) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), start); err != nil {
			t.Fatal(err)
		}
	}
	install(stopClaim, startClaim)
	code := c.readLinkSecret(t)
	key := postOpts{headers: map[string]string{"Idempotency-Key": "commit-first-claim"}}
	if st, _, _ := c.claim(t, code, claimUser, claimPass, key); st < 500 {
		t.Fatalf("interrupted claim = %d", st)
	}
	grant := func(id, purpose string) {
		t.Helper()
		e, found, err := c.h.log.EventByID(t.Context(), id)
		if err != nil || !found || e.Type != projections.EventLocalCredentialSet || e.SchemaVersion != projections.LocalCredentialGrantSchemaVersion {
			t.Fatalf("retained grant: found=%v schema=%v err=%v", found, e.SchemaVersion, err)
		}
		var g projections.LocalCredentialGrant
		if err := json.Unmarshal(e.Data, &g); err != nil || g.Reason != purpose || g.Subject != claimUser || g.SecretID == "" {
			t.Fatalf("incomplete retained %s decision: %v", purpose, err)
		}
	}
	grant(projections.InstallClaimEventID(tenant), projections.LocalCredentialReasonClaim)
	resume(startClaim)
	if st, b, _ := c.claim(t, code, claimUser, claimPass, key); st != http.StatusOK {
		t.Fatalf("claim receipt = %d %s", st, b)
	}
	jar := newJar()
	if st, b, _ := c.login(t, claimUser, claimPass, postOpts{jar: jar}); st != http.StatusOK {
		t.Fatalf("recovered administrator sign-in = %d %s", st, b)
	}
	reset := c.issueResetLink(t, tenant, claimUser)
	record, ok, err := c.h.store.ActiveLocalResetSecret(t.Context(), tenant)
	if err != nil || !ok {
		t.Fatalf("live reset: found=%v err=%v", ok, err)
	}
	// Stop the later consumed-link evidence update, after the authoritative
	// replacement is present inside the transaction.
	const stopReset = `CREATE FUNCTION qa_reset_companion_stop() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  IF EXISTS (SELECT 1 FROM local_credentials WHERE change_digest<>'' AND source_schema=5) THEN
   RAISE EXCEPTION 'fixture stopped reset evidence after the grant';
  END IF;
  RETURN NULL;
 END $$;
 CREATE TRIGGER qa_reset_companion_stop AFTER UPDATE ON setup_secrets FOR EACH STATEMENT
 EXECUTE FUNCTION qa_reset_companion_stop()`
	const startReset = `DROP TRIGGER IF EXISTS qa_reset_companion_stop ON setup_secrets;
 DROP FUNCTION IF EXISTS qa_reset_companion_stop()`
	install(stopReset, startReset)
	if st, _ := c.reset(t, reset, claimUser, otherPass, "commit-reset", "198.51.100.8"); st < 500 {
		t.Fatalf("interrupted reset = %d", st)
	}
	grant(projections.LocalResetEventID(tenant, record.SecretID), projections.LocalCredentialReasonReset)
	resume(startReset)
	if st, b := c.reset(t, reset, claimUser, otherPass, "commit-reset", "198.51.100.8"); st != http.StatusOK {
		t.Fatalf("reset receipt = %d %s", st, b)
	}
	if st, _ := c.me(t, jar); st == http.StatusOK {
		t.Fatal("prior browser session survived recovered reset")
	}
	if st, b, _ := c.login(t, claimUser, otherPass, postOpts{}); st != http.StatusOK {
		t.Fatalf("sign-in after recovered reset = %d %s", st, b)
	}
	latest := c.issueResetLink(t, tenant, claimUser)
	if st, b := c.reset(t, latest, claimUser, claimPass, "subsequent-reset", "198.51.100.9"); st != http.StatusOK {
		t.Fatalf("subsequent recovery = %d %s", st, b)
	}
	revision := c.credentialRevision(t, tenant, claimUser)
	if err := c.h.srv.proj.ProjectCatchUp(t.Context(), c.h.log); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{projections.InstallClaimEventID(tenant), projections.LocalResetEventID(tenant, record.SecretID)} {
		e, found, err := c.h.log.EventByID(t.Context(), id)
		if err != nil || !found {
			t.Fatalf("recovered decision for replica delivery: found=%v err=%v", found, err)
		}
		if err := c.h.srv.proj.Apply(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	if c.credentialRevision(t, tenant, claimUser) != revision {
		t.Fatal("projection redelivery replaced the latest recovery with an earlier decision")
	}
	if st, b, _ := c.login(t, claimUser, claimPass, postOpts{}); st != http.StatusOK {
		t.Fatalf("sign-in after ordered catch-up = %d %s", st, b)
	}
}
