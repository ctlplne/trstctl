// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

func TestServedAdministratorInvitationCreatesDistinctLocalAccount(t *testing.T) {
	exerciseAdministratorInvitation(t, false)
}

func TestServedAdministratorInvitationRecoversOriginalAcceptanceAfterSQLCommitFailure(t *testing.T) {
	exerciseAdministratorInvitation(t, true)
}

func exerciseAdministratorInvitation(t *testing.T, interruptCommit bool) {
	t.Helper()
	c, tenant := claimedLab(t)
	issuer := newJar()
	if status, _, _ := c.login(t, claimUser, claimPass, postOpts{jar: issuer}); status != http.StatusOK {
		t.Fatalf("issuer sign-in=%d", status)
	}
	host, err := url.Parse(c.h.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{"Idempotency-Key": uuid.NewString()}
	for _, cookie := range issuer.Cookies(host) {
		if cookie.Name == "trstctl_csrf" {
			headers["X-CSRF-Token"] = cookie.Value
		}
	}
	const subject = "second-administrator"
	issue := func() (string, string) {
		t.Helper()
		status, raw, _ := c.post(t, "/auth/local/invitations", map[string]string{"username": subject}, postOpts{jar: issuer, headers: headers})
		if status != http.StatusOK {
			t.Fatalf("issue status=%d", status)
		}
		var grant struct {
			ID       string `json:"invitation_id"`
			Code     string `json:"code"`
			Username string `json:"username"`
		}
		if err := json.Unmarshal(raw, &grant); err != nil || grant.Username != subject || len(grant.Code) != 43 || grant.ID == "" {
			t.Fatalf("invalid grant response err=%v", err)
		}
		return grant.ID, grant.Code
	}
	id, code := issue()
	id2, code2 := issue()
	if id != id2 || code != code2 {
		t.Fatal("retry changed the grant")
	}
	const pass = "separate human-local sign-in for this fixture"
	command := uuid.NewString()
	accept := func(account, password, key string) int {
		t.Helper()
		status, _, _ := c.post(t, "/auth/local/invitations/accept", map[string]string{"invitation_id": id, "code": code, "username": account, "passphrase": password}, postOpts{headers: map[string]string{"Idempotency-Key": key}})
		return status
	}
	if status := accept("different-user", pass, command); status != http.StatusUnauthorized {
		t.Fatalf("unbound account=%d", status)
	}
	if interruptCommit {
		// Reject only the final SQL commit. The real admission preview runs
		// in a rolled-back savepoint and the durable append can finish.
		pool := c.h.store.SystemPool()
		const install = `CREATE FUNCTION qa_interrupt_invitation_commit() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'fixture interrupted the invitation commit'; END $$;
			CREATE CONSTRAINT TRIGGER qa_interrupt_invitation_commit AFTER UPDATE ON administrator_invitations
			DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.accepted_at IS NOT NULL)
			EXECUTE FUNCTION qa_interrupt_invitation_commit()`
		const remove = `DROP TRIGGER IF EXISTS qa_interrupt_invitation_commit ON administrator_invitations;
			DROP FUNCTION IF EXISTS qa_interrupt_invitation_commit()`
		if _, err := pool.Exec(t.Context(), install); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := pool.Exec(context.Background(), remove); err != nil {
				t.Error(err)
			}
		})
		if status := accept(subject, pass, command); status != http.StatusServiceUnavailable {
			t.Fatalf("interrupted acceptance status=%d", status)
		}
		ev, found, err := c.h.log.EventByID(t.Context(), id)
		if err != nil || !found || ev.Type != projections.EventAdministratorInvitationAccepted {
			t.Fatalf("missing retained acceptance found=%v err=%v", found, err)
		}
		if _, err := pool.Exec(t.Context(), remove); err != nil {
			t.Fatal(err)
		}
	}
	if status := accept(subject, pass, command); status != http.StatusOK {
		t.Fatalf("accept=%d", status)
	}
	if status := accept(subject, pass, command); status != http.StatusOK {
		t.Fatalf("original request retry=%d", status)
	}
	if status := accept(subject, pass, uuid.NewString()); status != http.StatusUnauthorized {
		t.Fatalf("second use=%d", status)
	}
	if status := accept(subject, "another valid fixture passphrase", command); status != http.StatusUnauthorized {
		t.Fatalf("changed credential retry=%d", status)
	}
	var count int
	if err := c.h.log.Replay(t.Context(), 0, func(ev events.Event) error {
		if ev.TenantID == tenant && ev.Type == projections.EventAdministratorInvitationAccepted {
			count++
			if ev.ID != id {
				t.Errorf("accepted event ID %q differs from its invitation %q", ev.ID, id)
			}
		}
		return nil
	}); err != nil || count != 1 {
		t.Fatalf("accepted sources for the claimed tenant=%d, want one, err=%v", count, err)
	}
	second := newJar()
	if status, _, _ := c.login(t, subject, pass, postOpts{jar: second}); status != http.StatusOK {
		t.Fatalf("second sign-in=%d", status)
	}
	roles, status, source, found, pending, err := c.h.store.MemberSessionAuthorityWithSource(t.Context(), tenant, subject)
	if err != nil || !found || pending || status != "active" || source != "local" || len(roles) != 1 || roles[0] != "admin" {
		t.Fatalf("invited account authority: status=%s source=%s roles=%v err=%v", status, source, roles, err)
	}
}
