// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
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
	// A valid credential for a second account must not replace an operator
	// while the first account has a pending request in another window.
	headers["X-Trstctl-Reauthenticate"] = "1"
	if status, _, h := c.login(t, subject, pass, postOpts{jar: issuer, headers: headers}); status != http.StatusUnauthorized || h.Get("Set-Cookie") != "" {
		t.Fatalf("cross-account reauthentication returned %d or changed the browser", status)
	}
	if status, me := c.me(t, issuer); status != http.StatusOK || me["subject"] != claimUser {
		t.Fatal("the requester changed during reauthentication")
	}
	roles, status, source, found, pending, err := c.h.store.MemberSessionAuthorityWithSource(t.Context(), tenant, subject)
	if err != nil || !found || pending || status != "active" || source != "local" || len(roles) != 1 || roles[0] != "admin" {
		t.Fatalf("invited account authority: status=%s source=%s roles=%v err=%v", status, source, roles, err)
	}
}

// Issue a link, read its assigned role before accepting, and open a fresh
// browser after rebuilding the tenant entirely from immutable events.
func TestServedLocalInvitationUsesIssuedRoleAfterRebuild(t *testing.T) {
	for _, role := range []string{"viewer", "auditor", "operator", "ra-officer", "admin"} {
		t.Run(role, func(t *testing.T) {
			c, tenant := claimedLab(t)
			issuer := newJar()
			if status, _, _ := c.login(t, claimUser, claimPass, postOpts{jar: issuer}); status != http.StatusOK {
				t.Fatalf("issuer login=%d", status)
			}
			site, err := url.Parse(c.h.ts.URL)
			if err != nil {
				t.Fatal(err)
			}
			headers := map[string]string{"Idempotency-Key": uuid.NewString()}
			for _, cookie := range issuer.Cookies(site) {
				if cookie.Name == "trstctl_csrf" {
					headers["X-CSRF-Token"] = cookie.Value
				}
			}
			const subject = "local-teammate"
			issue := func(requested any, want int) map[string]string {
				t.Helper()
				status, body, _ := c.post(t, "/auth/local/invitations", map[string]any{"username": subject, "role": requested}, postOpts{jar: issuer, headers: headers})
				if status != want {
					t.Fatalf("issue %v status=%d want %d", requested, status, want)
				}
				if status != http.StatusOK {
					return nil
				}
				var grant map[string]string
				if err := json.Unmarshal(body, &grant); err != nil || grant["username"] != subject || grant["role"] != role || len(grant["code"]) != 43 || grant["invitation_id"] == "" {
					t.Fatal("invitation receipt does not match new account and role")
				}
				return grant
			}
			if role == "viewer" {
				for _, invalid := range []any{nil, "", "agent", "cli", "mcp", "custom-role"} {
					issue(invalid, http.StatusBadRequest)
				}
			}
			grant := issue(role, http.StatusOK)
			other := "admin"
			if role == other {
				other = "viewer"
			}
			issue(other, http.StatusForbidden)
			retry := issue(role, http.StatusOK)
			if retry["invitation_id"] != grant["invitation_id"] || retry["code"] != grant["code"] {
				t.Fatal("retry changed the grant")
			}
			payload := map[string]string{"username": subject, "invitation_id": grant["invitation_id"], "code": grant["code"]}
			preview := func() {
				t.Helper()
				status, body, h := c.post(t, "/auth/local/invitations/preview", payload, postOpts{})
				var detail map[string]string
				if status != http.StatusOK || h.Get("Cache-Control") != "no-store" || json.Unmarshal(body, &detail) != nil || len(detail) != 1 || detail["role"] != role {
					t.Fatalf("expected only the issued role, status=%d", status)
				}
			}
			preview()
			if err := projections.New(c.h.store).Rebuild(t.Context(), c.h.log); err != nil {
				t.Fatal(err)
			}
			preview()
			payload["passphrase"] = otherPass
			accept := postOpts{headers: map[string]string{"Idempotency-Key": uuid.NewString()}}
			for range 2 {
				status, _, _ := c.post(t, "/auth/local/invitations/accept", payload, accept)
				if status != http.StatusOK {
					t.Fatalf("accept=%d", status)
				}
			}
			delete(payload, "passphrase")
			if status, _, _ := c.post(t, "/auth/local/invitations/preview", payload, postOpts{}); status != http.StatusUnauthorized {
				t.Fatalf("preview after acceptance=%d", status)
			}
			checkMember := func() {
				t.Helper()
				roles, status, source, found, pending, err := c.h.store.MemberSessionAuthorityWithSource(t.Context(), tenant, subject)
				if err != nil || !found || pending || status != "active" || source != "local" || len(roles) != 1 || roles[0] != role {
					t.Fatalf("membership roles=%v status=%s source=%s err=%v", roles, status, source, err)
				}
				browser := newJar()
				if code, _, _ := c.login(t, subject, otherPass, postOpts{jar: browser}); code != http.StatusOK {
					t.Fatalf("login=%d", code)
				}
				code, me := c.me(t, browser)
				effective, _ := me["roles"].([]any)
				if code != http.StatusOK || len(effective) != 1 || effective[0] != role || (me["can_invite_administrator"] == true) != (role == "admin") {
					t.Fatalf("session status=%d roles=%v", code, effective)
				}
			}
			checkMember()
			if err := projections.New(c.h.store).Rebuild(t.Context(), c.h.log); err != nil {
				t.Fatal(err)
			}
			checkMember()
		})
	}
}

// An administrator can give a new colleague one of the workspace's own roles and
// a contact email in the invitation. The link is bound to both: an edited role or
// another address ends it, and the address enters the log only on acceptance.
func TestServedInvitationGrantsAnOwnRoleAndContactEmail(t *testing.T) {
	c, tenant := claimedLab(t)
	issuer := newJar()
	if status, _, _ := c.login(t, claimUser, claimPass, postOpts{jar: issuer}); status != http.StatusOK {
		t.Fatalf("issuer login=%d", status)
	}
	site, err := url.Parse(c.h.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	csrf := ""
	for _, cookie := range issuer.Cookies(site) {
		if cookie.Name == "trstctl_csrf" {
			csrf = cookie.Value
		}
	}
	const ownRole, address, subject = "expiry-responder", "pat@example.test", "pat.jones"
	token := seedScopedToken(t, c.h.store, tenant, "*")
	define := func(permissions ...string) {
		t.Helper()
		status, body := doBearer(t, c.h.ts, http.MethodPut, "/api/v1/access/roles/"+ownRole, token, uuid.NewString(),
			map[string]any{"description": "Answers expiry notices", "permissions": permissions})
		if status != http.StatusOK {
			t.Fatalf("define role = %d %s", status, body)
		}
	}
	define("certs:read", "owners:read")
	issue := func(user, role, email string, want int) map[string]string {
		t.Helper()
		status, body, _ := c.post(t, "/auth/local/invitations", map[string]any{"username": user, "role": role, "email": email},
			postOpts{jar: issuer, headers: map[string]string{"Idempotency-Key": uuid.NewString(), "X-CSRF-Token": csrf}})
		if status != want {
			t.Fatalf("issue %s with %q = %d %s, want %d", role, email, status, body, want)
		}
		var grant map[string]string
		if status == http.StatusOK && (json.Unmarshal(body, &grant) != nil || grant["role"] != role || grant["email"] != email) {
			t.Fatalf("receipt does not repeat the role and address: %s", body)
		}
		return grant
	}
	issue(subject, "no-such-role", address, http.StatusBadRequest)
	for _, invalid := range []string{"pat", "Pat <pat@example.test>", "pat@example.test, sam@example.test", "pat@example.test\r\nBcc: x@example.test"} {
		issue(subject, ownRole, invalid, http.StatusBadRequest)
	}
	addressInLog := func() int {
		t.Helper()
		found := 0
		if err := c.h.log.Replay(t.Context(), 0, func(ev events.Event) error {
			if bytes.Contains(ev.Data, []byte(address)) {
				found++
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return found
	}

	grant := issue(subject, ownRole, address, http.StatusOK)
	if n := addressInLog(); n != 0 {
		t.Fatalf("an invitation nobody accepted left its address in %d events", n)
	}
	link := map[string]string{"username": subject, "invitation_id": grant["invitation_id"], "code": grant["code"], "email": address}
	preview := func(change map[string]string, want int) map[string]any {
		t.Helper()
		body := maps.Clone(link)
		maps.Copy(body, change)
		status, raw, _ := c.post(t, "/auth/local/invitations/preview", body, postOpts{})
		if status != want {
			t.Fatalf("preview with %v = %d %s, want %d", change, status, raw, want)
		}
		var offer map[string]any
		if status == http.StatusOK && json.Unmarshal(raw, &offer) != nil {
			t.Fatalf("preview = %s", raw)
		}
		return offer
	}
	checkOffer := func() {
		t.Helper()
		offer := preview(nil, http.StatusOK)
		if offer["role"] != ownRole || offer["email"] != address || offer["description"] != "Answers expiry notices" ||
			fmt.Sprint(offer["permissions"]) != "[certs:read owners:read]" {
			t.Fatalf("offer = %v", offer)
		}
	}
	checkOffer()
	preview(map[string]string{"email": ""}, http.StatusUnauthorized)
	preview(map[string]string{"email": "sam@example.test"}, http.StatusUnauthorized)
	if err := projections.New(c.h.store).Rebuild(t.Context(), c.h.log); err != nil {
		t.Fatal(err)
	}
	checkOffer()

	accept := func(want int) {
		t.Helper()
		body := maps.Clone(link)
		body["passphrase"] = otherPass
		status, raw, _ := c.post(t, "/auth/local/invitations/accept", body, postOpts{headers: map[string]string{"Idempotency-Key": "accept-own-role"}})
		if status != want {
			t.Fatalf("accept = %d %s, want %d", status, raw, want)
		}
	}
	define("certs:read", "owners:read", "owners:write")
	preview(nil, http.StatusUnauthorized)
	accept(http.StatusUnauthorized)
	define("owners:read", "certs:read")
	checkOffer()
	accept(http.StatusOK)
	accept(http.StatusOK)
	if n := addressInLog(); n != 1 {
		t.Fatalf("the accepted address is in %d events, want the acceptance alone", n)
	}

	checkMember := func(user, role, email string) {
		t.Helper()
		member, err := c.h.store.GetTenantMember(t.Context(), tenant, user)
		if err != nil || member.Email != email || !slices.Equal(member.Roles, []string{role}) || member.Status != "active" {
			t.Fatalf("member = %+v err=%v", member, err)
		}
		browser := newJar()
		if status, _, _ := c.login(t, user, otherPass, postOpts{jar: browser}); status != http.StatusOK {
			t.Fatalf("login = %d", status)
		}
		if status, me := c.me(t, browser); status != http.StatusOK || fmt.Sprint(me["roles"]) != "["+role+"]" {
			t.Fatalf("session = %d %v", status, me["roles"])
		}
	}
	checkMember(subject, ownRole, address)

	// A built-in role can start with a contact email as well.
	viewer := issue("sam.lee", "viewer", "sam@example.test", http.StatusOK)
	status, raw, _ := c.post(t, "/auth/local/invitations/accept", map[string]string{"username": "sam.lee", "invitation_id": viewer["invitation_id"],
		"code": viewer["code"], "email": "sam@example.test", "passphrase": otherPass}, postOpts{headers: map[string]string{"Idempotency-Key": "accept-viewer"}})
	if status != http.StatusOK {
		t.Fatalf("accept viewer = %d %s", status, raw)
	}
	if err := projections.New(c.h.store).Rebuild(t.Context(), c.h.log); err != nil {
		t.Fatal(err)
	}
	checkMember(subject, ownRole, address)
	checkMember("sam.lee", "viewer", "sam@example.test")
	// The tenant's own role takes the types that the last release skips. The built-in role
	// keeps the record that it applies, with the email as an extra field.
	wantInvitationRecords(t, c, tenant, "auth.local.member_invitation.issued v1", "auth.local.member_invitation.accepted v1",
		"auth.local.administrator_invitation.issued v2", "auth.local.administrator_invitation.accepted v2")
}

// wantInvitationRecords compares the types and versions of a tenant's invitation records.
func wantInvitationRecords(t *testing.T, c *claimLab, tenant string, want ...string) {
	t.Helper()
	var got []string
	if err := c.h.log.Replay(t.Context(), 0, func(ev events.Event) error {
		if ev.TenantID == tenant && strings.Contains(ev.Type, "_invitation.") {
			got = append(got, fmt.Sprintf("%s v%d", ev.Type, ev.SchemaVersion))
		}
		return nil
	}); err != nil || !slices.Equal(got, want) {
		t.Fatalf("invitation records = %q, want %q, err=%v", got, want, err)
	}
}
