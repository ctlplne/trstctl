// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Two people decide who gets the right to decide. A role that decides nothing is granted by
// one person, and a role that nobody holds is redefined by one person. Sent at the same
// moment, each of the two commands looks before the other one is written.
func TestServedAGrantAndARedefinitionAtTheSameMomentAskASecondPerson(t *testing.T) {
	h, first, _, send := twoAdministrators(t)
	harmless := []string{"certs:read"}
	deciding := []string{"certs:read", "access:read", "access:write", "access:role.assign", "access:approve", "certs:issue", "policy:write"}
	define := func(key, role string, permissions []string) (int, string) {
		return send(first, http.MethodPut, "/api/v1/access/roles/"+role, key, map[string]any{"permissions": permissions, "reason": "helper"})
	}
	grant := func(key, person, role string) (int, string) {
		return send(first, http.MethodPut, "/api/v1/access/members/"+person, key, map[string]any{"roles": []string{role}, "reason": "helps"})
	}
	asks := func(what string, status int, raw string) {
		t.Helper()
		if status != http.StatusForbidden || !strings.Contains(raw, "approval_required") {
			t.Fatalf("control, %s: one person is enough: %d %s", what, status, raw)
		}
	}
	// Controls: one after the other, whichever comes second asks.
	if status, raw := define("c1", "control-a", harmless); status != http.StatusOK {
		t.Fatalf("define: %d %s", status, raw)
	}
	if status, raw := grant("c2", "control-person-a", "control-a"); status != http.StatusOK {
		t.Fatalf("grant: %d %s", status, raw)
	}
	status, raw := define("c3", "control-a", deciding)
	asks("redefinition after the grant", status, raw)
	if status, raw := define("c4", "control-b", deciding); status != http.StatusOK {
		t.Fatalf("define: %d %s", status, raw)
	}
	status, raw = grant("c5", "control-person-b", "control-b")
	asks("grant after the redefinition", status, raw)

	const attempts = 40
	won := 0
	for i := range attempts {
		role, person := fmt.Sprintf("helper-%d", i), fmt.Sprintf("puppet-%d", i)
		if status, raw := define(role+"-begin", role, harmless); status != http.StatusOK {
			t.Fatalf("define: %d %s", status, raw)
		}
		var together sync.WaitGroup
		var a, b int
		together.Add(2)
		go func() { defer together.Done(); a, _ = define(role+"-more", role, deciding) }()
		go func() { defer together.Done(); b, _ = grant(role+"-grant", person, role) }()
		together.Wait()
		now, err := h.store.GetTenantCustomRole(t.Context(), h.tenant, role)
		if err != nil {
			t.Fatal(err)
		}
		if a != http.StatusOK || b != http.StatusOK || !slices.Contains(now.Permissions, "access:write") || memberStateOf(t, h, person) != "active:"+role {
			continue
		}
		won++
		if won == 1 {
			others, err := h.store.OthersWhoCouldDecide(t.Context(), h.tenant, "first-admin", authz.ApprovalAccessChanges, 1)
			if err != nil {
				t.Fatal(err)
			}
			t.Errorf("attempt %d: first-admin alone made %s hold %v (both commands answered 200, nobody was asked); who can now approve what first-admin asks for: %v",
				i+1, person, now.Permissions, others)
		}
	}
	t.Logf("%d of %d attempts gave the right to decide without a second person", won, attempts)
}

// holdWhoMayDecide takes the organization's lock of who may decide, so that the test sees
// which commands wait for it. The returned function lets go.
func holdWhoMayDecide(t *testing.T, st *store.Store, tenant string) func() {
	t.Helper()
	tx, err := st.SystemPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "who-may-decide\x1f"+tenant); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release := func() { once.Do(func() { _ = tx.Rollback(context.Background()) }) }
	t.Cleanup(release)
	return release
}

// waitsForWhoMayDecide starts the command and reports that it does not finish on its own.
func waitsForWhoMayDecide(t *testing.T, what string, command func() int) <-chan int {
	t.Helper()
	done := make(chan int, 1)
	go func() { done <- command() }()
	select {
	case status := <-done:
		t.Errorf("%s answered %d while another command was deciding who may decide", what, status)
		done <- status
	case <-time.After(2 * time.Second):
	}
	return done
}

// Every command that can give or widen a right to decide takes its turn, and commands of
// each kind that meet each other all get an answer.
func TestServedCommandsAboutWhoMayDecideTakeTurns(t *testing.T) {
	h, first, _, send := twoAdministrators(t)
	deciding := []string{"certs:read", "access:read", "access:write", "access:role.assign", "access:approve"}
	define := func(key, role string, permissions []string) int {
		status, _ := send(first, http.MethodPut, "/api/v1/access/roles/"+role, key, map[string]any{"permissions": permissions, "reason": "helper"})
		return status
	}
	grant := func(key, person, role string) int {
		status, _ := send(first, http.MethodPut, "/api/v1/access/members/"+person, key, map[string]any{"roles": []string{role}, "reason": "helps"})
		return status
	}
	if status := define("begin-a", "helper-a", []string{"certs:read"}); status != http.StatusOK {
		t.Fatalf("define: %d", status)
	}

	release := holdWhoMayDecide(t, h.store, h.tenant)
	granted := waitsForWhoMayDecide(t, "a grant", func() int { return grant("turn-grant", "puppet", "helper-a") })
	widened := waitsForWhoMayDecide(t, "a redefinition", func() int { return define("turn-define", "helper-a", deciding) })
	release()
	a, b := <-granted, <-widened
	if (a == http.StatusOK) == (b == http.StatusOK) {
		t.Errorf("grant %d, redefinition %d: exactly one of the two goes through without a second person", a, b)
	}

	for i := range 10 {
		n := strconv.Itoa(i)
		if status := define("pair-begin-"+n, "pair-"+n, []string{"certs:read"}); status != http.StatusOK {
			t.Fatalf("define: %d", status)
		}
		var together sync.WaitGroup
		answers := make([]int, 4)
		for j, command := range []func() int{
			func() int { return grant("pair-one-"+n, "one-"+n, "pair-"+n) },
			func() int { return grant("pair-two-"+n, "two-"+n, "pair-"+n) },
			func() int { return define("pair-three-"+n, "pair-"+n, []string{"certs:read", "owners:read"}) },
			func() int { return define("pair-four-"+n, "pair-"+n, []string{"certs:read", "audit:read"}) },
		} {
			together.Add(1)
			go func() { defer together.Done(); answers[j] = command() }()
		}
		together.Wait()
		for j, status := range answers {
			if status != http.StatusOK {
				t.Errorf("round %d, command %d = %d, want 200", i, j, status)
			}
		}
	}
}

// Who removed a right is what keeps the remover from deciding alone. A removal that names
// nobody counts as done by everybody.
func TestServedARemovalThatNamesNobodyCountsForEveryone(t *testing.T) {
	h, _, _, _ := twoAdministrators(t)
	nobody := orchestrator.NewOrchestrator(h.log, h.store, nil)
	if _, err := nobody.UpsertTenantMember(t.Context(), h.tenant, store.TenantMember{Subject: "second-admin", Roles: []string{"viewer"}}); err != nil {
		t.Fatal(err)
	}
	others, err := h.store.OthersWhoCouldDecide(t.Context(), h.tenant, "first-admin", authz.ApprovalAccessChanges, 2)
	if err != nil || !slices.Contains(others, "second-admin") {
		t.Errorf("after a removal that names nobody, the people who could decide for first-admin = %v, %v", others, err)
	}
}

// Accepting an invitation gives its role, so it takes its turn with a redefinition of it.
func TestServedAnAcceptedInvitationTakesTurnsWithARedefinition(t *testing.T) {
	c := newClaimLabWith(t, claimLabOptions{deps: func(d *Deps) { d.EnablePolicyGate, d.RequireApproval, d.RequiredApprovals = true, true, 1 }})
	if status, body, _ := c.claim(t, c.readLinkSecret(t), claimUser, claimPass, postOpts{}); status != http.StatusOK {
		t.Fatalf("claim = %d %s", status, body)
	}
	tenant := c.soleTenant(t)
	issuer := newJar()
	if status, _, _ := c.login(t, claimUser, claimPass, postOpts{jar: issuer}); status != http.StatusOK {
		t.Fatalf("issuer login=%d", status)
	}
	site, err := url.Parse(c.h.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{"Idempotency-Key": "invite-helper"}
	for _, cookie := range issuer.Cookies(site) {
		if cookie.Name == "trstctl_csrf" {
			headers["X-CSRF-Token"] = cookie.Value
		}
	}
	token := seedScopedToken(t, c.h.store, tenant, "*")
	define := func(key string, permissions ...string) int {
		status, _ := doBearer(t, c.h.ts, http.MethodPut, "/api/v1/access/roles/helper", token, key, map[string]any{"permissions": permissions, "reason": "helper"})
		return status
	}
	if status := define("begin", "certs:read"); status != http.StatusOK {
		t.Fatalf("define = %d", status)
	}
	status, raw, _ := c.post(t, "/auth/local/invitations", map[string]any{"username": "pat.jones", "role": "helper"}, postOpts{jar: issuer, headers: headers})
	var offer map[string]string
	if status != http.StatusOK || json.Unmarshal(raw, &offer) != nil {
		t.Fatalf("issue = %d %s", status, raw)
	}

	release := holdWhoMayDecide(t, c.h.store, tenant)
	accepted := waitsForWhoMayDecide(t, "an acceptance", func() int {
		status, _, _ := c.post(t, "/auth/local/invitations/accept", map[string]string{"username": "pat.jones", "invitation_id": offer["invitation_id"],
			"code": offer["code"], "passphrase": otherPass}, postOpts{headers: map[string]string{"Idempotency-Key": "accept-helper"}})
		return status
	})
	widened := waitsForWhoMayDecide(t, "a redefinition", func() int { return define("widen", "certs:read", "access:read", "access:approve") })
	release()
	a, b := <-accepted, <-widened
	if a >= 500 || b >= 500 || (a == http.StatusOK) == (b == http.StatusOK) {
		t.Errorf("acceptance %d, redefinition %d: exactly one of the two goes through", a, b)
	}
}
