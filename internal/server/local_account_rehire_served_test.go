// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
)

// A local account that was offboarded comes back with a new invitation for the
// same name, whether or not an administrator re-added the member record through
// the member API first. The old passphrase stays revoked, a reset link is not
// offered for an account that cannot sign in locally, and a record that never
// held a local passphrase keeps its name.
func TestServedFormerLocalAccountReturnsThroughANewInvitation(t *testing.T) {
	c, tenant := claimedLab(t)
	admin := newJar()
	if status, _, _ := c.login(t, claimUser, claimPass, postOpts{jar: admin}); status != http.StatusOK {
		t.Fatalf("administrator sign-in=%d", status)
	}
	host, err := url.Parse(c.h.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	csrf := ""
	for _, cookie := range admin.Cookies(host) {
		if cookie.Name == "trstctl_csrf" {
			csrf = cookie.Value
		}
	}
	send := func(method, path string, body any) (int, []byte) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), method, c.h.ts.URL+path, strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", c.h.ts.URL)
		req.Header.Set("Idempotency-Key", uuid.NewString())
		req.Header.Set("X-CSRF-Token", csrf)
		resp, err := (&http.Client{Jar: admin}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}
	const name = "returning-operator"
	invite := func(user string) (int, string, string) {
		t.Helper()
		status, raw := send(http.MethodPost, "/auth/local/invitations", map[string]string{"username": user, "role": "operator"})
		if status != http.StatusOK {
			return status, "", ""
		}
		var grant struct {
			ID   string `json:"invitation_id"`
			Code string `json:"code"`
		}
		if err := json.Unmarshal(raw, &grant); err != nil || grant.ID == "" || grant.Code == "" {
			t.Fatalf("invalid grant err=%v", err)
		}
		return status, grant.ID, grant.Code
	}
	accept := func(id, code, pass string) int {
		t.Helper()
		status, _, _ := c.post(t, "/auth/local/invitations/accept",
			map[string]string{"invitation_id": id, "code": code, "username": name, "passphrase": pass},
			postOpts{headers: map[string]string{"Idempotency-Key": uuid.NewString()}})
		return status
	}
	signIn := func(pass string) int {
		t.Helper()
		status, _, _ := c.login(t, name, pass, postOpts{jar: newJar()})
		return status
	}
	offboard := func() {
		t.Helper()
		if status, body := send(http.MethodPost, "/api/v1/access/members/"+name+"/offboard", map[string]string{"reason": "left the team"}); status != http.StatusOK {
			t.Fatalf("offboard=%d %s", status, body)
		}
	}
	authority := func() (string, string, []string) {
		t.Helper()
		roles, status, source, found, _, err := c.h.store.MemberSessionAuthorityWithSource(t.Context(), tenant, name)
		if err != nil || !found {
			t.Fatalf("member authority found=%v err=%v", found, err)
		}
		return status, source, roles
	}

	const first, second, third = "first fixture passphrase for this account", "second fixture passphrase after a rehire", "third fixture passphrase after an API rehire"
	status, id, code := invite(name)
	if status != http.StatusOK || accept(id, code, first) != http.StatusOK || signIn(first) != http.StatusOK {
		t.Fatalf("first hire: invite=%d", status)
	}

	// Offboarded: the old passphrase stops working and no reset link is offered.
	offboard()
	if got := signIn(first); got != http.StatusUnauthorized {
		t.Fatalf("offboarded sign-in=%d, want 401", got)
	}
	// A configuration whose state lives in the test's own directory, so even
	// a reset that wrongly went ahead could not write into the source tree.
	resetCfg := config.Default()
	resetCfg.Server.TLS.InternalStateFile = filepath.Join(t.TempDir(), "internal-server.pem")
	resetCfg.Server.TLS.InternalTrustFile = filepath.Join(t.TempDir(), "internal-server.crt")
	if _, err := issueHostReset(t.Context(), resetCfg, c.h.store, c.h.srv.orch, tenant, name, time.Hour); err == nil ||
		!strings.Contains(err.Error(), "new invitation") {
		t.Fatalf("reset for an offboarded account: %v", err)
	}

	// Rehire with a new invitation.
	status, id, code = invite(name)
	if status != http.StatusOK {
		t.Fatalf("invitation for an offboarded local account=%d, want 200", status)
	}
	if got := accept(id, code, second); got != http.StatusOK {
		t.Fatalf("rehire acceptance=%d", got)
	}
	if got := signIn(second); got != http.StatusOK {
		t.Fatalf("sign-in after the rehire=%d", got)
	}
	if got := signIn(first); got != http.StatusUnauthorized {
		t.Fatalf("the passphrase from before the offboarding still signs in: %d", got)
	}
	if status, source, roles := authority(); status != "active" || source != "local" || len(roles) != 1 || roles[0] != "operator" {
		t.Fatalf("after the rehire status=%s source=%s roles=%v", status, source, roles)
	}

	// Offboarded, then re-added through the member API: the record has no
	// sign-in method yet, so a new invitation still brings the account back.
	offboard()
	if status, body := send(http.MethodPut, "/api/v1/access/members/"+name, map[string]any{"roles": []string{"operator"}}); status != http.StatusOK {
		t.Fatalf("member API rehire=%d %s", status, body)
	}
	if got := signIn(second); got != http.StatusUnauthorized {
		t.Fatalf("sign-in after an API rehire without an invitation=%d, want 401", got)
	}
	status, id, code = invite(name)
	if status != http.StatusOK || accept(id, code, third) != http.StatusOK {
		t.Fatalf("invitation after an API rehire=%d", status)
	}
	if got := signIn(third); got != http.StatusOK {
		t.Fatalf("sign-in after inviting the re-added account=%d", got)
	}

	// A member record that never held a local passphrase keeps its name.
	if status, body := send(http.MethodPut, "/api/v1/access/members/sso-person", map[string]any{"roles": []string{"auditor"}}); status != http.StatusOK {
		t.Fatalf("pre-provision=%d %s", status, body)
	}
	if status, _, _ := invite("sso-person"); status != http.StatusConflict {
		t.Fatalf("invitation for a member without a local passphrase=%d, want 409", status)
	}
	// The last release refuses a second invitation for a name, so only the first one takes
	// the types that it applies.
	const issued, accepted = "auth.local.member_invitation.issued v1", "auth.local.member_invitation.accepted v1"
	wantInvitationRecords(t, c, tenant, "auth.local.administrator_invitation.issued v2",
		"auth.local.administrator_invitation.accepted v2", issued, accepted, issued, accepted)
}
