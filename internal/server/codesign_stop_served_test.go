// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
)

// Stopping a key is an emergency brake. With two-person control one person stops it at once,
// also for a signing that was approved before; the others are told, and starting it again
// waits for the second person.
func TestServedCodeSigningKeyIsStoppedByOnePersonAtOnce(t *testing.T) {
	f := newCodeSigningApprovalFixture(t)
	if status, out := f.sign(t); status != http.StatusForbidden {
		t.Fatalf("unapproved sign: HTTP %d %s", status, out)
	}
	f.decide(t, "approvals", map[string]string{}) // approved, and not used yet

	if status, out := f.keyAdmin(t, "disable", "stop-1", "the key leaked"); status != http.StatusOK {
		t.Fatalf("one person stops the key: HTTP %d %s; want it off at once", status, out)
	}
	if key := f.listKeys(t); key.State != "disabled" || key.DisabledReason != "the key leaked" || key.DisabledBy != "release-bot" {
		t.Fatalf("listed key after the stop = %+v", key)
	}
	if status, out := f.sign(t); status != http.StatusConflict || !strings.Contains(string(out), api.CodeSigningKeyDisabled) {
		t.Fatalf("the signing that was approved before: HTTP %d %s; want the refusal that names the switch", status, out)
	}
	if got := f.queuedNotices(t, "code_signing.key_stopped"); got != 1 {
		t.Fatalf("notices of the stop = %d, want 1", got)
	}
	if status, out := f.keyAdmin(t, "enable", "start-1", "it did not leak"); status != http.StatusForbidden {
		t.Fatalf("one person starts the key again: HTTP %d %s; want it to wait for a second person", status, out)
	}
	if key := f.listKeys(t); key.State != "disabled" {
		t.Fatalf("listed key = %+v; want it still off", key)
	}
}

func (f codeSigningApprovalFixture) queuedNotices(t *testing.T, kind string) int {
	t.Helper()
	rows, err := f.h.store.ListNotificationOutboxPage(context.Background(), f.h.tenant, 0, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, row := range rows {
		if strings.Contains(string(row.Payload), `"`+kind+`"`) {
			found++
		}
	}
	return found
}

// Whoever may use, manage or approve a key may stop it. Reading alone is not enough, and a
// token that is bound to another key stops nothing of this one.
func TestServedCodeSigningKeyStopRights(t *testing.T) {
	f := newCodeSigningApprovalFixture(t)
	for i, c := range []struct {
		name   string
		scopes []string
		want   int
	}{
		{"may only read", []string{string(authz.KeysRead), string(authz.CertsRead)}, http.StatusForbidden},
		{"signs with another key", []string{"keys:sign:other-key"}, http.StatusForbidden},
		{"signs with this key", []string{"keys:sign:release-key"}, http.StatusOK},
		{"signs with any key", []string{string(authz.KeysSign)}, http.StatusOK},
		{"manages keys", []string{string(authz.KeysWrite)}, http.StatusOK},
		{"approves key changes", []string{string(authz.KeysApprove)}, http.StatusOK},
		{"approves signatures", []string{string(authz.CertsIssue)}, http.StatusOK},
	} {
		subject := "stopper-" + string(rune('a'+i))
		token := seedScopedTokenSubject(t, f.h.store, f.h.tenant, subject, c.scopes...)
		status, out := doBearer(t, f.h.ts, http.MethodPost, "/api/v1/code-signing/keys/release-key/disable", token, "stop-"+subject, map[string]string{"reason": c.name})
		if status != c.want {
			t.Errorf("a person who %s stops the key: HTTP %d %s; want %d", c.name, status, out, c.want)
		}
	}
}

// The signatures of one key can be listed and counted, which is what a person does after
// that key was compromised.
func TestServedCodeSigningIdentitiesOfOneKey(t *testing.T) {
	f := newCodeSigningApprovalFixture(t)
	if status, out := f.sign(t); status != http.StatusForbidden {
		t.Fatalf("unapproved sign: HTTP %d %s", status, out)
	}
	f.decide(t, "approvals", map[string]string{})
	if status, out := f.sign(t); status != http.StatusOK {
		t.Fatalf("sign: HTTP %d %s", status, out)
	}
	reader := seedScopedTokenSubject(t, f.h.store, f.h.tenant, "reader", string(authz.CertsRead))
	for key, want := range map[string]int{"release-key": 1, "other-key": 0, "": 1} {
		status, out := doBearer(t, f.h.ts, http.MethodGet, "/api/v1/code-signing/identities?key_id="+key, reader, "", nil)
		var list api.CodeSigningIdentityList
		if status != http.StatusOK || json.Unmarshal(out, &list) != nil || list.Total != want || len(list.Items) != want {
			t.Errorf("signatures of %q: HTTP %d %s; want %d", key, status, out, want)
		}
	}
}

// A stop of a key that is already off is recorded and told like the first one, so that an
// approval which was given before counts for nothing afterwards.
func TestServedCodeSigningSecondStopIsRecordedAndEndsAnEarlierApproval(t *testing.T) {
	f := newCodeSigningApprovalFixture(t)
	f.switchKey(t, "disable", "off-1", "maintenance")
	if status, out := f.keyAdmin(t, "enable", "on-1", "maintenance is over"); status != http.StatusForbidden {
		t.Fatalf("enable before approval: HTTP %d %s", status, out)
	}
	f.decide(t, "approvals", map[string]string{}) // approved, and not used yet

	incident := seedScopedTokenSubject(t, f.h.store, f.h.tenant, "incident-lead", string(authz.KeysWrite))
	status, out := doBearer(t, f.h.ts, http.MethodPost, "/api/v1/code-signing/keys/release-key/disable", incident, "stolen-1",
		map[string]string{"reason": "the key was stolen"})
	if status != http.StatusOK {
		t.Fatalf("the second stop: HTTP %d %s", status, out)
	}
	if key := f.listKeys(t); key.DisabledReason != "the key was stolen" || key.DisabledBy != "incident-lead" {
		t.Errorf("the key says: off by %s, %q", key.DisabledBy, key.DisabledReason)
	}
	if got := f.queuedNotices(t, "code_signing.key_stopped"); got != 2 {
		t.Errorf("notices of a stop = %d, want one for each stop", got)
	}
	if status, out := f.keyAdmin(t, "enable", "on-1", "maintenance is over"); status == http.StatusOK {
		t.Errorf("the approval from before the second stop switches the key on: %s", out)
	}
	if key := f.listKeys(t); key.State != "disabled" {
		t.Errorf("listed key = %+v; want it still off", key)
	}
}

// When the stop was recorded and its notice was not queued, the same request sent again queues
// it, once.
func TestCodeSigningStopSentAgainQueuesTheNoticeThatWasLost(t *testing.T) {
	f := newCodeSigningApprovalFixture(t)
	service := f.h.srv.codeSign
	queue := service.outbox
	stop := func() {
		t.Helper()
		if _, err := service.SetKeyDisabled(t.Context(), f.h.tenant, "release-bot", "release-key", true, "the key leaked", "stop-1"); err != nil {
			t.Fatal(err)
		}
	}
	service.outbox = nil // the event is recorded and the notice is not
	stop()
	service.outbox = queue
	stop()
	stop()
	if got := f.queuedNotices(t, "code_signing.key_stopped"); got != 1 {
		t.Fatalf("notices of the stop = %d, want 1", got)
	}
}
