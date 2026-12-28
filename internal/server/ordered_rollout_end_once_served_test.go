// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"maps"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/idemgc"
	"trstctl.com/trstctl/internal/store"
)

// Two people ended an ordered rollout once. A new one for the same certificate was approved by
// two people since. More than a week later the one who asked then sends the old command for the
// new rollout: the approval of the first end is taken for it.
func TestServedAnApprovedEndEndsOneRolloutOnly(t *testing.T) {
	var other string
	lab := newRolloutLabWith(t, "ordered-again.test", false, 0, func(h *servedHarness, send func() (int, []byte)) (int, []byte) {
		other = seedScopedTokenSubject(t, h.store, h.tenant, "second-admin", "*")
		return decideAs(t, h, other, send)
	}, func(d *Deps) { d.EnablePolicyGate, d.RequireApproval, d.RequiredApprovals = true, true, 1 })
	asker := seedScopedTokenSubject(t, lab.store, lab.tenant, "first-admin", "*")
	send := func(path, key string, body any) func() (int, []byte) {
		return func() (int, []byte) {
			return secretsReqKey(t, lab.servedHarness, http.MethodPost, path, asker, key, body)
		}
	}
	end := func(id, key string) func() (int, []byte) {
		return send("/api/v1/ordered-rollouts/"+id+"/end", key, map[string]any{"reason": "maintenance"})
	}
	if code, raw := decideAs(t, lab.servedHarness, other, end(lab.rollout, "end-it")); code != http.StatusOK {
		t.Fatalf("the first end = %d %s", code, raw)
	}
	again := maps.Clone(lab.order)
	again["reason"] = "maintenance is over"
	code, raw := decideAs(t, lab.servedHarness, other, send("/api/v1/ordered-rollouts", "create-again", again))
	var next struct {
		ID string `json:"id"`
	}
	if code != http.StatusCreated || json.Unmarshal(raw, &next) != nil || next.ID == lab.rollout {
		t.Fatalf("the next rollout = %d %s", code, raw)
	}
	// Eight days pass: the served sweep forgets what the keys answered.
	if _, err := lab.store.SystemPool().Exec(t.Context(), `UPDATE idempotency_keys SET completed_at = completed_at - interval '8 days' WHERE completed_at IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	if _, err := idemgc.New(lab.store, 0).Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	code, raw = end(next.ID, "another-key")()
	t.Logf("control: the end of the next rollout with a key of its own = %d %.420s", code, raw)
	if code == http.StatusOK {
		t.Fatal("control: one person ends the rollout with any key")
	}
	code, raw = end(next.ID, "end-it")()
	now, found, err := lab.store.OrderedRolloutForIdentity(t.Context(), lab.tenant, lab.identityID)
	if err != nil {
		t.Fatal(err)
	}
	if code == http.StatusOK && (!found || now.Status == store.OrderedRolloutEnded) {
		t.Errorf("the old command ended the next rollout (%d); the only approval of an end was given for the first one", code)
	} else {
		t.Logf("the old command again = %d %.300s; status %q", code, raw, now.Status)
	}
	// The next rollout can still be ended: a second person approves this end.
	if code, raw := decideAs(t, lab.servedHarness, other, end(next.ID, "end-the-next")); code != http.StatusOK {
		t.Errorf("the next rollout cannot be ended by two people: %d %s", code, raw)
	}
}
