// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/cbom"
)

func TestMCPApplicationSeparatesRollbackAndInventory(t *testing.T) {
	const id = "e4d8141a-854c-49ec-a9c7-a56e45288a44"
	const owner = "1447d468-0249-4624-99bc-db2f62da065d"
	const cert = "11be40af-50d6-4a57-a4da-b7dfa0de5f82"
	now := time.Date(2026, 10, 20, 17, 30, 0, 0, time.UTC)
	current, prior := strings.Repeat("b", 64), strings.Repeat("a", 64)
	v := identityApplicationView{
		Identity:       identityResponse{ID: id, OwnerID: owner, Status: "active", CreatedAt: now, Name: "private-identity"},
		Owner:          &applicationOwner{ID: owner, Name: "private-contact@example.test", Service: "private-service"},
		InventoryState: inventoryServed,
		Issuer:         applicationIssuer{ID: "vault-orders", Source: "external", Name: "private-name"},
		Certificate:    &applicationCertificate{ID: cert, Fingerprint: current, Serial: "private-serial", NotAfter: &now},
		Served:         &applicationServed{Fingerprint: prior, Vantage: "relay", At: &now},
		Renewal:        applicationRenewal{Source: "external", NextAction: "blocked", Blockers: []string{"private-blocker"}},
		BackendVerification: &cbom.ApplicationVerification{Direction: "rollback", State: "open", Verified: 1, Expected: 2, AsOf: now, Fingerprint: prior,
			Backends: []cbom.BackendVerification{
				{ReviewedBackend: cbom.ReviewedBackend{TargetID: "381ab797-e24e-4420-b76d-ce942cb9b226", Address: "private-address"}, State: "verified", ObservedFingerprint: prior, CheckedAt: &now, Agent: "private-agent"},
				{ReviewedBackend: cbom.ReviewedBackend{TargetID: "1f163309-81b1-4171-b205-3066a0374747", Name: "private-label"}, State: "stale", ObservedFingerprint: current, CheckedAt: &now},
			}},
		Approvals: []applicationApproval{{Action: "private-action"}},
		Alerts:    []applicationAlert{{Destination: "private-destination"}},
	}
	project := func(want bool) map[string]string {
		t.Helper()
		encoded, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		result, err := mcpInventoryResult("rest_get_identity_application_view", encoded)
		if (err == nil) != want {
			t.Fatalf("expected success %t, got %v", want, err)
		}
		if !want {
			return nil
		}
		data, err := json.Marshal(result)
		if err != nil || strings.Contains(string(data), "private-") {
			t.Fatal("unexpected private field")
		}
		if b := v.BackendVerification; b != nil {
			if len(result.Findings) != b.Expected+1 {
				t.Fatal("missing member evidence")
			}
			for i, m := range b.Backends {
				row := result.Findings[i+1]
				if row.Attributes["backend_id"] != m.TargetID || row.Attributes["server_state"] != m.State || row.Attributes["observed_fingerprint"] != m.ObservedFingerprint {
					t.Fatal("inaccurate member evidence")
				}
			}
		}
		return result.Findings[0].Attributes
	}
	a := project(true)
	for k, want := range map[string]string{"identity_id": id, "owner_id": owner, "issuer_id": "vault-orders", "issuer_source": "external",
		"next_action": "blocked", "blockers": "1", "certificate_id": cert, "fingerprint": current, "observed_fingerprint": prior,
		"matches_current": "false", "expected_fingerprint": prior, "backend_state": "open", "backend_direction": "rollback", "backend_expected": "2", "backend_verified": "1"} {
		if a[k] != want {
			t.Errorf("%s: got %q want %q", k, a[k], want)
		}
	}
	b := v.BackendVerification
	second := b.Backends[1]
	b.Backends[1].TargetID = b.Backends[0].TargetID
	project(false)
	b.Backends[1] = second
	b.Backends[1].State = "private-state"
	project(false)
	b.Backends[1] = second
	b.State = "rolled_back"
	project(false)
	b.Verified = 2
	project(false)
	b.Backends[1].State = "verified"
	project(false)
	b.Backends[1].ObservedFingerprint = prior
	if project(true)["backend_state"] != "rolled_back" {
		t.Fatal("lost the completed rollback")
	}
	v.Served.MatchesCurrent = true
	project(false)
	v.Served = nil
	b.Backends = nil
	b.Verified, b.Expected, b.State, b.Fingerprint = 0, 0, "unknown", ""
	if project(true)["backend_state"] != "unknown" {
		t.Fatal("unknown verification must stay explicit")
	}
	v.BackendVerification = nil
	v.Owner = nil
	v.Renewal = applicationRenewal{NextAction: "none scheduled"}
	a = project(true)
	for _, k := range []string{"observed_fingerprint", "matches_current", "owner_id", "backend_state", "renewal_due", "next_action", "alert_count", "approval_count"} {
		if _, ok := a[k]; ok {
			t.Fatalf("invented evidence %s", k)
		}
	}
	v.Certificate.Fingerprint = "private-key"
	project(false)
}

func TestMCPApplicationHistoryLimitsAndPrivacy(t *testing.T) {
	const alerts = "rest_list_identity_application_alerts"
	const approvals = "rest_list_identity_application_approvals"
	empty, err := mcpInventoryResult(alerts, []byte(`{"items":[],"next_cursor":"still-scanning"}`))
	if err != nil || len(empty.Findings) != 0 || !empty.Truncated || empty.Sufficient == nil || *empty.Sufficient || empty.NextCursor != "still-scanning" {
		t.Fatal("incomplete scan mistaken for an empty history")
	}
	notice := `{"items":[{"id":"418","status":"read","kind":"private-kind","destination":"private-target","created_at":"2026-10-11T09:00:00Z"}]}`
	decision := `{"items":[{"id":"42988432-05c9-4511-bef7-39d6a21e13b3","action":"rotate","status":"superseded","changed":["profile","issuer"],"requester":"private-requester","created_at":"2026-10-11T09:00:00Z","expires_at":"2026-10-12T09:00:00Z"}]}`
	for tool, body := range map[string]string{alerts: notice, approvals: decision} {
		r, err := mcpInventoryResult(tool, []byte(body))
		if err != nil || len(r.Findings) != 1 {
			t.Fatalf("%s: %v", tool, err)
		}
		data, err := json.Marshal(r)
		if err != nil || strings.Contains(string(data), "private-") {
			t.Fatal("private fields in results")
		}
		a := r.Findings[0].Attributes
		if tool == alerts && (a["kind"] != "other" || a["status"] != "read" || a["delivery_status"] != "") {
			t.Fatal("read is not proof of delivery")
		}
		if tool == approvals && (a["approval_status"] != "superseded" || a["changed_fields"] != "profile, issuer") {
			t.Fatal("lost superseded approval details")
		}
	}
	for _, tc := range []struct{ tool, body string }{
		{alerts, strings.Replace(notice, "418", "0418", 1)},
		{alerts, strings.Replace(notice, "read", "unknown", 1)},
		{approvals, strings.Replace(decision, "profile", "private-note", 1)},
		{approvals, strings.Replace(decision, "superseded", "wrong", 1)},
		{approvals, strings.Replace(decision, "rotate", "private-action", 1)},
	} {
		if _, err := mcpInventoryResult(tc.tool, []byte(tc.body)); err == nil {
			t.Errorf("%s accepted invalid history", tc.tool)
		}
	}
}
