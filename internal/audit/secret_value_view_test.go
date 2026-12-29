// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"bytes"
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
)

func TestSecretAuditViewOmitsValueComparisonEvidence(t *testing.T) {
	for _, tc := range []struct {
		eventType string
		data      string
	}{
		{"secret.sync.queued", `{"id":"job-a","value_digest":"recorded-digest","sealed":"ciphertext"}`},
		{"secret.rotated", `{"name":"name-a","sync":{"id":"job-a","value_digest":"recorded-digest","sealed":"ciphertext"}}`},
		{"secret.copy.removal_requested", `{"id":"removal-a","seen":"holds:recorded-digest","remote_key":"ciphertext"}`},
	} {
		view, err := withoutSecretValueDigest(tc.eventType, []byte(tc.data))
		if err != nil || !json.Valid(view) || bytes.Contains(view, []byte("recorded-digest")) || !bytes.Contains(view, []byte("ciphertext")) {
			t.Fatalf("%s audit view = %s, err = %v", tc.eventType, view, err)
		}
	}
}

func TestSecretAuditRecordUsesSanitizedView(t *testing.T) {
	record, view, err := redactedRecord(events.Event{Type: "secret.sync.queued", Data: []byte(`{"id":"job-a","value_digest":"recorded-digest","sealed":"ciphertext"}`)}, privacy.Redactor{}, 1)
	if err != nil || bytes.Contains(record.Data, []byte("recorded-digest")) || bytes.Contains(view.Data, []byte("recorded-digest")) {
		t.Fatalf("audit record = %s, view = %s, err = %v", record.Data, view.Data, err)
	}
}

func TestLocalCredentialAuditViewOmitsCredentialMaterial(t *testing.T) {
	for _, data := range []string{
		`{"subject":"admin","hash":"$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA","reason":"claim"}`,
		`{"subject":"admin","sealed_hash":"c2VhbGVkLWJsb2I=","reason":"claim"}`,
	} {
		record, view, err := redactedRecord(events.Event{Type: "auth.local.credential.set", Data: []byte(data)}, privacy.Redactor{}, 1)
		if err != nil {
			t.Fatal(err)
		}
		for _, got := range [][]byte{record.Data, view.Data} {
			if bytes.Contains(got, []byte("argon2id")) || bytes.Contains(got, []byte("sealed_hash")) || bytes.Contains(got, []byte("c2VhbGVk")) || !bytes.Contains(got, []byte(`"reason":"claim"`)) {
				t.Fatalf("audit view = %s", got)
			}
		}
	}
}

func TestPasskeyAuditRecordRetainsAccountAndDropsVerifierIdentifiers(t *testing.T) {
	for _, eventType := range []string{"auth.local.passkey.registered", "auth.local.passkey.used"} {
		record, view, err := redactedRecord(events.Event{Type: eventType, Data: []byte(`{"subject":"admin","registration_id":"event-receipt","credential_id":"authenticator-id","user_handle":"account-handle","sealed_verifier":"protected-verifier"}`)}, privacy.Redactor{}, 1)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range [][]byte{record.Data, view.Data} {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			if len(fields) != 2 || string(fields["subject"]) != `"admin"` || string(fields["registration_id"]) != `"event-receipt"` {
				t.Fatalf("%s kept unexpected audit fields", eventType)
			}
		}
	}
}

func TestAdministratorInvitationAuditOmitsGrantAndCredentialMaterial(t *testing.T) {
	for _, tc := range []struct {
		kind    string
		data    string
		visible string
	}{
		{"auth.local.administrator_invitation.issued", `{"id":"grant-id","command_digest":"command","code_hash":"digest"}`, "id"},
		{"auth.local.administrator_invitation.accepted", `{"subject":"member","acceptance_digest":"receipt","sealed_hash":"sealed"}`, "subject"},
	} {
		row, view, err := redactedRecord(events.Event{Type: tc.kind, Data: []byte(tc.data)}, privacy.Redactor{}, 1)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range [][]byte{row.Data, view.Data} {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil || len(fields) != 1 || fields[tc.visible] == nil {
				t.Fatalf("unexpected public evidence for %s", tc.kind)
			}
		}
	}
}
