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
