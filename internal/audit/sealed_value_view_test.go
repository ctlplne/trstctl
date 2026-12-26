// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
)

func TestSealedValuesAreNamedAndNeverShown(t *testing.T) {
	for _, tc := range []struct{ eventType, data, want string }{
		{"dynsecret.lease.issued", `{"id":"l1","sealed_credential":"bG9naW4=","ttl":60}`, `{"id":"l1","sealed_credential":"sealed","ttl":60}`},
		{"secret.batch_versioned", `{"items":[{"name":"a","sealed":"eA=="}],"n":12345678901234567890}`, `{"items":[{"name":"a","sealed":"sealed"}],"n":12345678901234567890}`},
		{"x", `{"outer":{"wrapped_dek":"aw==","kem_ciphertext":"aw==","endpoint_url_sealed":"aw=="}}`, `{"outer":{"endpoint_url_sealed":"sealed","kem_ciphertext":"sealed","wrapped_dek":"sealed"}}`},
		// A deployment keeps the body for its connector, sealed private key and all.
		{"identity.deployed", `{"side_effect":{"destination":"connector.deploy","payload":"eyJjb25uZWN0b3IiOiJuZ2lueCIsInNlYWxlZCI6ImVBPT0ifQ=="}}`, `{"side_effect":{"destination":"connector.deploy","payload":"sealed"}}`},
		{"identity.deployed", `{"side_effect":{"payload":"eyJjb25uZWN0b3IiOiJuZ2lueCJ9"}}`, ``},
		// Facts about sealing are not sealed values.
		{"x", `{"sealed_at":"2026-01-01T00:00:00Z","sealed":false,"ciphertext_sha256":"ab","containers_rewrapped":3}`, ``},
	} {
		want := tc.want
		if want == "" {
			want = tc.data
		}
		record, view, err := redactedRecord(events.Event{Type: tc.eventType, Data: []byte(tc.data)}, privacy.Redactor{}, 1)
		if err != nil || string(record.Data) != want || string(view.Data) != want || !json.Valid(record.Data) {
			t.Fatalf("record = %s, err = %v, want %s", record.Data, err, want)
		}
	}
}
