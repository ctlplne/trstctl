// SPDX-License-Identifier: BUSL-1.1

package backup

import (
	"encoding/json"
	"testing"
)

// A restored claim never says that its effect had not begun: it may have begun
// after the backup was taken.
func TestRestoreHoldsAPendingClaimMarkedAsNotBegun(t *testing.T) {
	rows, err := normalizePostgresStateRows("idempotency_keys", []json.RawMessage{
		[]byte(`{"status":"pending","result":"\\x756e73656e743a61","result_codec":"raw-v0"}`),
		[]byte(`{"status":"completed","result":"\\x01","result_codec":"raw-v0"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"null", `"\\x01"`} {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(rows[i], &fields); err != nil || string(fields["result"]) != want {
			t.Fatalf("row %d restores result %s (%v), want %s", i, fields["result"], err, want)
		}
	}
}
