// SPDX-License-Identifier: BUSL-1.1

package transit

import (
	"context"
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/auditsink"
)

// N0109: the audit payload is JSON even for a key name with control runes.
func TestN0109EventPayloadIsValidJSON(t *testing.T) {
	rec := &auditsink.Recorder{}
	k := New("t1", rec)
	name := "k\x01\x7f \"x"
	if err := k.event(context.Background(), "transit.encrypt", name); err != nil {
		t.Fatal(err)
	}
	got := rec.Records()
	if len(got) != 1 || !json.Valid(got[0].Data) {
		t.Fatalf("payload not valid JSON: %q", got[0].Data)
	}
	var p struct{ Key string }
	if err := json.Unmarshal(got[0].Data, &p); err != nil || p.Key != name {
		t.Fatalf("key = %q, %v", p.Key, err)
	}
}
