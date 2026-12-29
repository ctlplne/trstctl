// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func TestMachineSessionRowsCarryBothNamesOfTheSessionID(t *testing.T) {
	now := time.Now().UTC()
	row := machineSessionDisplay(store.MachineSession{
		ID: "sess-1", Principal: "spiffe://example/workload", Method: "token",
		Status: store.MachineSessionStatusActive, IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}, now)
	raw, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["id"] != "sess-1" || got["session_id"] != "sess-1" {
		t.Fatalf("session row = %s, want id and session_id both sess-1", raw)
	}
}
