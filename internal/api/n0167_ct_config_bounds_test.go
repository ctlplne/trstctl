// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"fmt"
	"testing"
)

// TestN0167CTMonitoringConfigIsClamped proves a CT source cannot ask for an
// oversized batch or an unbounded list of logs.
func TestN0167CTMonitoringConfigIsClamped(t *testing.T) {
	ok := ctMonitoringRequest{Logs: []string{"https://ct.example.com/log"}, WatchedDomains: []string{"example.com"}, MaxBatch: ctMonitoringMaxBatch}
	if _, err := ctMonitoringConfigFromRequest(ok); err != nil {
		t.Fatalf("batch at the cap refused: %v", err)
	}
	big := ok
	big.MaxBatch = ctMonitoringMaxBatch + 1
	if _, err := ctMonitoringConfigFromRequest(big); err == nil {
		t.Fatal("oversized max_batch accepted")
	}
	many := ok
	for i := 0; i <= ctMonitoringMaxLogs; i++ {
		many.Logs = append(many.Logs, fmt.Sprintf("https://ct%d.example.com/log", i))
	}
	if _, err := ctMonitoringConfigFromRequest(many); err == nil {
		t.Fatal("too many logs accepted")
	}
}
