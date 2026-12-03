// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/mdm"
)

// C0499: a device from another provider than the queued job is refused before
// any correlation.
func TestC0499MDMReportDeviceProviderMustMatchIntent(t *testing.T) {
	const tenant, agent = "0a1b2c3d-1111-4222-8333-444455556666", "relay-1"
	intent, _ := json.Marshal(mdm.SyncIntent{MDM: mdm.MDMIntune, RequiredAgentID: agentRowID(tenant, agent)})
	report, _ := json.Marshal(MDMSyncReport{ObservedAt: time.Now(), MDM: mdm.MDMIntune,
		Devices: []mdm.Device{{MDM: mdm.MDMJamf, SerialNumber: "", MDMDeviceID: "x"}}})
	s := &Server{}
	err := s.recordMDMSync(context.Background(), tenant, agent, "k", intent, string(report))
	if err == nil || !strings.Contains(err.Error(), "provider") {
		t.Fatalf("err = %v, want provider mismatch", err)
	}
}
