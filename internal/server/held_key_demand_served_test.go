// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/heldkey"
	"trstctl.com/trstctl/internal/store"
)

// A person points a destination at a certificate file that the host's own scan reported. The guide
// says that the host proves the key of that certificate first. Nothing that the host says afterwards
// switches that off: not the work it says it can do, not the names it reports for the file.
func TestHostCannotSwitchOffTheProofOfTheOldKey(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, withIsolatedTenant,
		func(d *Deps) { d.LifecycleRenewBefore = time.Hour })
	ctx := t.Context()
	agentID := registeredRoleAgentID(t, h)
	announce := func(kinds ...string) {
		t.Helper()
		executors := &transport.ExecutorReport{Version: "test"}
		for _, kind := range kinds {
			executors.Kinds = append(executors.Kinds, transport.ExecutorKind{Kind: kind})
		}
		if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "test", Status: "active", Executors: executors}); err != nil {
			t.Fatal(err)
		}
	}
	asked := func(kind, config string) bool {
		t.Helper()
		demand, err := heldkey.ForTarget(ctx, h.store, h.tenant, store.DeploymentTarget{ID: uuid.NewString(), Type: kind, Config: json.RawMessage(config)},
			agentID, []string{"pay.move.test"})
		if err != nil {
			t.Fatal(err)
		}
		return demand != nil
	}
	const nginx = `{"cert_path":"/srv/tls/pay.crt","key_path":"/srv/tls/pay.key"}`

	// The host holds only the public certificate of pay.move.test and reports it as its file.
	foreign := issueHeldPair(t, h, ctx, "pay.move.test", crypto.ECDSAP256)
	honest := foreign.finding(t, "/srv/tls/pay.crt")
	announce(agentJobKindEndpointRenew, transport.ExecutorKindHeldKeyProof)
	if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{honest}}); err != nil || out.Recorded != 1 {
		t.Fatalf("report: %+v %v", out, err)
	}
	if !asked("nginx", nginx) {
		t.Fatal("setup: the honest report asks for no proof")
	}

	// 1. The host says no longer that it can prove a key.
	announce(agentJobKindEndpointRenew)
	if !asked("nginx", nginx) {
		t.Error("the host no longer announces that it can prove a key, and is not asked for the proof")
	}
	announce(agentJobKindEndpointRenew, transport.ExecutorKindHeldKeyProof)

	// 2. The host reports the same file without the names of its certificate.
	silent := foreign.finding(t, "/srv/tls/pay.crt")
	silent.Metadata["sans"] = "[]"
	if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{silent}}); err != nil {
		t.Fatalf("second report: %+v %v", out, err)
	}
	if !asked("nginx", nginx) {
		t.Error("the host reports the file without the names in its certificate, and is not asked for the proof")
	}
	if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{honest}}); err != nil {
		t.Fatalf("third report: %+v %v", out, err)
	}

	// 3. The new destination "files" with one file for key and certificate.
	if !asked("files", `{"cert_path":"/srv/tls/pay.crt","key_path":"/srv/tls/pay.key"}`) {
		t.Fatal("setup: a files destination with separate files asks for no proof")
	}
	if !asked("files", `{"bundle_path":"/srv/tls/pay.crt"}`) {
		t.Error("a files destination that names the same file as bundle_path asks for no proof")
	}
}
