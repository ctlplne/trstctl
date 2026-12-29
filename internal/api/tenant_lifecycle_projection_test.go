// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	guuid "github.com/google/uuid"

	configpkg "trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/protocols/scep"
	"trstctl.com/trstctl/internal/store"
	embeddedpostgres "trstctl.com/trstctl/third_party/embedded-postgres"
)

func TestTenantLifecycleReplayResetsPolicyAndVaultState(t *testing.T) {
	st, log := newTenantLifecycleProjectionStore(t)
	ctx := t.Context()
	tenantID := guuid.NewString()
	orch := orchestrator.NewOrchestrator(log, st, nil)
	if err := orch.RegisterTenant(ctx, tenantID, "First lifecycle", "first-lifecycle"); err != nil {
		t.Fatal(err)
	}
	a := New(st, nil, orch, WithEventLog(log))
	appendPolicy := func(id string) {
		t.Helper()
		data, err := json.Marshal(policyVersionAuthoredEvent{
			ID: id, Kind: "lifecycle", Module: "package lifecycle\ndefault allow := false\n",
			ModuleSHA256: "sha256:" + id, Package: "lifecycle", Query: "data.lifecycle.allow",
			Description: "Lifecycle policy", Author: "policy-author",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := log.Append(ctx, events.Event{Type: policyVersionAuthoredEventType,
			TenantID: tenantID, Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	appendPolicy("first-policy")
	activation, err := json.Marshal(policyVersionActivatedEvent{
		ID: "first-policy", Kind: "lifecycle", ActivatedBy: "policy-approver",
		PreviousID: policyVersionBootID, PreviousModule: "package lifecycle\ndefault allow := true\n",
		PreviousModuleSHA256: "sha256:boot", PreviousPackage: "lifecycle", PreviousQuery: "data.lifecycle.allow",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(ctx, events.Event{Type: policyVersionActivatedEventType,
		TenantID: tenantID, Data: activation}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.vaultCompat.append(ctx, tenantID, vaultMountEnabledEventType,
		vaultCompatMount{Path: "first/", Type: "kv"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.vaultCompat.append(ctx, tenantID, vaultPolicyPutEventType,
		vaultCompatPolicy{Name: "first-policy", Policy: `path "first/*" { capabilities = ["read"] }`}); err != nil {
		t.Fatal(err)
	}
	// SCEP challenge counters and attempt evidence of the first lifetime.
	if _, err := log.Append(ctx, events.Event{Type: "mdm.intune_scep_challenge", TenantID: tenantID,
		Data: []byte(`{"decision":"allow","transaction_id":"first-tx"}`)}); err != nil {
		t.Fatal(err)
	}
	attempt, err := json.Marshal(scep.AttemptEvidence{TransactionID: "first-tx", DeviceSerial: "LAPTOP-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(ctx, events.Event{Type: scep.EventRequestObserved, TenantID: tenantID, Data: attempt}); err != nil {
		t.Fatal(err)
	}
	const fromSCEP = `"source":"scep"`
	firstTrace, err := a.buildDeviceTrace(ctx, tenantID, store.MDMDeviceCorrelation{SerialNumber: "LAPTOP-1", TransactionID: "first-tx"})
	if raw, _ := json.Marshal(firstTrace); err != nil || !strings.Contains(string(raw), fromSCEP) {
		t.Fatalf("first lifecycle device trace did not show its own SCEP attempt: %s, %v", raw, err)
	}
	if telemetry, err := a.mdmSCEPTelemetry(ctx, tenantID); err != nil || telemetry.Allowed != 1 {
		t.Fatalf("first lifecycle SCEP telemetry = %+v, %v", telemetry, err)
	}
	firstPolicies, err := a.policyVersions(ctx, tenantID)
	if err != nil || firstPolicies.activeByKind["lifecycle"] != "first-policy" {
		t.Fatalf("first lifecycle policy = %+v, %v", firstPolicies, err)
	}
	firstVault, err := a.vaultCompat.snapshot(ctx, tenantID)
	if err != nil || len(firstVault.mounts) != 1 || len(firstVault.policies) != 1 {
		t.Fatalf("first lifecycle Vault state = %+v, %v", firstVault, err)
	}
	authority, err := orchestrator.ResolveLiveTenantRegistrationAuthority(ctx, log, st, tenantID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := orch.OffboardTenant(ctx, orchestrator.TenantOffboardCommand{
		TenantID: tenantID, RegistrationIdentity: authority.EventID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.policyVersions(ctx, tenantID); err == nil {
		t.Error("policy projection remained available after tenant offboarding")
	}
	if _, err := a.vaultCompat.snapshot(ctx, tenantID); err == nil {
		t.Error("Vault projection remained available after tenant offboarding")
	}
	if err := orch.RegisterTenant(ctx, tenantID, "Second lifecycle", "second-lifecycle"); err != nil {
		t.Fatal(err)
	}
	for _, current := range []*API{a, New(st, nil, orch, WithEventLog(log))} {
		policies, err := current.policyVersions(ctx, tenantID)
		if err != nil || len(policies.items) != 0 || policies.activeByKind["lifecycle"] != "" {
			t.Errorf("new lifecycle policy state = %+v, %v", policies, err)
		}
		vault, err := current.vaultCompat.snapshot(ctx, tenantID)
		if err != nil || len(vault.mounts) != 0 || len(vault.policies) != 0 {
			t.Errorf("new lifecycle Vault state = %+v, %v", vault, err)
		}
		telemetry, err := current.mdmSCEPTelemetry(ctx, tenantID)
		if err != nil || telemetry != (mdmSCEPTelemetryResponse{}) {
			t.Errorf("new lifecycle SCEP telemetry = %+v, %v (M0011)", telemetry, err)
		}
		trace, err := current.buildDeviceTrace(ctx, tenantID, store.MDMDeviceCorrelation{SerialNumber: "LAPTOP-1", TransactionID: "first-tx"})
		if err != nil {
			t.Errorf("new lifecycle device trace: %v", err)
		}
		if raw, _ := json.Marshal(trace); strings.Contains(string(raw), fromSCEP) {
			t.Errorf("new lifecycle device trace carries the previous lifetime's SCEP attempt: %s (M0011)", raw)
		}
	}
	appendPolicy("second-policy")
	if _, err := a.vaultCompat.append(ctx, tenantID, vaultPolicyPutEventType,
		vaultCompatPolicy{Name: "second-policy", Policy: `path "second/*" { capabilities = ["read"] }`}); err != nil {
		t.Fatal(err)
	}
	policies, err := a.policyVersions(ctx, tenantID)
	if err != nil || len(policies.items) != 1 || policies.items["second-policy"] == nil {
		t.Fatalf("current lifecycle policy state = %+v, %v", policies, err)
	}
	vault, err := a.vaultCompat.snapshot(ctx, tenantID)
	if err != nil || len(vault.policies) != 1 || vault.policies["second-policy"].Name == "" {
		t.Fatalf("current lifecycle Vault state = %+v, %v", vault, err)
	}
}

func newTenantLifecycleProjectionStore(t *testing.T) (*store.Store, *events.Log) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if port <= 0 || port > 65535 {
		t.Fatalf("invalid PostgreSQL fixture port %d", port)
	}
	dir := t.TempDir()
	for _, name := range []string{"runtime", "data", "bin"} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	db := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().Ephemeral().
		Version(embeddedpostgres.V16).Username("postgres").Password("postgres").Database("postgres").
		Port(uint32(port & 0xffff)).RuntimePath(filepath.Join(dir, "runtime")).
		DataPath(filepath.Join(dir, "data")).BinariesPath(filepath.Join(dir, "bin")))
	if err := db.Start(); err != nil {
		t.Fatalf("start PostgreSQL: %v", err)
	}
	t.Cleanup(func() { _ = db.Stop() })
	st, err := store.Open(t.Context(), fmt.Sprintf("postgres://postgres:postgres@localhost:%d/postgres?sslmode=disable", port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	log, err := eventstest.OpenFixture(t.Context(), configpkg.NATS{Mode: configpkg.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return st, log
}
