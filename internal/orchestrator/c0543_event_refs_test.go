// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// C0543, M0067: the events a containment and a takedown request append name
// their outbox row by the tenant's keyed reference, never the raw row ID; a
// retained event in the old shape (raw row ID) is the same event and projects
// to the same row.
func TestC0543RequestEventsCarryReferencesAndOldShapeReplays(t *testing.T) {
	ctx := t.Context()
	st, log := newStore(t), openLog(t)
	mustRegisterTenant(t, st, tenantA)
	orch := orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st))
	agentID := uuid.NewString()
	owner, err := orch.CreateOwner(ctx, tenantA, "workload", "c0543 owner", "")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := orch.CreateIdentity(ctx, tenantA, store.Identity{Kind: store.KindX509Certificate, Name: "c0543.example.test", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	const issueKey = "c0543-issue"
	if err := orch.TransitionWithIdempotency(ctx, tenantA, identity.ID, orchestrator.StateIssued, "fixture issued", issueKey); err != nil {
		t.Fatal(err)
	}
	fingerprint := strings.Repeat("c", 64)
	if _, err := orch.RecordCertificate(ctx, tenantA, store.Certificate{Fingerprint: fingerprint, Serial: "05", Source: "issued",
		IssuanceIdempotencyKey: "issue:transition:" + issueKey}); err != nil {
		t.Fatal(err)
	}
	config, _ := json.Marshal(map[string]any{"executor": "agent", "required_agent_id": agentID})
	target, err := orch.UpsertDeploymentTarget(ctx, tenantA, store.DeploymentTarget{Name: "c0543-apache", Type: "apache", Config: config, Enabled: true, EnabledSet: true})
	if err != nil {
		t.Fatal(err)
	}
	contain, err := orch.RequestEndpointContainment(ctx, tenantA, orchestrator.EndpointContainmentRequest{
		TargetID: target.ID, TargetRevision: target.RevisionID, IdentityID: identity.ID,
		ExpectedFingerprint: fingerprint, RequiredAgentID: agentID, Connector: target.Type, Target: target.Name,
		Reason: "key compromise", RequestedBy: "ic", IdempotencyKey: "c0543-contain"})
	if err != nil {
		t.Fatal(err)
	}
	appliance, err := orch.UpsertDeploymentTarget(ctx, tenantA, store.DeploymentTarget{Name: "c0543-netscaler", Type: "netscaler",
		Config: json.RawMessage(`{"address":"10.0.0.5"}`), Enabled: true, EnabledSet: true})
	if err != nil {
		t.Fatal(err)
	}
	take, err := orch.RequestConnectorTakedown(ctx, tenantA, orchestrator.ConnectorTakedownRequest{
		Connector: "netscaler", Target: appliance.Name, TargetID: appliance.ID, TargetRevision: appliance.RevisionID,
		Fingerprint: fingerprint, TargetConfig: appliance.Config, IdempotencyKey: "c0543-takedown"})
	if err != nil {
		t.Fatal(err)
	}
	rows := map[int64]bool{*contain.OutboxID: true, *take.OutboxID: true}

	var checked int
	var oldShape []events.Event
	if err := log.Replay(ctx, 0, func(ev events.Event) error {
		if ev.TenantID != tenantA {
			return nil
		}
		switch ev.Type {
		case orchestrator.EventEndpointContainmentRequested, orchestrator.EventConnectorTakedownRequested, projections.EventConnectorDeliveryRecorded:
		default:
			return nil
		}
		var generic map[string]json.RawMessage
		if err := json.Unmarshal(ev.Data, &generic); err != nil {
			return err
		}
		var v int64
		if raw, ok := generic["outbox_id"]; !ok || json.Unmarshal(raw, &v) != nil {
			return nil
		}
		row, ok := projections.OutboxRowID(tenantA, v)
		if !ok || !rows[row] {
			return nil
		}
		checked++
		if v == row || v < tenantview.RefBase {
			t.Errorf("%s carries the raw outbox row ID %d", ev.Type, v)
		}
		// The same event as an older replica wrote it.
		generic["outbox_id"] = json.RawMessage(strings.TrimSpace(string(mustJSON(t, row))))
		legacy := mustJSON(t, generic)
		if !projections.SameOutboxEventBytes(tenantA, ev.Data, legacy, "outbox_id") {
			t.Errorf("%s: raw-shape bytes do not compare equal to the reference shape", ev.Type)
		}
		if ev.Type == projections.EventConnectorDeliveryRecorded {
			old := ev
			old.Data = legacy
			// An event an older replica wrote is an envelope version below the
			// reference version, carrying the raw row ID.
			old.SchemaVersion = 1
			if bytes.Contains(legacy, []byte("receiver_attempt_id")) {
				old.SchemaVersion = projections.ConnectorReceiverCompletionSchemaVersion
			}
			oldShape = append(oldShape, old)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if checked < 4 {
		t.Fatalf("checked %d events, want request and receipt events of both families", checked)
	}
	before, err := st.GetConnectorDeliveryReceipt(ctx, tenantA, contain.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, old := range oldShape {
		if err := projections.New(st).Apply(ctx, old); err != nil {
			t.Fatalf("old-shape receipt event does not project: %v", err)
		}
	}
	after, err := st.GetConnectorDeliveryReceipt(ctx, tenantA, contain.ID)
	if err != nil || after.OutboxID == nil || *after.OutboxID != *contain.OutboxID || after.Status != before.Status {
		t.Fatalf("old-shape replay moved the receipt: %+v -> %+v (%v)", before, after, err)
	}
	// An idempotent repeat of both requests still finds its retained events.
	if again, err := orch.RequestEndpointContainment(ctx, tenantA, orchestrator.EndpointContainmentRequest{
		TargetID: target.ID, TargetRevision: target.RevisionID, IdentityID: identity.ID,
		ExpectedFingerprint: fingerprint, RequiredAgentID: agentID, Connector: target.Type, Target: target.Name,
		Reason: "key compromise", RequestedBy: "ic", IdempotencyKey: "c0543-contain"}); err != nil || *again.OutboxID != *contain.OutboxID {
		t.Fatalf("repeat containment: %+v %v", again, err)
	}
	// A cold replay of the unchanged log reproduces both receipts.
	if err := projections.New(st).Rebuild(ctx, log); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{contain.ID, take.ID} {
		if got, err := st.GetConnectorDeliveryReceipt(ctx, tenantA, id); err != nil || got.OutboxID == nil || !rows[*got.OutboxID] {
			t.Fatalf("replay lost receipt %s: %+v %v", id, got, err)
		}
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
