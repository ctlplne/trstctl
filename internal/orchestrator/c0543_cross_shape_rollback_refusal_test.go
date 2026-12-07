// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// An older replica retained the control-plane rollback refusal under the ID it
// derived from the raw row ID. When the same claim is refused again by the
// current writer it must keep that event, append no second one, and project
// the retained old-shape payload.
func TestC0543RollbackRefusalWriterConvergesOnARetainedOldShapeEvent(t *testing.T) {
	ctx := t.Context()
	st, log := newStore(t), openLog(t)
	mustRegisterTenant(t, st, tenantA)
	orch := orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st))
	request := orchestrator.ConnectorRollbackRequest{Connector: "apache", Target: "c0543-rollback", PredecessorFingerprint: "ab" + fmt.Sprintf("%062d", 1)}
	payload, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	const jobKey = "c0543-rollback-refusal"
	row := enqueue(t, st, orchestrator.NewOutbox(st), orchestrator.Entry{
		TenantID: tenantA, Destination: orchestrator.DestinationConnectorRollback, IdempotencyKey: jobKey, Payload: payload})
	agentID := uuid.NewString()
	now := time.Now().UTC()
	jobs, err := st.ClaimAgentJobs(ctx, tenantA, agentID, []string{orchestrator.DestinationConnectorRollback}, nil, 1, time.Hour, now)
	if err != nil || len(jobs) != 1 || jobs[0].ID != row {
		t.Fatalf("claim the rollback row: %+v %v", jobs, err)
	}
	job := jobs[0]

	legacyID := uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("rollback-policy-refusal:%s:%d:%d", tenantA, job.ID, job.ClaimAttempts))).String()
	rawRow := job.ID
	old, err := json.Marshal(projections.ConnectorDeliveryRecorded{
		ID: legacyID, OutboxRef: &rawRow, Destination: orchestrator.DestinationConnectorRollback,
		Connector: request.Connector, Target: request.Target, Fingerprint: request.PredecessorFingerprint,
		Status: "rollback_refused", Attempts: job.ClaimAttempts, Reason: "rollback_refused_by_control_plane",
		Detail:         store.ErrUnsafeRollback.Error() + ". The control plane withheld the job before agent execution.",
		IdempotencyKey: jobKey + ":rollback-result",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(ctx, events.Event{ID: legacyID, TenantID: tenantA, Type: projections.EventConnectorDeliveryRecorded,
		SchemaVersion: 1, Data: old}); err != nil {
		t.Fatal(err)
	}
	if err := orch.RefuseUnsafeConnectorRollbackClaim(ctx, tenantA, agentID, job, now); err != nil {
		t.Fatalf("refusal over a retained old-shape event: %v", err)
	}
	n, versions := countEvents(t, log, projections.EventConnectorDeliveryRecorded)
	if n != 1 || versions[0] != 1 {
		t.Fatalf("refusal events = %d at versions %v, want the one retained old-shape event", n, versions)
	}
	receipt, err := st.GetConnectorDeliveryReceipt(ctx, tenantA, legacyID)
	if err != nil || receipt.OutboxID == nil || *receipt.OutboxID != row || receipt.Status != "rollback_refused" {
		t.Fatalf("projected refusal = %+v %v", receipt, err)
	}
	if err := projections.New(st).Rebuild(ctx, log); err != nil {
		t.Fatalf("cold replay: %v", err)
	}
}
