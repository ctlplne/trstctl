// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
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

type compromiseFixture struct {
	orch     *orchestrator.Orchestrator
	st       *store.Store
	log      *events.Log
	identity string
	key      string
	sourceID string
	caRow    int64
	target   store.DeploymentTarget
}

// newCompromiseFixture queues one reviewed key-compromise command: a CA
// publication row and an exact host containment row.
func newCompromiseFixture(t *testing.T) compromiseFixture {
	t.Helper()
	ctx := t.Context()
	st, log := newStore(t), openLog(t)
	mustRegisterTenant(t, st, tenantA)
	orch := orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st))
	owner, err := orch.CreateOwner(ctx, tenantA, "workload", "c0543 cross-shape owner", "")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := orch.CreateIdentity(ctx, tenantA, store.Identity{Kind: store.KindX509Certificate, Name: "c0543-cross.example.test", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	const issueKey = "c0543-cross-issue"
	if err := orch.TransitionWithIdempotency(ctx, tenantA, identity.ID, orchestrator.StateIssued, "fixture issue", issueKey); err != nil {
		t.Fatal(err)
	}
	fingerprint := strings.Repeat("e", 64)
	if _, err := orch.RecordCertificate(ctx, tenantA, store.Certificate{Fingerprint: fingerprint, Serial: "0a", Source: "issued",
		IssuanceIdempotencyKey: "issue:transition:" + issueKey}); err != nil {
		t.Fatal(err)
	}
	agentID := uuid.NewString()
	config, _ := json.Marshal(map[string]any{"executor": "agent", "required_agent_id": agentID})
	target, err := orch.UpsertDeploymentTarget(ctx, tenantA, store.DeploymentTarget{Name: "c0543-cross-apache", Type: "apache", Config: config, Enabled: false, EnabledSet: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := orch.Transition(ctx, tenantA, identity.ID, orchestrator.StateDeployed, "fixture host served the leaf"); err != nil {
		t.Fatal(err)
	}
	_, version, err := st.IdentityApprovalTarget(ctx, tenantA, identity.ID)
	if err != nil {
		t.Fatal(err)
	}
	const key = "c0543-cross-compromise"
	if _, err := orch.TransitionKeyCompromise(ctx, tenantA, identity.ID, key, &version, orchestrator.EndpointContainmentRequest{
		TargetID: target.ID, TargetRevision: target.RevisionID, IdentityID: identity.ID, ExpectedFingerprint: fingerprint,
		RequiredAgentID: agentID, Connector: target.Type, Target: target.Name, Reason: "keyCompromise",
		RequestedBy: "incident-commander", IdempotencyKey: key}); err != nil {
		t.Fatal(err)
	}
	ca, _, err := orch.KeyCompromiseStatus(ctx, tenantA, identity.ID, key)
	if err != nil || ca.ID <= 0 {
		t.Fatalf("queued CA command = %+v %v", ca, err)
	}
	// The same derivation the orchestrator uses for the reviewed event's ID.
	sourceID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("identity-key-compromise\x00"+tenantA+"\x00"+identity.ID+"\x00"+key)).String()
	if _, found, err := log.EventByID(ctx, sourceID); err != nil || !found {
		t.Fatalf("reviewed key-compromise event not found: %v", err)
	}
	return compromiseFixture{orch: orch, st: st, log: log, identity: identity.ID, key: key, sourceID: sourceID, caRow: ca.ID, target: target}
}

func countEvents(t *testing.T, log *events.Log, eventType string) (n int, versions []int) {
	t.Helper()
	if err := log.Replay(t.Context(), 0, func(ev events.Event) error {
		if ev.TenantID == tenantA && ev.Type == eventType {
			n++
			versions = append(versions, ev.SchemaVersion)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return n, versions
}

// An older replica retained the CA worker's receipt under the raw row ID. The
// receipt event ID does not depend on the row, so the real writer meets the
// retained event: it must converge on it, append nothing, and the old shape
// must keep replaying.
func TestC0543CACompletionWriterConvergesOnARetainedOldShapeReceipt(t *testing.T) {
	ctx := t.Context()
	f := newCompromiseFixture(t)
	receiptID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("key-compromise-ca-effect\x00"+f.sourceID)).String()
	old, err := json.Marshal(projections.KeyCompromiseCAEffectCompleted{SourceEventID: f.sourceID, OutboxRef: f.caRow,
		Destination: "revocation.publish", Status: "delivered", Attempts: 2})
	if err != nil {
		t.Fatal(err)
	}
	if tenantview.IsRef(f.caRow) {
		t.Fatalf("fixture row %d already looks like a reference", f.caRow)
	}
	if _, err := f.log.Append(ctx, events.Event{ID: receiptID, TenantID: tenantA, Type: projections.EventKeyCompromiseCAEffectCompleted,
		SchemaVersion: 1, Data: old}); err != nil {
		t.Fatal(err)
	}
	if err := f.orch.RecordKeyCompromiseCAEffectCompleted(ctx, tenantA, f.identity, f.key, f.caRow, 3); err != nil {
		t.Fatalf("writer over a retained old-shape receipt: %v", err)
	}
	if n, versions := countEvents(t, f.log, projections.EventKeyCompromiseCAEffectCompleted); n != 1 || versions[0] != 1 {
		t.Fatalf("receipts = %d at versions %v, want the one retained old-shape event", n, versions)
	}
	// Once the delivered row is pruned the retained receipt is the only proof.
	if tag, err := f.st.SystemPool().Exec(ctx, `DELETE FROM outbox WHERE tenant_id=$1 AND id=$2`, tenantA, f.caRow); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("prune CA row: %v", err)
	}
	if err := projections.New(f.st).Rebuild(ctx, f.log); err != nil {
		t.Fatalf("cold replay of the old-shape receipt: %v", err)
	}
	if ca, _, err := f.orch.KeyCompromiseStatus(ctx, tenantA, f.identity, f.key); err != nil || ca.ID != f.caRow || ca.Status != "delivered" || ca.Attempts != 2 {
		t.Fatalf("status from the old-shape receipt: %+v %v", ca, err)
	}
	// A different row is still a conflict, not a silent convergence.
	if err := f.orch.RecordKeyCompromiseCAEffectCompleted(ctx, tenantA, f.identity, f.key, f.caRow+1, 2); err == nil {
		t.Fatal("changed outbox identity accepted over the old-shape receipt")
	}
}

// An older replica re-armed the CA publication and retained attempt 1 under
// the raw row ID. The real retry writer must see that retry and queue no
// second one for the row it already re-armed.
func TestC0543CAEffectRetryWriterConvergesOnARetainedOldShapeRetry(t *testing.T) {
	ctx := t.Context()
	f := newCompromiseFixture(t)
	retryID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("key-compromise-effect-retry\x00"+f.sourceID+"\x00ca\x001")).String()
	old, err := json.Marshal(projections.KeyCompromiseEffectRetried{SourceEventID: f.sourceID, IdentityID: f.identity, RequestKey: f.key,
		Effect: projections.KeyCompromiseEffectCA, Attempt: 1, OutboxRef: f.caRow, RequestedBy: "ic"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.log.Append(ctx, events.Event{ID: retryID, TenantID: tenantA, Type: projections.EventKeyCompromiseEffectRetried,
		SchemaVersion: 1, Data: old}); err != nil {
		t.Fatal(err)
	}
	// The CA row is pending (re-armed by the older replica): the retry converges.
	if _, _, err := f.orch.RetryKeyCompromiseEffect(ctx, tenantA, f.identity, f.key, orchestrator.KeyCompromiseEffectCA, "ic"); err != nil {
		t.Fatalf("retry over a retained old-shape retry: %v", err)
	}
	if n, versions := countEvents(t, f.log, projections.EventKeyCompromiseEffectRetried); n != 1 || versions[0] != 1 {
		t.Fatalf("retries = %d at versions %v, want only the retained old-shape event", n, versions)
	}
	// A reference under the old version is refused, not read as a row.
	bad, _ := json.Marshal(projections.KeyCompromiseEffectRetried{SourceEventID: f.sourceID, IdentityID: f.identity, RequestKey: f.key,
		Effect: projections.KeyCompromiseEffectCA, Attempt: 2, OutboxRef: projections.EventOutboxRef(tenantA, f.caRow), RequestedBy: "ic"})
	retry2 := uuid.NewSHA1(uuid.NameSpaceOID, []byte("key-compromise-effect-retry\x00"+f.sourceID+"\x00ca\x002")).String()
	if _, err := f.log.Append(ctx, events.Event{ID: retry2, TenantID: tenantA, Type: projections.EventKeyCompromiseEffectRetried,
		SchemaVersion: 1, Data: bad}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.orch.RetryKeyCompromiseEffect(ctx, tenantA, f.identity, f.key, orchestrator.KeyCompromiseEffectCA, "ic"); err == nil {
		t.Fatal("a reference under the old schema version was accepted as a retained retry")
	}
}

// An older replica retained the cancelled receipt under the raw row ID. The
// real cancel meets that event: it converges on it (no second receipt event)
// and the old shape keeps projecting.
func TestC0543CancelWriterConvergesOnARetainedOldShapeReceipt(t *testing.T) {
	ctx := t.Context()
	f := newCompromiseFixture(t)
	var hostRow int64
	var destination, idemKey, payload string
	if err := f.st.SystemPool().QueryRow(ctx, `SELECT id, destination, idempotency_key, convert_from(payload, 'UTF8') FROM outbox
		WHERE tenant_id=$1 AND effect_lane=$2 AND status IN ('pending','processing') ORDER BY id LIMIT 1`,
		tenantA, store.ConnectorTargetLanePrefix+f.target.ID).Scan(&hostRow, &destination, &idemKey, &payload); err != nil {
		t.Fatalf("no queued host work on the lane: %v", err)
	}
	var who struct {
		IdentityID  string `json:"identity_id"`
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.Unmarshal([]byte(payload), &who); err != nil {
		t.Fatal(err)
	}
	queued, err := f.st.GetConnectorDeliveryReceiptForOutbox(ctx, tenantA, hostRow)
	if err != nil {
		t.Fatalf("queued receipt: %v", err)
	}
	const reason = "appliance replaced"
	row := hostRow
	// The writer falls back to the queued receipt for what the row's payload omits.
	if who.Fingerprint == "" {
		who.Fingerprint = queued.Fingerprint
	}
	if who.IdentityID == "" && queued.IdentityID != nil {
		who.IdentityID = *queued.IdentityID
	}
	identityID := who.IdentityID
	old, err := json.Marshal(projections.ConnectorDeliveryRecorded{
		ID: queued.ID, OutboxRef: &row, IdentityID: &identityID, Destination: destination,
		Connector: f.target.Type, Target: f.target.Name, Fingerprint: strings.ToLower(who.Fingerprint),
		Status: "cancelled", Attempts: queued.Attempts, RollbackRef: queued.RollbackRef,
		Reason: "cancelled by operator: " + reason, IdempotencyKey: idemKey,
		Detail: "Withdrawn before any agent or worker claimed it; the target was not changed by this command.",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.log.Append(ctx, events.Event{ID: "connector-cancelled:" + queued.ID, TenantID: tenantA,
		Type: projections.EventConnectorDeliveryRecorded, SchemaVersion: 1, Data: old}); err != nil {
		t.Fatal(err)
	}
	before, _ := countEvents(t, f.log, projections.EventConnectorDeliveryRecorded)
	out, err := f.orch.CancelConnectorTargetWork(ctx, tenantA, orchestrator.CancelConnectorWorkRequest{
		TargetID: f.target.ID, Reason: reason, RequestedBy: "ic"})
	if err != nil {
		t.Fatalf("cancel over a retained old-shape receipt: %v", err)
	}
	if len(out.Receipts) == 0 || out.Receipts[0].Status != "cancelled" || out.Receipts[0].OutboxID == nil || *out.Receipts[0].OutboxID != hostRow {
		t.Fatalf("cancel receipts = %+v, want one cancelled receipt on row %d", out.Receipts, hostRow)
	}
	if after, _ := countEvents(t, f.log, projections.EventConnectorDeliveryRecorded); after != before {
		t.Fatalf("receipt events %d -> %d: the cancel appended a second event", before, after)
	}
	if err := projections.New(f.st).Rebuild(ctx, f.log); err != nil {
		t.Fatalf("cold replay: %v", err)
	}
}
