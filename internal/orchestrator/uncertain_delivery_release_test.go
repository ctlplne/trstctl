// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/outboxgc"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
	"trstctl.com/trstctl/internal/uncertain"
)

type uncertainFixture struct {
	s    *store.Store
	log  *events.Log
	p    *projections.Projector
	orch *orchestrator.Orchestrator
}

func newUncertainFixture(t *testing.T) uncertainFixture {
	t.Helper()
	s, log, p := recordingSpine(t)
	resetOrchestratorOperationApprovals(t, s)
	mustRegisterTenant(t, s, tenantB)
	return uncertainFixture{s: s, log: log, p: p, orch: orchestrator.NewOrchestrator(log, s, orchestrator.NewOutbox(s))}
}

// seedUncertain queues a delivered row holding one outcome-uncertain marker
// added markerAge ago (0 means just now; negative means a legacy marker).
func (f uncertainFixture) seedUncertain(t *testing.T, tenant, destination string, markerAge time.Duration) (id int64, token string) {
	t.Helper()
	ob := orchestrator.NewOutbox(f.s)
	id = enqueue(t, f.s, ob, orchestrator.Entry{TenantID: tenant, Destination: destination, IdempotencyKey: "k-" + uuid.NewString(), Payload: []byte(`{"identity_id":"web-1"}`)})
	token = uuid.NewString()
	markerAt := "now()-$4::interval"
	if markerAge < 0 {
		markerAt = "NULL"
	}
	args := []any{tenant, id, token}
	if markerAge >= 0 {
		args = append(args, strconv.Itoa(int(markerAge/time.Second))+" seconds")
	} else {
		markerAt = "NULL"
	}
	query := `UPDATE outbox SET status='delivered', delivered_at=now()-interval '48 hours', attempts=1,
		receiver_pending_ids=ARRAY[$3::uuid], receiver_marker_at=` + markerAt + ` WHERE tenant_id=$1 AND id=$2`
	if err := f.s.WithTenant(t.Context(), tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), query, args...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id, token
}

func (f uncertainFixture) enableSoleOperator(t *testing.T) {
	t.Helper()
	if err := f.s.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `INSERT INTO tenant_single_operator (tenant_id, enabled, set_by, set_at) VALUES ($1,true,'admin',now())
			ON CONFLICT (tenant_id) DO UPDATE SET enabled=true`, tenantA)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func (f uncertainFixture) approve(t *testing.T, out orchestrator.UncertainReleaseOutcome, approver string, sole bool) {
	t.Helper()
	if _, err := f.orch.RecordOperationApprovalDecision(t.Context(), tenantA, orchestrator.OperationApprovalDecision{
		RequestID: out.Approval.ID, IntentDigest: out.Approval.IntentDigest, Approver: approver,
		Decision: store.ApprovalDecisionApprove, SoleOperator: sole,
	}); err != nil {
		t.Fatalf("approve as %s: %v", approver, err)
	}
}

func uncertainCmd(id int64, requester string) orchestrator.UncertainReleaseCommand {
	return orchestrator.UncertainReleaseCommand{RowID: id, Requester: requester, Reason: "the CA was decommissioned",
		Acknowledge: projections.UncertainDeliveryAcknowledgment}
}

func (f uncertainFixture) markers(t *testing.T, tenant string, id int64) int {
	t.Helper()
	var n int
	if err := f.s.WithTenant(t.Context(), tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT cardinality(receiver_pending_ids) FROM outbox WHERE id=$1`, id).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func offboardGate(t *testing.T, f uncertainFixture) error {
	t.Helper()
	return f.s.RequireTenantAgentWorkQuiescent(t.Context(), tenantA)
}

func TestUncertainDeliveryListShowsOnlyBlockingRowsWithMaskedReferences(t *testing.T) {
	f := newUncertainFixture(t)
	ob := orchestrator.NewOutbox(f.s)
	enqueue(t, f.s, ob, orchestrator.Entry{TenantID: tenantA, Destination: "connector.deploy", IdempotencyKey: "clean", Payload: []byte(`{}`)})
	id, _ := f.seedUncertain(t, tenantA, "connector.deploy", -1)
	otherID, _ := f.seedUncertain(t, tenantB, "connector.deploy", -1)
	service := uncertain.New(f.orch)
	page, err := service.List(t.Context(), tenantA, "", "", 20)
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("list = %+v, %v", page, err)
	}
	item := page.Items[0]
	if item.Ref == id || item.Ref != tenantview.MaskID(tenantA, tenantview.OutboxID, id) || !item.BlocksOffboarding || !item.BlocksRestore ||
		!item.Releasable || item.UnresolvedMarkers != 1 || !strings.Contains(item.Purpose, "identity web-1") {
		t.Fatalf("item = %+v (raw id %d)", item, id)
	}
	raw, _ := json.Marshal(page)
	if strings.Contains(string(raw), `"ref":`+strconv.FormatInt(id, 10)+",") {
		t.Fatalf("raw row ID leaked: %s", raw)
	}
	// Another tenant's reference does not resolve here, and its row is not listed.
	other := tenantview.MaskID(tenantB, tenantview.OutboxID, otherID)
	if _, err := service.Release(t.Context(), tenantA, "op", strconv.FormatInt(other, 10), uncertain.ReleaseInput{Reason: "x", Acknowledge: uncertain.Acknowledgment}); !errors.Is(err, uncertain.ErrNotFound) {
		t.Fatalf("cross-tenant reference resolved: %v", err)
	}
	if _, err := f.orch.ReleaseUncertainDelivery(t.Context(), tenantA, uncertainCmd(otherID, "op")); !errors.Is(err, store.ErrUncertainDeliveryNotFound) {
		t.Fatalf("cross-tenant raw row reachable: %v", err)
	}
	if page, err := service.List(t.Context(), tenantB, "", "", 20); err != nil || len(page.Items) != 1 {
		t.Fatalf("tenant B list = %+v, %v", page, err)
	}
	// A cursor minted for another tenant is refused.
	if _, err := service.List(t.Context(), tenantA, "", tenantview.SealCursor(tenantB, "uncertain-deliveries", uint64(id)), 20); !errors.Is(err, uncertain.ErrBadCursor) { // #nosec G115 -- test values are small positive row numbers chosen by the test (CWE-190)
		t.Fatalf("foreign cursor accepted: %v", err)
	}
}

func TestUncertainDeliveryReleaseNeedsApprovalAndClearsExactlyTheSet(t *testing.T) {
	f := newUncertainFixture(t)
	ctx := t.Context()
	id, token := f.seedUncertain(t, tenantA, "connector.deploy", -1)
	if err := offboardGate(t, f); !errors.Is(err, store.ErrTenantOutcomeUncertain) {
		t.Fatalf("gate before release = %v", err)
	}
	var uncertainErr *store.UncertainOutcomeError
	if err := offboardGate(t, f); !errors.As(err, &uncertainErr) || uncertainErr.OutboxID != id ||
		!strings.Contains(err.Error(), "/api/v1/uncertain-deliveries") || strings.Contains(err.Error(), "delivery "+strconv.FormatInt(id, 10)+" ") {
		t.Fatalf("refusal text must name the route and a masked reference: %v", err)
	}
	// A missing acknowledgment is refused before anything is recorded.
	bad := uncertainCmd(id, "alice")
	bad.Acknowledge = "yes"
	if _, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, bad); !errors.Is(err, orchestrator.ErrUncertainDeliveryNotAcknowledged) {
		t.Fatalf("acknowledgment: %v", err)
	}
	pending, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, uncertainCmd(id, "alice"))
	if err != nil || pending.Released || pending.Approval.ID == "" {
		t.Fatalf("request = %+v, %v", pending, err)
	}
	if f.markers(t, tenantA, id) != 1 {
		t.Fatal("opening the request released something")
	}
	exec := uncertainCmd(id, "alice")
	exec.ApprovalRequestID = pending.Approval.ID
	if _, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, exec); err == nil || f.markers(t, tenantA, id) != 1 {
		t.Fatalf("an unapproved request released: %v", err)
	}
	// The requester's own decision, without the single-operator mark, is no approval.
	if _, err := f.orch.RecordOperationApprovalDecision(ctx, tenantA, orchestrator.OperationApprovalDecision{
		RequestID: pending.Approval.ID, IntentDigest: pending.Approval.IntentDigest, Approver: "alice", Decision: store.ApprovalDecisionApprove,
	}); err == nil {
		if _, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, exec); err == nil || f.markers(t, tenantA, id) != 1 {
			t.Fatalf("self-approval without the single-operator mark released: %v", err)
		}
	}
	// Single-operator mode is off: the mark is refused.
	if _, err := f.orch.RecordOperationApprovalDecision(ctx, tenantA, orchestrator.OperationApprovalDecision{
		RequestID: pending.Approval.ID, IntentDigest: pending.Approval.IntentDigest, Approver: "alice", Decision: store.ApprovalDecisionApprove, SoleOperator: true,
	}); !errors.Is(err, store.ErrApprovalSoleOperatorUnavailable) {
		t.Fatalf("sole-operator mark without the mode: %v", err)
	}
	f.approve(t, pending, "bob", false)
	done, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, exec)
	if err != nil || !done.Released || done.Release.SoleOperator || len(done.Release.Markers) != 1 || done.Release.Markers[0] != token ||
		done.Release.ReleasedBy != "alice" || strings.Join(done.Release.Approvers, ",") != "bob" || done.Release.OutboxRef == id {
		t.Fatalf("release = %+v, %v", done, err)
	}
	if f.markers(t, tenantA, id) != 0 {
		t.Fatal("markers remain")
	}
	if err := offboardGate(t, f); err != nil {
		t.Fatalf("offboard gate after release: %v", err)
	}
	// Replaying with the same request returns the recorded release.
	again, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, exec)
	if err != nil || !again.Released || again.Release.ID != done.Release.ID {
		t.Fatalf("replay = %+v, %v", again, err)
	}
	// The event is the record: who, why, which markers, with a reference and no raw row.
	ev, found, err := f.log.EventByID(ctx, done.Release.ID)
	if err != nil || !found || ev.Type != projections.EventOutboxUncertainDeliveryReleased {
		t.Fatalf("event = %+v %v %v", ev, found, err)
	}
	var payload projections.OutboxUncertainDeliveryReleased
	if err := json.Unmarshal(ev.Data, &payload); err != nil || payload.OutboxRef == id || payload.Reason != "the CA was decommissioned" || payload.Destination != "connector.deploy" {
		t.Fatalf("payload = %+v %v", payload, err)
	}
	if err := f.s.BeginFullRestore(ctx, store.RestoreMarker{OperationID: uuid.NewString(), ArtifactSHA256: strings.Repeat("e", 64), EventCut: 1, DeploymentID: "uncertain-release"}); err != nil {
		t.Fatalf("restore gate after release: %v", err)
	}
	t.Cleanup(func() {
		_, _ = f.s.SystemPool().Exec(context.Background(), `DELETE FROM trstctl_recovery.restore_markers WHERE tenant_id=$1`, store.RestoreControlTenantID)
	})
	if n, err := outboxgc.New(f.s, time.Hour).Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("retention after release: n=%d err=%v", n, err)
	}
}

func TestUncertainDeliverySoleOperatorUsesTheExplicitMark(t *testing.T) {
	f := newUncertainFixture(t)
	ctx := t.Context()
	f.enableSoleOperator(t)
	id, _ := f.seedUncertain(t, tenantA, "connector.deploy", -1)
	pending, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, uncertainCmd(id, "alice"))
	if err != nil {
		t.Fatal(err)
	}
	f.approve(t, pending, "alice", true)
	exec := uncertainCmd(id, "alice")
	exec.ApprovalRequestID = pending.Approval.ID
	done, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, exec)
	if err != nil || !done.Released || !done.Release.SoleOperator {
		t.Fatalf("sole-operator release = %+v, %v", done, err)
	}
	// Another principal cannot use someone else's approved request.
	other := uncertainCmd(id, "mallory")
	other.ApprovalRequestID = pending.Approval.ID
	if _, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, other); err == nil {
		t.Fatal("a different requester executed the request")
	}
}

func TestUncertainDeliveryDriftNeedsAFreshReview(t *testing.T) {
	f := newUncertainFixture(t)
	ctx := t.Context()
	id, token := f.seedUncertain(t, tenantA, "connector.deploy", -1)
	pending, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, uncertainCmd(id, "alice"))
	if err != nil {
		t.Fatal(err)
	}
	f.approve(t, pending, "bob", false)
	// A new attempt adds a marker after the request was reviewed.
	extra := uuid.NewString()
	if err := f.s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET receiver_pending_ids=array_append(receiver_pending_ids,$2::uuid) WHERE id=$1`, id, extra)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	exec := uncertainCmd(id, "alice")
	exec.ApprovalRequestID = pending.Approval.ID
	if _, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, exec); !errors.Is(err, orchestrator.ErrUncertainDeliveryChanged) {
		t.Fatalf("drift = %v", err)
	}
	if f.markers(t, tenantA, id) != 2 {
		t.Fatal("a drifted release cleared markers")
	}
	// A fresh request names both markers.
	fresh, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, uncertainCmd(id, "alice"))
	if err != nil || fresh.Approval.ID == pending.Approval.ID || len(fresh.Row.Markers) != 2 {
		t.Fatalf("fresh = %+v, %v", fresh, err)
	}
	_ = token
}

func TestUncertainDeliveryLiveWorkIsNotReleasable(t *testing.T) {
	f := newUncertainFixture(t)
	ctx := t.Context()
	recent, _ := f.seedUncertain(t, tenantA, "connector.deploy", 0)
	if _, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, uncertainCmd(recent, "alice")); !errors.Is(err, orchestrator.ErrUncertainDeliveryLive) {
		t.Fatalf("recent marker: %v", err)
	}
	old, _ := f.seedUncertain(t, tenantA, "connector.deploy", time.Hour)
	if _, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, uncertainCmd(old, "alice")); err != nil {
		t.Fatalf("old marker: %v", err)
	}
	inflight, _ := f.seedUncertain(t, tenantA, "connector.deploy", time.Hour)
	if err := f.s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET status='processing', lease_until=now()+interval '1 minute', worker_id='w' WHERE id=$1`, inflight)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, uncertainCmd(inflight, "alice")); !errors.Is(err, orchestrator.ErrUncertainDeliveryLive) {
		t.Fatalf("leased row: %v", err)
	}
	page, err := uncertain.New(f.orch).List(ctx, tenantA, "", "", 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range page.Items {
		if item.Ref == tenantview.MaskID(tenantA, tenantview.OutboxID, recent) && (item.Releasable || item.NotReleasableBecause == "") {
			t.Fatalf("recent row listed as releasable: %+v", item)
		}
	}
}

func TestUncertainDeliveryAgentAttemptAbandonIsASeparateRecord(t *testing.T) {
	f := newUncertainFixture(t)
	ctx := t.Context()
	ob := orchestrator.NewOutbox(f.s)
	id := enqueue(t, f.s, ob, orchestrator.Entry{TenantID: tenantA, Destination: "endpoint.renew", IdempotencyKey: "job", Payload: []byte(`{}`)})
	agent := uuid.NewString()
	if err := f.s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO agents (id, tenant_id, name, status) VALUES ($1,$2,'a','active')`, agent, tenantA); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE outbox SET status='delivered', delivered_at=now(), claim_attempts=2, claimed_by_agent_id=$2, claim_expires_at=now()+interval '5 minutes' WHERE id=$1`, id, agent)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := offboardGate(t, f); !errors.Is(err, store.ErrTenantServiceBusy) {
		t.Fatalf("unresolved agent attempts: %v", err)
	}
	// The enrolled agent is within its lease: refused.
	if _, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, uncertainCmd(id, "alice")); !errors.Is(err, orchestrator.ErrUncertainDeliveryLive) {
		t.Fatalf("live agent: %v", err)
	}
	// Its lease lapses (and a verified receipt for attempt 1 exists): attempt 2 is the one abandoned.
	if err := f.s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE outbox SET claim_expires_at=now()-interval '1 minute' WHERE id=$1`, id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO agent_job_receipts (tenant_id, job_id, attempt, agent, kind, outcome, state, signer_fingerprint, statement, signature)
			VALUES ($1,$2,1,'a','endpoint.renew','executed','verified','fp','stmt','sig')`, tenantA, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	pending, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, uncertainCmd(id, "alice"))
	if err != nil || len(pending.Row.UnresolvedAttempts) != 1 || pending.Row.UnresolvedAttempts[0] != 2 {
		t.Fatalf("pending = %+v, %v", pending.Row, err)
	}
	f.approve(t, pending, "bob", false)
	exec := uncertainCmd(id, "alice")
	exec.ApprovalRequestID = pending.Approval.ID
	done, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, exec)
	if err != nil || !done.Released || len(done.Release.Attempts) != 1 || done.Release.Attempts[0] != 2 {
		t.Fatalf("abandon = %+v, %v", done, err)
	}
	if err := offboardGate(t, f); err != nil {
		t.Fatalf("gate after abandon: %v", err)
	}
	var receipts, operator int
	if err := f.s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM agent_job_receipts WHERE job_id=$1`, id).Scan(&receipts); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM agent_job_operator_releases WHERE job_id=$1`, id).Scan(&operator)
	}); err != nil || receipts != 1 || operator != 1 {
		t.Fatalf("receipts=%d operator releases=%d err=%v: an operator abandon must not forge an agent receipt", receipts, operator, err)
	}
}

func TestUncertainDeliveryReleaseRebuildsFromEvents(t *testing.T) {
	f := newUncertainFixture(t)
	ctx := t.Context()
	id, token := f.seedUncertain(t, tenantA, "connector.deploy", -1)
	pending, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, uncertainCmd(id, "alice"))
	if err != nil {
		t.Fatal(err)
	}
	f.approve(t, pending, "bob", false)
	exec := uncertainCmd(id, "alice")
	exec.ApprovalRequestID = pending.Approval.ID
	done, err := f.orch.ReleaseUncertainDelivery(ctx, tenantA, exec)
	if err != nil || !done.Released {
		t.Fatal(err)
	}
	// Lose the projected state, then replay the retained event.
	if err := f.s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET receiver_pending_ids=ARRAY[$2::uuid] WHERE id=$1`, id, token)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	ev, found, err := f.log.EventByID(ctx, done.Release.ID)
	if err != nil || !found {
		t.Fatal(err)
	}
	if err := f.s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return f.p.ApplyTx(ctx, tx, ev) }); err != nil {
		t.Fatalf("replay: %v", err)
	}
	if f.markers(t, tenantA, id) != 0 {
		t.Fatal("replay did not reproduce the cleared state")
	}
}
