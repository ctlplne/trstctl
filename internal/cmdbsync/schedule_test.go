// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
)

// Recreate the exact v1 saved, previewed and enabled records a previous
// binary left behind, without an independent approval. The service must not
// mistake a prior enabled bit for a license-independent decision.
func TestUnreviewedLegacyWorkStaysDormant(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	id := uuid.NewString()
	w.certificate("legacy.example.test", nil)
	i, err := w.s.Save(w.ctx, w.tenant, id, SaveRequest{Settings: w.settings(sn, "legacy"), Credential: Credential("stand-in-pass")}, true, true)
	w.must(err)
	_, err = w.s.Preview(w.ctx, w.tenant, id)
	w.must(err)
	w.must(record(w.ctx, w.st, w.log, w.tenant, EventInstanceEnabled, InstanceRef{InstanceID: id, Digest: i.Settings.digest()}))
	check := func() {
		t.Helper()
		w.must(w.s.ScheduleDue(w.ctx))
		held := w.instance(id)
		if held.State != StateOff || held.Previewed || !strings.Contains(held.LastError, "independent approval") {
			t.Error("the scheduler must leave a durable stop and explain how to obtain a new review")
		}
		if len(pendingCMDBPasses(w)) != 0 {
			t.Error("queued a dormant legacy pass")
		}
		w.must(w.s.Pass(w.ctx, w.tenant, id))
		if sn.written() != 0 {
			t.Fatal("a stale approved bit wrote to ServiceNow")
		}
	}
	check()
	p := projections.New(w.st, projections.WithCanonicalEventSource(w.log), projections.WithEventProjection(NewProjection(w.st)))
	w.must(p.Rebuild(w.ctx, w.log))
	w.restart()
	check()
}

// A package-level delivery trial also needs real approval events. Exercise
// the same decision and consumption path used by the API.
func (w *world) approveWrites(id string) {
	w.t.Helper()
	w.approveStatement(id, false)
}

func (w *world) approveStatement(id string, historical bool) {
	w.t.Helper()
	instance, lines, err := w.s.ReadyToEnable(w.ctx, w.tenant, id)
	w.must(err)
	if historical {
		// The older consent described the destination but never covered automatic writes across editions.
		if !strings.Contains(lines[0], "automatic reconciliation") {
			w.t.Fatal("wrong historical statement fixture")
		}
		lines = lines[1:]
	}
	actor, _ := events.ActorFromContext(w.ctx)
	raw, err := json.Marshal(lines)
	w.must(err)
	digest := "statement_sha256:" + crypto.SHA256Hex(raw)
	from := "new"
	if instance.DisabledAt != nil {
		from = instance.DisabledAt.UTC().Format("2006-01-02T15:04:05.000000Z")
	}
	r, err := w.orch.EnsureOperationApprovalRequest(w.ctx, w.tenant, orchestrator.OperationApprovalIntent{
		ResourceKind: "cmdb_sync_instance", ResourceID: id, ResourceName: instance.Settings.Name,
		Action: "enable", Requester: actor.Subject, FromState: from, ToState: digest, TargetVersion: 1,
		Reason: "Check the scoped test instance", EvidenceRefs: []string{digest}, Facts: lines, RequiredApprovals: 1,
	})
	w.must(err)
	const reviewer = "reviewer@example.test"
	_, err = w.orch.RecordOperationApprovalDecision(events.ContextWithActor(w.ctx, events.Actor{Subject: reviewer}), w.tenant,
		orchestrator.OperationApprovalDecision{RequestID: r.ID, IntentDigest: r.IntentDigest, Approver: reviewer, Reason: "Checked preview"})
	w.must(err)
	w.must(w.orch.RecordGovernanceChange(w.ctx, w.tenant, projections.GovernanceChangeAuthorized{
		Change: "cmdb_sync.enable", ResourceID: id, Statement: lines, RequestID: r.ID, IntentDigest: r.IntentDigest,
		CommandDigest: crypto.SHA256Hex([]byte(r.ID)), Reason: r.Reason}))
}

// Even the old paid two-person decision did not authorize writing after the
// deployment became ineligible. Upgrading must never infer that consent.
func TestOldPaidApprovalCannotRestartAStoppedOrExpiredExport(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	w.certificate("old-grant.example.test", nil)
	id := uuid.NewString()
	saved, err := w.s.Save(w.ctx, w.tenant, id, SaveRequest{Settings: w.settings(sn, "previous"), Credential: Credential("stand-in-pass")}, true, true)
	w.must(err)
	_, err = w.s.Preview(w.ctx, w.tenant, id)
	w.must(err)
	w.approveStatement(id, true)
	w.must(record(w.ctx, w.st, w.log, w.tenant, EventInstanceEnabled, InstanceRef{InstanceID: id, Digest: saved.Settings.digest()}))
	if _, err := w.s.SyncNow(w.ctx, w.tenant, id); err == nil {
		t.Error("sync now must explain the expired scope")
	}
	w.run()
	if sn.written() != 0 || w.instance(id).State != StateOff {
		t.Fatal("old decision still active")
	}
	if _, _, err := w.s.ReadyToEnable(w.ctx, w.tenant, id); err == nil {
		t.Fatal("old preview was reusable")
	}
	_, err = w.s.Preview(w.ctx, w.tenant, id)
	w.must(err)
	if _, err = w.s.Enable(w.ctx, w.tenant, id); err == nil {
		t.Fatal("old decision survived a new preview")
	}
	w.approveWrites(id)
	_, err = w.s.Enable(w.ctx, w.tenant, id)
	w.must(err)
	w.run()
	if sn.written() != 1 {
		t.Fatal("fresh approval did not enable exactly one write")
	}
}

func TestStaleQueueCannotBorrowLaterApproval(t *testing.T) {
	w := newWorld(t)
	sn := startStandIn(t, "127.0.0.1:0")
	w.certificate("old-queue.example.test", nil)
	i := w.configure(sn, w.settings(sn, "one"))
	w.must(w.s.ScheduleDue(w.ctx))
	if len(pendingCMDBPasses(w)) != 1 {
		t.Fatal("missing original pass")
	}
	_, err := w.s.Disable(w.ctx, w.tenant, i.ID)
	w.must(err)
	_, err = w.s.Preview(w.ctx, w.tenant, i.ID)
	w.must(err)
	w.approveWrites(i.ID)
	_, err = w.s.Enable(w.ctx, w.tenant, i.ID)
	w.must(err)
	var delivered int
	_, err = w.s.Outbox.Dispatch(w.ctx, orchestrator.HandlerFunc(func(ctx context.Context, m orchestrator.Message) error {
		ok, err := w.runner.DeliverLicensed(ctx, m)
		if ok {
			delivered++
		}
		return err
	}))
	w.must(err)
	if delivered != 1 || sn.written() != 0 {
		t.Fatal("a queued pass from before a stop reused the new authorization")
	}
	legacy, err := json.Marshal(map[string]string{"instance_id": i.ID})
	w.must(err)
	ok, err := w.runner.DeliverLicensed(w.ctx, orchestrator.Message{Destination: Destination, TenantID: w.tenant, Payload: legacy})
	w.must(err)
	if !ok || sn.written() != 0 {
		t.Fatal("an unbound legacy pass used the new approval")
	}
	w.restart()
	w.run()
	if sn.written() != 1 {
		t.Fatal("fresh pass after restart did not write exactly once")
	}
	_, err = w.s.Disable(w.ctx, w.tenant, i.ID)
	w.must(err)
	_, err = w.s.Preview(w.ctx, w.tenant, i.ID)
	w.must(err)
	// A rollback binary with the same requester, settings and preview could
	// append an enable record without a new independent vote.
	w.must(record(w.ctx, w.st, w.log, w.tenant, EventInstanceEnabled, InstanceRef{InstanceID: i.ID, Digest: i.Settings.digest()}))
	w.certificate("downgrade.example.test", nil)
	w.run()
	if sn.written() != 1 || w.instance(i.ID).State != StateOff {
		t.Fatal("a later legacy activation borrowed an already spent decision")
	}
}
