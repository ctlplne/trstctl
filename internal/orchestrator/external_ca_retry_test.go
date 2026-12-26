// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A certificate for a key that a host holds is ordered by the host's renewal
// command, so asking again after a refused certificate puts that command back,
// for one attempt, and a replay grants nothing more.
func TestExternalCARetryPutsBackTheHostKeyCommand(t *testing.T) {
	ctx := t.Context()
	st, log := newStore(t), openLog(t)
	orch := orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st))
	owner, err := orch.CreateOwner(ctx, tenantA, "workload", "host key owner", "")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := orch.CreateIdentity(ctx, tenantA, store.Identity{Kind: store.KindX509Certificate, Name: "host.example.test", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := orch.TransitionWithIdempotency(ctx, tenantA, identity.ID, orchestrator.StateIssued, "first certificate", "host-first"); err != nil {
		t.Fatal(err)
	}
	// The host's command as it is left once it failed.
	tag, err := st.SystemPool().Exec(ctx, `UPDATE outbox SET destination = 'endpoint.renew', idempotency_key = 'host-issue:issue:' || idempotency_key,
		status = 'failed', attempts = 3 WHERE tenant_id = $1 AND destination = 'ca.issue'`, tenantA)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("prepare the failed host command: %d %v", tag.RowsAffected(), err)
	}
	allowed := projections.ExternalCARetryAllowed{IdentityID: identity.ID, OperationKey: "order-1", Reason: "the rule is corrected"}
	for range 2 {
		if err := orch.RecordExternalCARetryAllowed(ctx, tenantA, "retry-1", allowed); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := orchestrator.NewOutbox(st).Pending(ctx, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	var limit int
	if err := st.SystemPool().QueryRow(ctx, `SELECT retry_attempt_limit FROM outbox WHERE tenant_id = $1 AND destination = 'endpoint.renew' AND status = 'pending'`,
		tenantA).Scan(&limit); err != nil || limit != 4 {
		payload, _ := json.Marshal(rows)
		t.Fatalf("the host command was not put back for one attempt: %d %v %s", limit, err, payload)
	}
}
