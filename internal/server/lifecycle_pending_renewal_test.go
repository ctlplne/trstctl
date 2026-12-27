// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A real Caddy CA outage left an endpoint.renew retry queued. The next sweep
// created a second rotation; both installed new leaves seconds apart on recovery.
func TestLifecycleSchedulerDoesNotOverlapHostRenewalRetry(t *testing.T) {
	ctx := t.Context()
	h := newIssuanceDispatcherHarness(t)
	owner, err := h.orch.CreateOwnerRecord(ctx, store.Owner{
		TenantID: h.tenant, Kind: store.OwnerTeam, Name: "Caddy recovery owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	target := agentExecutedTarget(t)
	target.TenantID = h.tenant
	hostID := seedDestinationHost(t, h.store, h.tenant)
	legacy := target
	legacy.Config = json.RawMessage(`{"cert_path":"/etc/nginx/tls.crt"}`)
	if err := h.store.UpsertDeploymentTarget(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	attrs, err := json.Marshal(map[string]string{"deployment_target_id": target.ID, "connector": target.Type, "target": target.Name})
	if err != nil {
		t.Fatal(err)
	}
	ident, err := h.orch.CreateIdentity(ctx, h.tenant, store.Identity{
		Kind: store.KindX509Certificate, Name: "retry.example.test", OwnerID: owner.ID, Attributes: attrs,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.orch.Transition(ctx, h.tenant, ident.ID, orchestrator.StateIssued, "initial issue"); err != nil {
		t.Fatal(err)
	}
	dispatchOutbox(t, h, 1)
	cert := dispatcherCertificates(t, h)[0]
	reportFirstDelivery(t, h, ident.ID)
	if current, err := h.store.GetIdentity(ctx, h.tenant, ident.ID); err != nil || current.Status != string(orchestrator.StateDeployed) {
		t.Fatalf("initial issuance did not reach deployed: status=%s err=%v", current.Status, err)
	}
	dispatchOutbox(t, h, 1)
	if err := h.store.UpsertDeploymentTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	srv := &Server{store: h.store, orch: h.orch, lifecycleRenewBefore: 24 * time.Hour}
	host, err := h.store.GetAgent(ctx, h.tenant, hostID)
	if err != nil {
		t.Fatal(err)
	}
	due := cert.NotAfter.Add(-12 * time.Hour)
	if n, err := srv.runLifecycleOnceAt(ctx, due); err != nil || n != 1 {
		t.Fatalf("first renewal queued=%d error=%v", n, err)
	}
	dispatchOutbox(t, h, 1)
	// Bind failure to the real held attempt, as the signed report receiver does.
	jobs, err := h.store.ClaimAgentJobs(ctx, h.tenant, hostID, []string{"endpoint.renew"}, []string{"host"}, 1, time.Minute, time.Now().UTC())
	if err != nil || len(jobs) != 1 {
		t.Fatalf("claim assigned renewal: jobs=%d err=%v", len(jobs), err)
	}
	job := jobs[0]
	if err := srv.completeHostRenewal(ctx, h.tenant, job.Payload, transport.JobOutcomeFailed, &store.RenewalAttempt{JobID: job.ID, Attempt: job.ClaimAttempts}); err != nil {
		t.Fatal(err)
	}
	if current, err := h.store.GetIdentity(ctx, h.tenant, ident.ID); err != nil || current.Status != string(orchestrator.StateRenewalFailed) {
		t.Fatalf("held failure did not reach renewal_failed: status=%s err=%v", current.Status, err)
	}
	for _, status := range []string{"pending", "processing"} {
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE outbox SET status=$2 WHERE tenant_id=$1 AND destination='endpoint.renew'`, h.tenant, status)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if n, err := srv.runLifecycleOnceAt(ctx, due.Add(time.Minute)); err != nil || n != 0 {
			t.Fatalf("%s retry overlapped: queued=%d error=%v", status, n, err)
		}
		plan, err := srv.LifecycleAutomationPlan(ctx, h.tenant, due)
		if err != nil || len(plan.Items) != 1 || plan.Items[0].IdentityID != ident.ID ||
			plan.Items[0].Due || plan.Items[0].RenewalSource != "in_flight" || len(plan.Items[0].Blockers) == 0 {
			t.Fatalf("%s retry is not explained as in-flight work: %+v error=%v", status, plan, err)
		}
		// The page names the agent that the renewal waits for, once it stops answering.
		silent := due.Add(-10 * time.Minute)
		for _, agent := range []struct {
			heard time.Time
			want  string
		}{
			{due, "still queued or running"},
			{silent, "waits for agent " + host.Name + ", which has not answered since " + silent.UTC().Format("January 2, 2006, 15:04 UTC")},
		} {
			if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE agents SET last_seen_at=$2 WHERE tenant_id=$1 AND id=$3`, h.tenant, agent.heard, hostID)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			item, err := srv.LifecycleAutomationItem(ctx, h.tenant, ident.ID, due)
			if err != nil || item == nil || len(item.Blockers) != 1 || !strings.Contains(item.Blockers[0], agent.want) {
				t.Fatalf("%s retry, agent last heard at %s: %+v error=%v; want %q", status, agent.heard, item, err, agent.want)
			}
		}
		// Other lifecycle work (for example expiry notification) may remain
		// pending. The host job must contribute to its actual status bucket.
		if (status == "pending" && plan.Summary.OutboxPending < 1) || (status == "processing" && plan.Summary.OutboxProcessing != 1) {
			t.Fatalf("%s host retry is absent from queue counts: %+v", status, plan.Summary)
		}
		if err := h.orch.Transition(ctx, h.tenant, ident.ID, orchestrator.StateRenewing, "manual retry"); !errors.Is(err, orchestrator.ErrRenewalWorkPending) {
			t.Fatalf("manual renewal guard for %s retry: %v", status, err)
		}
	}
	// Exhausting a job releases the guard. A recorded failure must remain
	// recoverable through a new scheduled attempt once no earlier job can run.
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET status='failed' WHERE tenant_id=$1 AND destination='endpoint.renew'`, h.tenant)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := srv.runLifecycleOnceAt(ctx, due.Add(2*time.Minute)); err != nil || n != 1 {
		t.Fatalf("terminal failure prevented a fresh attempt: queued=%d error=%v", n, err)
	}
}
