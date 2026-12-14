// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/store"
)

// A48: an operator cancels a target's in-flight connector work. A queued
// command is withdrawn, a command the enrolled host agent holds is recalled so
// its lease extension, credential redemption and result are refused (a late
// signed result is retained, not applied), a command the control-plane worker
// is executing is reported and left alone, and every withdrawn or recalled
// command gets a cancelled receipt. A second cancel finds nothing.
func TestServedOperatorCancelsQueuedAndLeasedTargetWork(t *testing.T) {
	ctx := context.Background()
	h := newRoleHarness(t, []string{mtls.AgentRoleHost}, "connector.deploy")
	token := seedScopedToken(t, h.store, h.tenant, "connectors:write", "connectors:read")
	agentID := agentRowID(h.tenant, h.agent)
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "test-1.0", Status: "active"}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}

	status, body := secretsReq(t, h.servedHarness, http.MethodPost, "/api/v1/connectors/targets", token, map[string]any{
		"name": "a48-nginx", "connector": "nginx", "enabled": true,
		"config": map[string]any{
			"executor": "agent", "profile": "default", "cert_path": "/etc/nginx/a48.crt", "key_path": "/etc/nginx/a48.key",
			"required_agent_id": agentID, "required_agent_role": mtls.AgentRoleHost,
		},
	})
	if status != http.StatusCreated {
		t.Fatalf("create target = %d %s", status, body)
	}
	var target struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &target); err != nil || target.ID == "" {
		t.Fatalf("decode target: %v %s", err, body)
	}
	lane := store.ConnectorTargetLanePrefix + target.ID
	seed := func(idemKey, fingerprint string) int64 {
		t.Helper()
		payload := fmt.Sprintf(`{"connector":"nginx","target":"a48-nginx","target_id":%q,"fingerprint":%q}`, target.ID, fingerprint)
		var id int64
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx,
				`INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, effect_lane, required_agent_role, required_agent_id)
				 VALUES ($1, 'connector.deploy', $2, $3, $4, 'host', $5::uuid) RETURNING id`,
				h.tenant, []byte(payload), idemKey, lane, agentID).Scan(&id)
		}); err != nil {
			t.Fatalf("seed host deploy job: %v", err)
		}
		return id
	}
	leased := seed("a48:deploy:1", "aa11")
	queued := seed("a48:deploy:2", "bb22")
	// A host issuance rides the endpoint.renew identity lane, not the target
	// lane; the operator's cancel for the target must still withdraw it.
	var renew int64
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, effect_lane, required_agent_role, required_agent_id)
			 VALUES ($1, 'endpoint.renew', $2, 'a48:renew:1', $3, 'host', $4::uuid) RETURNING id`,
			h.tenant, []byte(`{"connector":"nginx","target":"a48-nginx","target_id":"`+target.ID+`","identity_id":"11111111-2222-4333-8444-555555555555"}`),
			"endpoint.renew:identity:11111111-2222-4333-8444-555555555555", agentID).Scan(&renew)
	}); err != nil {
		t.Fatalf("seed host renew job: %v", err)
	}
	var executing int64
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, effect_lane, required_agent_role, status, worker_id, lease_until)
			 VALUES ($1, 'connector.deploy', $2, 'a48:deploy:cp', $3, 'control_plane', 'processing', 'worker-a48', $4) RETURNING id`,
			h.tenant, []byte(`{"connector":"f5","target":"a48-nginx","target_id":"`+target.ID+`","fingerprint":"cc33"}`),
			lane, time.Now().Add(time.Hour)).Scan(&executing)
	}); err != nil {
		t.Fatalf("seed executing worker job: %v", err)
	}

	claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"connector.deploy"}, Limit: 5, LeaseSeconds: 120})
	if err != nil || len(claimed.Jobs) != 1 || agentJobRow(h.tenant, claimed.Jobs[0].JobID) != leased {
		t.Fatalf("host agent claim = %+v err=%v; want exactly the first lane job %d", claimed, err, leased)
	}
	job := claimed.Jobs[0]

	status, body = secretsReqKey(t, h.servedHarness, http.MethodPost,
		"/api/v1/connectors/targets/"+target.ID+"/cancel", token, "a48-cancel-1", map[string]any{"reason": "wrong certificate chosen"})
	if status != http.StatusOK {
		t.Fatalf("cancel = %d %s", status, body)
	}
	var cancelled struct {
		Withdrawn []int64 `json:"withdrawn_job_ids"`
		Recalled  []int64 `json:"recalled_job_ids"`
		Executing []int64 `json:"executing_job_ids"`
		Receipts  []struct {
			OutboxID int64  `json:"outbox_id"`
			Status   string `json:"status"`
			Detail   string `json:"detail"`
		} `json:"receipts"`
	}
	if err := json.Unmarshal(body, &cancelled); err != nil {
		t.Fatalf("decode cancel: %v %s", err, body)
	}
	withdrawn := map[int64]bool{}
	for _, id := range cancelled.Withdrawn {
		withdrawn[id] = true
	}
	// The response names jobs by the IDs the API shows this tenant.
	shown := func(raw int64) int64 { return shownOutboxID(h.tenant, raw) }
	if len(cancelled.Recalled) != 1 || cancelled.Recalled[0] != shown(leased) ||
		len(cancelled.Withdrawn) != 2 || !withdrawn[shown(queued)] || !withdrawn[shown(renew)] ||
		len(cancelled.Executing) != 1 || cancelled.Executing[0] != shown(executing) {
		t.Fatalf("dispositions = %s; want recalled %d, withdrawn %d and %d, executing %d", body, leased, queued, renew, executing)
	}
	if len(cancelled.Receipts) != 3 {
		t.Fatalf("receipts = %d, want one per withdrawn/recalled row: %s", len(cancelled.Receipts), body)
	}
	for _, receipt := range cancelled.Receipts {
		if receipt.Status != "cancelled" || receipt.Detail == "" {
			t.Fatalf("receipt %+v, want cancelled with a detail", receipt)
		}
	}

	// The recalled lease is dead for every agent operation that could change
	// the target or hand out material.
	if extended, err := h.client.ReportJobResult(ctx, &transport.ReportJobResultRequest{
		JobID: job.JobID, Attempt: job.Attempt, Outcome: transport.JobOutcomeExtend,
	}); err != nil || extended.Accepted {
		t.Fatalf("recalled job must refuse the lease extension: accepted=%v err=%v", extended != nil && extended.Accepted, err)
	}
	if redeemed, err := h.client.RedeemJobCredential(ctx, &transport.RedeemJobCredentialRequest{JobID: job.JobID, Attempt: job.Attempt}); err == nil && redeemed != nil && len(redeemed.Items) > 0 {
		t.Fatalf("recalled job must not redeem credential material: %+v", redeemed)
	}
	if again, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"connector.deploy"}, Limit: 5, LeaseSeconds: 60}); err != nil || len(again.Jobs) != 0 {
		t.Fatalf("cancelled lane must offer nothing: jobs=%d err=%v", len(again.Jobs), err)
	}

	// Rows: the two cancelled ones carry the closed class; the executing one is untouched.
	for _, tc := range []struct {
		id         int64
		wantStatus string
		wantError  string
	}{{leased, "cancelled", "operator_cancelled"}, {queued, "cancelled", "operator_cancelled"}, {renew, "cancelled", "operator_cancelled"}, {executing, "processing", ""}} {
		var gotStatus, gotError string
		var recalled bool
		if err := h.store.SystemPool().QueryRow(ctx,
			`SELECT status, COALESCE(last_error, ''), agent_recalled_at IS NOT NULL FROM outbox WHERE tenant_id = $1 AND id = $2`,
			h.tenant, tc.id).Scan(&gotStatus, &gotError, &recalled); err != nil {
			t.Fatal(err)
		}
		if gotStatus != tc.wantStatus || gotError != tc.wantError || recalled != (tc.wantStatus == "cancelled") {
			t.Fatalf("row %d = %s/%s recalled=%v; want %s/%s", tc.id, gotStatus, gotError, recalled, tc.wantStatus, tc.wantError)
		}
	}

	// A late signed result from the recalled agent is retained, never applied:
	// the receipt stays cancelled.
	late, err := h.client.ReportJobResult(ctx, signedJobReport(t, h.identity, job.JobID, job.Attempt, transport.JobOutcomeVerified, "late", ""))
	if err != nil || late.Accepted || !late.ReceiptRecorded {
		t.Fatalf("late result = %+v err=%v; want retained (receipt_recorded) and not accepted", late, err)
	}
	receipt, err := h.store.GetConnectorDeliveryReceiptForOutbox(ctx, h.tenant, leased)
	if err != nil || receipt.Status != "cancelled" {
		t.Fatalf("receipt after late result = %+v err=%v; want cancelled", receipt, err)
	}

	// Nothing left on the lane: a second cancel is empty and the executing row
	// is still the only one in flight.
	status, body = secretsReqKey(t, h.servedHarness, http.MethodPost,
		"/api/v1/connectors/targets/"+target.ID+"/cancel", token, "a48-cancel-2", map[string]any{"reason": "again"})
	if status != http.StatusOK {
		t.Fatalf("second cancel = %d %s", status, body)
	}
	if err := json.Unmarshal(body, &cancelled); err != nil || len(cancelled.Withdrawn) != 0 || len(cancelled.Recalled) != 0 ||
		len(cancelled.Executing) != 1 || len(cancelled.Receipts) != 0 {
		t.Fatalf("second cancel = %s; want nothing cancelled and the executing row still reported", body)
	}

	// A reason is required, and connectors:read alone cannot cancel.
	status, body = secretsReqKey(t, h.servedHarness, http.MethodPost,
		"/api/v1/connectors/targets/"+target.ID+"/cancel", token, "a48-cancel-3", map[string]any{})
	if status != http.StatusBadRequest {
		t.Fatalf("cancel without reason = %d %s, want 400", status, body)
	}
	readOnly := seedScopedToken(t, h.store, h.tenant, "connectors:read")
	status, body = secretsReqKey(t, h.servedHarness, http.MethodPost,
		"/api/v1/connectors/targets/"+target.ID+"/cancel", readOnly, "a48-cancel-4", map[string]any{"reason": "x"})
	if status != http.StatusForbidden {
		t.Fatalf("cancel with connectors:read = %d %s, want 403", status, body)
	}
}

// A removed destination must not leave its jobs running. Follow the same enrolled
// agent after removing the first target while another still needs delivery.
func TestServedDeleteTargetWithdrawsPendingWork(t *testing.T) {
	ctx := t.Context()
	h := newRoleHarness(t, []string{mtls.AgentRoleHost}, "connector.deploy")
	token := seedScopedToken(t, h.store, h.tenant, "connectors:write", "connectors:read")
	const base = "/api/v1/connectors/targets"
	agent := agentRowID(h.tenant, h.agent)
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "test-1.0", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	create := func(name string) string {
		t.Helper()
		return servedCreateID(t, h.servedHarness, token, name, base, map[string]any{
			"name": name, "connector": "nginx", "enabled": true,
			"config": map[string]any{"executor": "agent", "profile": "default", "cert_path": "/etc/nginx/" + name + ".crt", "key_path": "/etc/nginx/" + name + ".key",
				"required_agent_id": agent, "required_agent_role": mtls.AgentRoleHost},
		})
	}
	retiring, live := create("retiring"), create("remaining")
	seed := func(target, kind, key string) int64 {
		t.Helper()
		var id int64
		lane := store.ConnectorTargetLanePrefix + target
		if kind == "endpoint.renew" {
			lane = "endpoint.renew:identity:11111111-2222-4333-8444-555555555555"
		}
		payload := fmt.Sprintf(`{"connector":"nginx","target_id":%q,"identity_id":"11111111-2222-4333-8444-555555555555","fingerprint":"afe4"}`, target)
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `INSERT INTO outbox(tenant_id, destination, payload, idempotency_key, effect_lane, required_agent_role, required_agent_id)
                VALUES ($1,$2,$3,$4,$5,'host',$6::uuid) RETURNING id`, h.tenant, kind, []byte(payload), key, lane, agent).Scan(&id)
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	leased := seed(retiring, "connector.deploy", "delete-target-1")
	queued := seed(retiring, "connector.deploy", "delete-target-2")
	renewal := seed(retiring, "endpoint.renew", "delete-target-3")
	keep := seed(live, "connector.deploy", "unrelated-target")
	one := &transport.ClaimJobsRequest{Kinds: []string{"connector.deploy"}, Limit: 1, LeaseSeconds: 120}
	first, err := h.client.ClaimJobs(ctx, one)
	if err != nil || len(first.Jobs) != 1 || agentJobRow(h.tenant, first.Jobs[0].JobID) != leased {
		t.Fatalf("first claim: %v", err)
	}
	job := first.Jobs[0]
	// Hold a worker inside a connector call. A refusal must leave all work
	// and its receipts untouched, including the agent lease.
	worker := seed(retiring, "connector.deploy", "delete-processing")
	setWorker := func(status string) {
		t.Helper()
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE outbox SET status=$3, required_agent_role='control_plane', required_agent_id=NULL,
                 worker_id=CASE WHEN $3='processing' THEN 'fixture' END,
                 lease_until=CASE WHEN $3='processing' THEN now()+interval '1 hour' END
                 WHERE tenant_id=$1 AND id=$2`, h.tenant, worker, status)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	setWorker("processing")
	code, _ := secretsReqKey(t, h.servedHarness, http.MethodDelete, base+"/"+retiring, token, "delete-busy", nil)
	if code != http.StatusConflict {
		t.Fatalf("deleting during an active call returned %d", code)
	}
	if _, err := h.store.GetDeploymentTarget(ctx, h.tenant, retiring); err != nil {
		t.Fatal("busy target lost its record")
	}
	if _, err := h.store.GetConnectorDeliveryReceiptForOutbox(ctx, h.tenant, queued); !store.IsNotFound(err) {
		t.Fatalf("busy delete wrote a receipt: %v", err)
	}
	if ext, err := h.client.ReportJobResult(ctx, &transport.ReportJobResultRequest{JobID: job.JobID, Attempt: job.Attempt, Outcome: transport.JobOutcomeExtend}); err != nil || !ext.Accepted {
		t.Fatalf("busy delete disturbed lease: %v", err)
	}
	setWorker("pending")
	for range 2 {
		code, _ := secretsReqKey(t, h.servedHarness, http.MethodDelete, base+"/"+retiring, token, "delete-retiring", nil)
		if code != http.StatusNoContent {
			t.Fatalf("deleting target returned %d", code)
		}
	}
	if _, err := h.store.GetDeploymentTarget(ctx, h.tenant, retiring); !store.IsNotFound(err) {
		t.Fatalf("target remained after deletion: %v", err)
	}
	for _, id := range []int64{leased, queued, renewal, worker} {
		var status string
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT status FROM outbox WHERE tenant_id=$1 AND id=$2`, h.tenant, id).Scan(&status)
		}); err != nil {
			t.Fatal(err)
		}
		if status != "cancelled" {
			t.Errorf("after delete, work still %s", status)
		}
		receipt, err := h.store.GetConnectorDeliveryReceiptForOutbox(ctx, h.tenant, id)
		if err != nil || receipt.Status != "cancelled" || receipt.Detail == "" {
			t.Errorf("missing cancellation receipt, status=%s err=%v", receipt.Status, err)
		}
	}
	if extended, err := h.client.ReportJobResult(ctx, &transport.ReportJobResultRequest{JobID: job.JobID, Attempt: job.Attempt, Outcome: transport.JobOutcomeExtend}); err != nil || extended.Accepted {
		t.Errorf("obsolete lease extended or handler failed: %v", err)
	}
	next, err := h.client.ClaimJobs(ctx, one)
	if err != nil || len(next.Jobs) != 1 || agentJobRow(h.tenant, next.Jobs[0].JobID) != keep {
		t.Fatalf("remaining destination did not progress: %v", err)
	}
	// Removing a target must not silently drop pending containment or purge work.
	for _, destination := range []string{"endpoint.contain", "endpoint.purge", "connector.takedown"} {
		target := create("protected-" + destination)
		protected := seed(target, destination, "remove-protected-"+destination)
		code, _ := secretsReqKey(t, h.servedHarness, http.MethodDelete, base+"/"+target, token, "pending-"+destination, nil)
		if code != http.StatusConflict {
			t.Fatalf("delete during %s returned %d", destination, code)
		}
		if _, err := h.store.GetDeploymentTarget(ctx, h.tenant, target); err != nil {
			t.Fatalf("lost target needed by %s: %v", destination, err)
		}
		var status string
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT status FROM outbox WHERE tenant_id=$1 AND id=$2`, h.tenant, protected).Scan(&status)
		}); err != nil || status != "pending" {
			t.Fatalf("%s work changed after refusal: %s %v", destination, status, err)
		}
		if _, err := h.store.GetConnectorDeliveryReceiptForOutbox(ctx, h.tenant, protected); !store.IsNotFound(err) {
			t.Fatalf("unexpected result for %s: %v", destination, err)
		}
	}
	// An upgrade may encounter a target removed before automatic cancellation.
	old := create("previously-deleted")
	orphan := seed(old, "connector.deploy", "left-by-earlier-version")
	if err := h.store.DeleteDeploymentTarget(ctx, h.tenant, old); err != nil {
		t.Fatal(err)
	}
	cancel := func(id, tok, key string, want int) {
		t.Helper()
		code, _ := secretsReqKey(t, h.servedHarness, http.MethodPost, base+"/"+id+"/cancel", tok, key, map[string]any{"reason": "clean up obsolete work"})
		if code != want {
			t.Fatalf("cancel %s returned HTTP %d, want %d", key, code, want)
		}
	}
	cancel(old, seedScopedToken(t, h.store, h.tenant, "connectors:read"), "old-readonly", http.StatusForbidden)
	cancel("00000000-0000-4000-9000-000000000000", token, "unknown", http.StatusNotFound)
	cancel(old, token, "retired", http.StatusOK)
	cancel(old, token, "retired-again", http.StatusOK)
	receipt, err := h.store.GetConnectorDeliveryReceiptForOutbox(ctx, h.tenant, orphan)
	if err != nil || receipt.Status != "cancelled" || receipt.Target != "previously-deleted" {
		t.Fatalf("retired destination cancellation receipt err=%v status=%q", err, receipt.Status)
	}
	if _, err := h.store.GetDeploymentTarget(ctx, h.tenant, old); !store.IsNotFound(err) {
		t.Fatal("cancelling an orphan recreated a target")
	}
	idle, err := h.client.ClaimJobs(ctx, one)
	if err != nil || len(idle.Jobs) != 0 {
		t.Fatalf("residual work still claimable: %v", err)
	}
}

// Pause a producer just after it reads the target. Its copy remains in
// memory while an operator deletes the record. Resuming must not recreate work.
func TestServedDeletedTargetRefusesPreparedWork(t *testing.T) {
	ctx := t.Context()
	reg := connector.NewRegistry()
	if err := reg.RegisterFactory("nginx", func(context.Context, connector.DeployPayload) (connector.Connector, connector.Ops, func(), error) {
		return nil, nil, func() {}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.DeclareTargetVantage("nginx", connector.VantageHostAgent); err != nil {
		t.Fatal(err)
	}
	kinds := []string{"connector.test", "connector.deploy", "endpoint.renew"}
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, kinds, func(d *Deps) { d.ConnectorRegistry = reg })
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "test-1.0", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	tok := seedScopedToken(t, h.store, h.tenant, "connectors:read", "connectors:write")
	const base = "/api/v1/connectors/targets"
	id := servedCreateID(t, h.servedHarness, tok, "prepare-delete", base, map[string]any{
		"name": "retiring-host", "connector": "nginx", "enabled": true,
		"config": map[string]any{"executor": "agent", "cert_path": "/etc/nginx/app.crt", "key_path": "/etc/nginx/app.key",
			"required_agent_id": agentRowID(h.tenant, h.agent), "required_agent_role": mtls.AgentRoleHost},
	})
	target, err := h.store.GetDeploymentTarget(ctx, h.tenant, id)
	if err != nil || target.RevisionID == "" {
		t.Fatalf("missing registered target: %v", err)
	}
	preview := h.srv.connectorTestEnqueuer(map[string]bool{"connector.test": true})
	before, err := preview(ctx, h.tenant, target, "queued-before-delete")
	if err != nil || before == nil {
		t.Fatalf("preview not queued: %v", err)
	}
	status, _ := secretsReqKey(t, h.servedHarness, http.MethodDelete, base+"/"+id, tok, "delete-during-prepare", nil)
	if status != http.StatusNoContent {
		t.Fatalf("delete returned HTTP %d", status)
	}
	if _, err := preview(ctx, h.tenant, target, "stale-preview"); !store.IsNotFound(err) {
		t.Errorf("preview after deletion returned %v, want target not found", err)
	}
	d := &issuanceDispatcher{store: h.store, outbox: h.srv.outbox, connectorRegistry: reg}
	ident := store.Identity{ID: "44444444-4444-4444-8444-44444444a079", Name: "absent.example.test"}
	if err := d.enqueueHostRenewal(ctx, h.tenant, ident, target, ident.Name, []string{ident.Name}, nil, nil, nil, "", "", false, nil, "stale-renewal"); !store.IsNotFound(err) {
		t.Errorf("host renewal after deletion returned %v, want target not found", err)
	}
	payload, err := json.Marshal(connector.DeployPayload{Connector: target.Type, TargetID: target.ID, TargetRevision: target.RevisionID, TargetConfig: target.Config, IdentityID: ident.ID, Fingerprint: "test-preview"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.enqueueCredentialDeploy(ctx, h.tenant, ident.ID, "test-preview", payload); !store.IsNotFound(err) {
		t.Errorf("deployment after deletion returned %v, want target not found", err)
	}
	jobs, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: kinds, Limit: 10, LeaseSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs.Jobs) != 0 {
		t.Errorf("agent received %d obsolete jobs", len(jobs.Jobs))
	}
	var cancelled, pending int
	var previewJob int64
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FILTER(WHERE status='cancelled'),count(*) FILTER(WHERE status IN ('pending','processing')),
            coalesce(max(id) FILTER(WHERE destination='connector.test' AND status='cancelled'),0)
       FROM outbox WHERE tenant_id=$1 AND destination=ANY($2) AND convert_from(payload,'UTF8')::jsonb->>'target_id'=$3`, h.tenant, kinds, id).Scan(&cancelled, &pending, &previewJob)
	}); err != nil {
		t.Fatal(err)
	}
	if pending != 0 || cancelled != 1 {
		t.Fatalf("after deletion cancelled=%d pending=%d, want 1 and 0", cancelled, pending)
	}
	receipt, err := h.store.GetConnectorDeliveryReceiptForOutbox(ctx, h.tenant, previewJob)
	if err != nil || receipt.Status != "cancelled" || receipt.IdempotencyKey != before.IdempotencyKey || receipt.Target != target.Name {
		t.Fatalf("cancellation of original preview lost its target or request: status=%s err=%v", receipt.Status, err)
	}
}
