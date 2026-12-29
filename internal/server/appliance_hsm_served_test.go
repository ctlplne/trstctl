// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"github.com/jackc/pgx/v5"
	"net/http"
	"strings"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/f5"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// Without the licensed code a destination whose keys are made in the HSM is
// refused when it is saved, and one that already says so, as after the license
// was taken out, renews nothing, sends no software key and changes nothing.
func TestServedCoreRefusesADestinationWithKeysInTheHSM(t *testing.T) {
	f := newF5Lab(t, nil, f5Active)
	hsm := f.config(map[string]any{"key_storage": "onboard_hsm"})
	refusal := f.call(http.MethodPut, "/api/v1/connectors/targets/"+f.target,
		map[string]any{"name": "edge-vip", "connector": "f5", "enabled": true, "config": hsm}, http.StatusForbidden, nil)
	if !strings.Contains(refusal, "need an Enterprise license") {
		t.Fatalf("save = %s", refusal)
	}
	for _, path := range []string{"/api/v1/appliance-hsm/keys", "/api/v1/appliance-hsm/support"} {
		f.call(http.MethodGet, path, nil, http.StatusForbidden, nil)
	}

	target, err := f.h.store.GetDeploymentTarget(t.Context(), f.h.tenant, f.target)
	if err != nil {
		t.Fatal(err)
	}
	target.Config = []byte(strings.TrimSuffix(string(target.Config), "}") + `,"key_storage":"onboard_hsm"}`)
	operator := events.ContextWithActor(t.Context(), events.Actor{Subject: "alex"})
	if _, err := f.h.srv.orch.UpsertDeploymentTarget(operator, f.h.tenant, store.DeploymentTarget{ID: target.ID, Name: target.Name,
		Type: target.Type, Config: target.Config, Enabled: true, EnabledSet: true}); err != nil {
		t.Fatal(err)
	}
	device := f.devices[f5Active]
	before, changes, certificates := f.bound(f5Active), len(device.Changes()), f.certificates()

	identity := f.call(http.MethodGet, "/api/v1/identities/"+f.id, nil, http.StatusOK, nil)
	if !strings.Contains(identity, "Keys in an appliance's HSM") {
		t.Fatalf("identity does not say why its renewal is held: %s", identity)
	}
	if _, err := f.h.srv.runLifecycleOnceAt(t.Context(), time.Now().Add(29*24*time.Hour+12*time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.work()
	f.transition("renewing")
	f.work()
	f.call(http.MethodPost, "/api/v1/connectors/targets/"+f.target+"/test", nil, http.StatusAccepted, nil)
	f.work()
	deliveries := f.call(http.MethodGet, "/api/v1/connectors/deliveries?limit=100", nil, http.StatusOK, nil)
	if !strings.Contains(deliveries, "dry_run_blocked") || !strings.Contains(deliveries, "Enterprise") {
		t.Fatalf("the test of the destination does not refuse: %s", deliveries)
	}
	if after := f.bound(f5Active); after != before || len(device.Changes()) != changes {
		t.Fatalf("the device changed: %+v to %+v, %v", before, after, device.Changes()[changes:])
	}
	if got := f.certificates(); got != certificates {
		t.Fatalf("%d certificates were ordered for a renewal that may not run", got-certificates)
	}
}

// A rollback to a key that the BIG-IP made names that key object for the relay.
// The request is recorded without it, and it is queued and carried out.
func TestServedF5RollbackToAKeyMadeOnTheDevice(t *testing.T) {
	f := newF5Lab(t, map[string]any{"key_generation": "appliance"}, f5Active)
	first := f.bound(f5Active)
	f.transition("renewing")
	f.work()
	if f.bound(f5Active).Key == first.Key {
		t.Fatalf("the renewal did not arrive: %+v", f.bound(f5Active))
	}
	f.call(http.MethodPost, "/api/v1/connectors/targets/"+f.target+"/rollback",
		map[string]any{"identity_id": f.id, "reason": "the new certificate broke a client"}, http.StatusOK, nil)
	f.work()
	if got := f.bound(f5Active); got.Key != first.Key || got.Cert != first.Cert {
		t.Fatalf("the rollback did not bind the earlier key: %+v, want %+v", got, first)
	}
}

// removingHSM stands for the code for keys in an HSM, for the parts of the
// control plane that only carry its jobs.
type removingHSM struct {
	relay.ApplianceHSM
	removed *[]connector.HSMObjects
}

func (h removingHSM) Remove(_ context.Context, _ connector.Ops, _ []*f5.Connector, plan connector.HSMPlan, _ *connector.HSMReport) error {
	*h.removed = append(*h.removed, plan.Remove...)
	return nil
}

type removalPlanner struct{}

func (removalPlanner) JobPlan(context.Context, string, connector.HSMResult, []byte) (*connector.HSMPlan, error) {
	return &connector.HSMPlan{Remove: []connector.HSMObjects{{Key: "trstctl-abcdefgh-j1.key"}}}, nil
}

func (removalPlanner) Reported(context.Context, string, connector.HSMResult) error { return nil }

// The report of a removal job is accepted and closes the job: a report that the
// control plane cannot take in would stop the relay from claiming any work.
func TestServedApplianceHSMRemovalJobIsAccepted(t *testing.T) {
	var removed []connector.HSMObjects
	relay.AttachApplianceHSM(removingHSM{removed: &removed})
	defer relay.AttachApplianceHSM(nil)
	f := newF5Lab(t, nil, f5Active)
	target, err := f.h.store.GetDeploymentTarget(t.Context(), f.h.tenant, f.target)
	if err != nil {
		t.Fatal(err)
	}
	svc, ok := f.h.srv.agentServiceForTest()
	if !ok {
		t.Fatal("no agent service")
	}
	svc.applianceHSM = removalPlanner{}
	config := []byte(strings.TrimSuffix(string(target.Config), "}") + `,"key_storage":"onboard_hsm"}`)
	operator := events.ContextWithActor(t.Context(), events.Actor{Subject: "alex"})
	if target, err = f.h.srv.orch.UpsertDeploymentTarget(operator, f.h.tenant, store.DeploymentTarget{ID: target.ID, Name: target.Name,
		Type: target.Type, Config: config, Enabled: true, EnabledSet: true}); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{"connector": "f5", "target": target.Name, "target_id": target.ID,
		"target_revision": target.RevisionID, "target_config": json.RawMessage(target.Config), "credential_refs": []string{"secret://connectors/f5"},
		"needs_appliance_hsm": true})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.h.store.WithTenant(t.Context(), f.h.tenant, func(tx pgx.Tx) error {
		_, err := f.h.srv.outbox.EnqueueIfAbsent(t.Context(), tx, orchestrator.Entry{TenantID: f.h.tenant,
			Destination: connector.ApplianceHSMRemoveKind, IdempotencyKey: "hsm-remove:test", Payload: payload,
			RequiredAgentRole: mtls.AgentRoleNetwork, RequiredAgentID: agentRowID(f.h.tenant, f.h.agent)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.work()
	var status string
	if err := f.h.store.SystemPool().QueryRow(t.Context(), `SELECT status FROM outbox WHERE tenant_id = $1 AND idempotency_key = 'hsm-remove:test'`,
		f.h.tenant).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || status == "pending" {
		t.Fatalf("removed %v, job %s", removed, status)
	}
}

// recordingHSM keeps what the control plane hands on to the record of the keys.
type recordingHSM struct{ told []connector.HSMResult }

func (*recordingHSM) JobPlan(context.Context, string, connector.HSMResult, []byte) (*connector.HSMPlan, error) {
	return &connector.HSMPlan{}, nil
}

func (r *recordingHSM) Reported(_ context.Context, _ string, result connector.HSMResult) error {
	r.told = append(r.told, result)
	return nil
}

// Only the agent that holds a job, or that held the attempt it speaks of, says
// what became of the keys in an HSM. Whatever blocks a report carries, one from
// another agent reaches no record.
func TestServedOnlyTheAgentOfAJobWritesTheRecordOfKeysInAnHSM(t *testing.T) {
	f := newF5Lab(t, nil, f5Active)
	target, err := f.h.store.GetDeploymentTarget(t.Context(), f.h.tenant, f.target)
	if err != nil {
		t.Fatal(err)
	}
	config := []byte(strings.TrimSuffix(string(target.Config), "}") + `,"key_storage":"onboard_hsm"}`)
	operator := events.ContextWithActor(t.Context(), events.Actor{Subject: "alex"})
	if target, err = f.h.srv.orch.UpsertDeploymentTarget(operator, f.h.tenant, store.DeploymentTarget{ID: target.ID, Name: target.Name,
		Type: target.Type, Config: config, Enabled: true, EnabledSet: true}); err != nil {
		t.Fatal(err)
	}
	svc, ok := f.h.srv.agentServiceForTest()
	if !ok {
		t.Fatal("no agent service")
	}
	record := &recordingHSM{}
	svc.applianceHSM = record
	payload, err := json.Marshal(map[string]any{"connector": "f5", "target": target.Name, "target_id": target.ID,
		"target_revision": target.RevisionID, "target_config": json.RawMessage(target.Config), "needs_appliance_hsm": true})
	if err != nil {
		t.Fatal(err)
	}
	queue := func(key string) int64 {
		t.Helper()
		if err := f.h.store.WithTenant(t.Context(), f.h.tenant, func(tx pgx.Tx) error {
			_, err := f.h.srv.outbox.EnqueueIfAbsent(t.Context(), tx, orchestrator.Entry{TenantID: f.h.tenant,
				Destination: connector.ApplianceHSMRemoveKind, IdempotencyKey: key, Payload: payload,
				RequiredAgentRole: mtls.AgentRoleNetwork, RequiredAgentID: agentRowID(f.h.tenant, f.h.agent)})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		claimed, err := f.h.client.ClaimJobs(t.Context(), &transport.ClaimJobsRequest{Kinds: []string{connector.ApplianceHSMRemoveKind},
			Limit: 1, LeaseSeconds: 60})
		if err != nil || len(claimed.Jobs) != 1 {
			t.Fatalf("claim = %+v, %v", claimed, err)
		}
		return claimed.Jobs[0].JobID
	}
	one := connector.HSMObjects{Key: "trstctl-abcdefgh-j1.key", Cert: "payroll-wildcard.crt", Chain: "company-issuing-ca.crt", Storage: "fips"}
	detail := connector.AppendHSMReport("nothing", &connector.HSMReport{Unit: "bigip-a", Made: &one, Previous: &one, Bound: true,
		Restored: &one, Removed: []connector.HSMObjects{one}, Remained: []connector.HSMObjects{one}, Kept: []connector.HSMObjects{one},
		Commands: []string{"bigip-a: anything"}, Refusal: "anything"})

	job := queue("hsm-remove:held")
	web := enrollAgentWithRoles(t, f.h.servedHarness, "web-7", f.h.serverName, []string{mtls.AgentRoleHost})
	creds, err := web.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(f.h.channelAddr, creds)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	stranger := transport.NewAgentClient(conn)
	if _, err := stranger.Heartbeat(t.Context(), &transport.HeartbeatRequest{AgentID: web.Identity().CommonName(), Version: "x", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	for _, outcome := range []string{transport.JobOutcomeExecuted, transport.JobOutcomeVerified, transport.JobOutcomeFailed} {
		resp, err := stranger.ReportJobResult(t.Context(), signedJobReport(t, web, job, 1, outcome, detail, ""))
		if err == nil && resp.Accepted {
			t.Fatalf("%s from an agent without the claim was accepted", outcome)
		}
	}
	// The relay speaks of an attempt that it never had.
	if _, err := f.h.client.ReportJobResult(t.Context(), signedJobReport(t, f.h.identity, job, 9, transport.JobOutcomeExecuted, detail, "")); err != nil {
		t.Fatal(err)
	}
	if len(record.told) != 0 {
		t.Fatalf("the record took reports of those who do not hold the job: %+v", record.told)
	}

	// The holder is heard, and the signed receipt still matches what it signed.
	resp, err := f.h.client.ReportJobResult(t.Context(), signedJobReport(t, f.h.identity, job, 1, transport.JobOutcomeExecuted, detail, ""))
	if err != nil || !resp.Accepted || len(record.told) != 1 || record.told[0].JobID != job {
		t.Fatalf("the holder's report: %+v, %v, told %+v", resp, err, record.told)
	}
	var statement string
	if err := f.h.store.SystemPool().QueryRow(t.Context(), `SELECT statement FROM agent_job_receipts WHERE tenant_id = $1 AND agent = $2
		AND kind = $3`, f.h.tenant, f.h.agent, connector.ApplianceHSMRemoveKind).Scan(&statement); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(statement, transport.DetailDigest(detail)) {
		t.Fatalf("the receipt does not commit to the detail that was signed: %s", statement)
	}

	// An agent that lost its claim is still heard for the attempt that it had.
	late := queue("hsm-remove:late")
	if _, err := f.h.store.SystemPool().Exec(t.Context(), `UPDATE outbox SET claim_expires_at = now() - interval '1 minute'
		WHERE tenant_id = $1 AND idempotency_key = 'hsm-remove:late'`, f.h.tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.client.ReportJobResult(t.Context(), signedJobReport(t, f.h.identity, late, 1, transport.JobOutcomeExecuted, detail, "")); err != nil {
		t.Fatal(err)
	}
	if len(record.told) != 2 || record.told[1].JobID != late {
		t.Fatalf("the report of the attempt that the relay had: told %+v", record.told)
	}
}
