// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// reportingAgent serves the agent channel and connects one enrolled agent to it.
func reportingAgent(t *testing.T, name string) (*servedHarness, *transport.AgentClient) {
	t.Helper()
	h := newServedHarness(t, config.Protocols{}, withAgentChannel, func(d *Deps) { d.AgentHeartbeatInterval = 250 * time.Millisecond })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	channelCtx, cancelChannel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.srv.serveAgentChannel(channelCtx, ln) }()
	t.Cleanup(func() { cancelChannel(); <-done })
	creds, err := enrollAgent(t, h, name, "agent.trstctl.local").Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(ln.Addr().String(), creds)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return h, transport.NewAgentClient(conn)
}

// recordedEarlier moves when a tenant's reports were recorded, as if time had passed.
func recordedEarlier(t *testing.T, h *servedHarness, by time.Duration) {
	t.Helper()
	if err := h.store.WithTenant(context.Background(), h.tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(context.Background(),
			`UPDATE agents SET heartbeat_recorded_at = heartbeat_recorded_at - $2::interval WHERE tenant_id = $1`, h.tenant, by.String()); err != nil {
			return err
		}
		_, err := tx.Exec(context.Background(),
			`UPDATE kubernetes_cluster_controllers SET report_recorded_at = report_recorded_at - $2::interval WHERE tenant_id = $1`, h.tenant, by.String())
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// Every event stays in the log for good, and an agent reports every 30 seconds. A
// heartbeat that says nothing new keeps the agent online and its counters current without
// an event; a change, a day, or a clock that starts to drift is recorded.
func TestServedAgentHeartbeatThatSaysNothingNewIsNotRecordedAgain(t *testing.T) {
	const name = "steady-agent"
	h, client := reportingAgent(t, name)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	request := transport.HeartbeatRequest{Version: "1.0.0", Status: "active", Inventory: map[string]int64{workloadAPIServedKey: 1, workloadAPIIssuedKey: 1}}
	beat := func(clock time.Duration) {
		t.Helper()
		sent := request
		sent.AgentTimeUnixMilli = time.Now().Add(clock).UnixMilli()
		answer, err := client.Heartbeat(ctx, &sent)
		for status.Code(err) == codes.ResourceExhausted {
			time.Sleep(250 * time.Millisecond) // faster than an agent may report
			answer, err = client.Heartbeat(ctx, &sent)
		}
		if err != nil {
			t.Fatal(err)
		}
		if away := time.Now().UnixMilli() - answer.ServerTimeUnixMilli; away < 0 || away > 10_000 {
			t.Fatalf("the answer names the control plane's time %d ms away", away)
		}
		if want := clock > 2*time.Minute; answer.ClockSkewWarning != want {
			t.Fatalf("clock warning at %s = %v, want %v", clock, answer.ClockSkewWarning, want)
		}
	}
	row := func() store.Agent {
		t.Helper()
		agent, err := h.store.GetAgent(ctx, h.tenant, agentRowID(h.tenant, name))
		if err != nil {
			t.Fatal(err)
		}
		return agent
	}
	recorded := func() int { return servedEventCount(t, h, projections.EventAgentHeartbeat) }

	beat(0)
	if got := recorded(); got != 1 {
		t.Fatalf("the first heartbeat left %d events, want 1", got)
	}
	first := row()

	request.Inventory = map[string]int64{workloadAPIServedKey: 1, workloadAPIIssuedKey: 7}
	beat(5 * time.Second)
	second := row()
	if got := recorded(); got != 1 {
		t.Fatalf("a heartbeat that says nothing new left %d events, want 1", got)
	}
	if !second.LastSeenAt.After(*first.LastSeenAt) || second.WorkloadAPISVIDs != 7 || *second.ClockSkewMillis < 4_000 ||
		!second.LastSeenAt.Equal(*second.ClockSkewObservedAt) || !second.WorkloadAPIReportedAt.Equal(*second.LastSeenAt) {
		t.Fatalf("the agent's row did not follow its heartbeat: %+v", second)
	}
	if !second.HeartbeatRecordedAt.Equal(*first.HeartbeatRecordedAt) || !first.HeartbeatRecordedAt.Equal(*first.LastSeenAt) ||
		!second.FirstHeartbeatAt.Equal(*first.FirstHeartbeatAt) {
		t.Fatalf("an unrecorded heartbeat moved when the agent was recorded: %v, first %v", second.HeartbeatRecordedAt, first.HeartbeatRecordedAt)
	}

	for want, change := range []func(){
		func() { request.Version = "1.0.1" },
		func() { request.Status = "degraded" },
		func() { request.Inventory = map[string]int64{workloadAPIServedKey: 0} },
		func() { recordedEarlier(t, h, projections.ReportRecordedAgainAfter) },
	} {
		change()
		beat(0)
		if got := recorded(); got != want+2 {
			t.Fatalf("after change %d the log holds %d heartbeats, want %d", want+1, got, want+2)
		}
		beat(0)
		if got := recorded(); got != want+2 {
			t.Fatalf("a repeat after change %d left %d events, want %d", want+1, got, want+2)
		}
	}

	beat(7 * time.Minute)
	beat(7 * time.Minute)
	if got := recorded(); got != 6 {
		t.Fatalf("a clock that drifted past the warning left %d events, want 6", got)
	}
	beat(0)
	beat(0)
	if got := recorded(); got != 7 {
		t.Fatalf("a clock that was corrected left %d events, want 7", got)
	}

	// The log alone still rebuilds the agent, as of what it last recorded.
	last := row()
	if err := projections.New(h.store).Rebuild(ctx, h.log); err != nil {
		t.Fatal(err)
	}
	rebuilt := row()
	if rebuilt.Version != "1.0.1" || rebuilt.Status != "degraded" || rebuilt.HeartbeatDigest != last.HeartbeatDigest ||
		!rebuilt.LastSeenAt.Equal(*last.HeartbeatRecordedAt) || !rebuilt.HeartbeatRecordedAt.Equal(*last.HeartbeatRecordedAt) {
		t.Fatalf("rebuilt agent = %+v, want what the log last recorded (%+v)", rebuilt, last)
	}
	beat(0)
	if got := recorded(); got != 7 || !row().LastSeenAt.After(*last.LastSeenAt) {
		t.Fatalf("the next heartbeat left %d events and last seen %v", got, row().LastSeenAt)
	}
}

// A controller's report carries every object it watches. One that says nothing new marks
// the cluster as reported now without an event, except when a trust rollout reached the
// cluster since the last recorded report: only a recorded report can verify it.
func TestServedKubernetesReportThatSaysNothingNewIsNotRecordedAgain(t *testing.T) {
	h, client := reportingAgent(t, "steady-controller")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	ca, err := mtls.NewCA("steady trust root")
	if err != nil {
		t.Fatal(err)
	}
	cluster := "sha256:" + strings.Repeat("5", 64)
	bundles := []transport.KubernetesPostureResource{}
	report := func() *transport.KubernetesPostureResponse {
		t.Helper()
		id := uuid.NewString()
		answer, err := client.ReportKubernetesPosture(ctx, &transport.KubernetesPostureRequest{
			ReportID: id, ClusterID: cluster, ReconcileIntervalSeconds: 30,
			CertificateSigning: transport.KubernetesPostureSection{Complete: true, Resources: []transport.KubernetesPostureResource{}},
			TrustBundles:       transport.KubernetesPostureSection{Complete: true, Resources: bundles},
		})
		if err != nil {
			t.Fatal(err)
		}
		if answer.ReportID != id || answer.TenantID != h.tenant || answer.RecordedAtUnix == 0 {
			t.Fatalf("answer = %+v, want this report's receipt", answer)
		}
		return answer
	}
	posture := func() store.KubernetesControllerPosture {
		t.Helper()
		rows, err := h.store.ListKubernetesControllerPosture(ctx, h.tenant, store.KubernetesPostureTrustBundles)
		if err != nil || len(rows) != 1 {
			t.Fatalf("cluster posture = %+v, %v", rows, err)
		}
		return rows[0]
	}
	recorded := func() int {
		return servedEventCount(t, h, projections.EventKubernetesControllerPostureReported)
	}

	first := report()
	before := posture()
	second := report()
	after := posture()
	if got := recorded(); got != 1 {
		t.Fatalf("a report that says nothing new left %d events, want 1", got)
	}
	if !after.ReportedAt.After(before.ReportedAt) || after.ReportID != before.ReportID || second.RecordedAtUnix != first.RecordedAtUnix {
		t.Fatalf("the posture did not follow the report: before %+v, after %+v, receipt %+v", before, after, second)
	}

	recordedEarlier(t, h, projections.ReportRecordedAgainAfter)
	report()
	report()
	if got := recorded(); got != 2 {
		t.Fatalf("a day later the log holds %d reports, want 2", got)
	}

	// The cluster already holds the bundle that a rollout is about to send to it.
	token := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:write")
	rollout := func(namespace string) api.KubernetesTrustRollout {
		t.Helper()
		code, body := secretsReq(t, h, http.MethodPost, "/api/v1/kubernetes/trust-rollouts", token, map[string]any{
			"name": "platform-roots", "ca_bundle_pem": string(ca.BundlePEM()), "namespaces": []string{namespace}, "clusters": []string{cluster},
		})
		var out api.KubernetesTrustRollout
		if code != http.StatusCreated || json.Unmarshal(body, &out) != nil {
			t.Fatalf("start rollout = %d %s", code, body)
		}
		return out
	}
	state := func(id string) string {
		t.Helper()
		code, body := secretsReq(t, h, http.MethodGet, "/api/v1/kubernetes/trust-rollouts/"+id, token, nil)
		var out api.KubernetesTrustRollout
		if code != http.StatusOK || json.Unmarshal(body, &out) != nil {
			t.Fatalf("read rollout = %d %s", code, body)
		}
		return out.State
	}
	started := rollout("apps")
	report() // still without the bundle
	report()
	if got := recorded(); got != 3 || state(started.ID) != "running" {
		t.Fatalf("reports without the bundle left %d events and the rollout %s, want 3 and running", got, state(started.ID))
	}
	bundles = []transport.KubernetesPostureResource{{
		Name: "platform-roots", UID: "bundle", ResourceVersion: "1", State: "ready", Reason: "distributed", PublicHash: started.BundleSHA256,
	}}
	report()
	report()
	if got := recorded(); got != 4 || state(started.ID) != "completed" {
		t.Fatalf("the bundle's arrival left %d events and the rollout %s, want 4 and completed", got, state(started.ID))
	}
	again := rollout("apps")
	report()
	report()
	if got := recorded(); got != 5 || state(again.ID) != "completed" {
		t.Fatalf("a rollout of a bundle that is there left %d events and the rollout %s, want 5 and completed", got, state(again.ID))
	}
}
