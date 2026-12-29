// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A listener at 127.0.0.1 means another machine to a network relay. The hourly check went to a
// relay all the same, which found nothing there and warned three times about healthy servers.
// The host's own agent repeats that check now, and only an agent that knows how is asked.
func TestServedAHostLooksAgainAtItsOwnListener(t *testing.T) {
	ctx := t.Context()
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost},
		[]string{relay.KindEndpointLocalVerify, relay.KindEndpointVerify}, withIsolatedTenant)
	h.srv.endpointVerificationInterval = time.Second
	site := httptest.NewTLSServer(http.NotFoundHandler())
	defer site.Close()
	address, served := strings.TrimPrefix(site.URL, "https://"), crypto.SHA256Hex(site.Certificate().Raw)
	const targetID = "03600000-0000-4000-8000-0000000000a1"

	heartbeat := func(kinds ...string) {
		t.Helper()
		report := &transport.ExecutorReport{Version: "1.0.0"}
		for _, kind := range kinds {
			report.Kinds = append(report.Kinds, transport.ExecutorKind{Kind: kind})
		}
		if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "1.0.0", Status: "active", Executors: report}); err != nil {
			t.Fatal(err)
		}
	}
	heartbeat("endpoint.renew") // an agent of an earlier release
	agents, err := h.store.ListAgentsPage(ctx, h.tenant, nil, store.ZeroUUID, 20)
	if err != nil || len(agents) != 1 {
		t.Fatalf("agents = %d, %v; want this one", len(agents), err)
	}
	config, err := json.Marshal(map[string]string{"executor": "agent", "required_agent_role": "host", "required_agent_id": agents[0].ID,
		"cert_path": "/etc/nginx/tls.crt", "key_path": "/etc/nginx/tls.key", "verify_address": address})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: targetID, TenantID: h.tenant, Name: "payroll-web2", Type: "nginx", Config: config}); err != nil {
		t.Fatal(err)
	}
	// What the host reported when it delivered fingerprint.
	delivered := func(fingerprint string, at time.Time) {
		t.Helper()
		if err := h.srv.orch.RecordEndpointVerification(ctx, h.tenant, projections.EndpointVerificationObserved{
			EndpointID: targetID, Address: address, Vantage: "local", Reached: true, ExpectedFingerprint: fingerprint, ObservedFingerprint: fingerprint,
			NotBefore: at.Add(-time.Hour), NotAfter: at.Add(90 * 24 * time.Hour), EvidenceDigest: strings.Repeat("e", 64), AgentCommonName: h.agent, ObservedAt: at,
		}); err != nil {
			t.Fatal(err)
		}
	}
	waiting := func(destination string) (n int) {
		t.Helper()
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id=$1 AND destination=$2 AND status='pending'`, h.tenant, destination).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	sweep := func() {
		t.Helper()
		time.Sleep(1100 * time.Millisecond) // the next interval
		if _, err := h.srv.queueEndpointVerificationSweep(ctx, h.tenant); err != nil {
			t.Fatal(err)
		}
		if n := waiting(relay.KindEndpointVerify); n != 0 {
			t.Fatalf("a relay was asked to check %s of another machine (%d jobs)", address, n)
		}
	}
	look := func() store.EndpointVerification {
		t.Helper()
		channel := &servedHostRelayChannel{client: h.client, identity: h.identity}
		if n, err := relay.RunOnce(ctx, channel, http.DefaultClient, 5, 60); err != nil || n != 1 || !channel.lastAccepted {
			t.Fatalf("the host ran %d checks, accepted=%t outcome=%s detail=%q err=%v", n, channel.lastAccepted, channel.lastOutcome, channel.lastDetail, err)
		}
		row, err := h.store.GetEndpointVerification(ctx, h.tenant, targetID, "local")
		if err != nil {
			t.Fatal(err)
		}
		return row
	}

	yesterday := time.Now().Add(-24 * time.Hour).UTC().Truncate(time.Second)
	delivered(served, yesterday)
	sweep()
	if n := waiting(relay.KindEndpointLocalVerify); n != 0 {
		t.Fatalf("an agent that does not know this work was asked %d times", n)
	}

	heartbeat("endpoint.renew", relay.KindEndpointLocalVerify)
	sweep()
	sweep() // a host that has not answered yet is asked once
	if n := waiting(relay.KindEndpointLocalVerify); n != 1 {
		t.Fatalf("questions waiting for the host = %d; want 1", n)
	}
	if row := look(); !row.Verified() || !row.LastCheckedAt.After(yesterday) {
		t.Fatalf("after the host looked again: %+v", row)
	}

	// The host renews between the question and the answer, which is then about the earlier
	// certificate and says nothing about the new one.
	sweep()
	renewed, at := strings.Repeat("b", 64), time.Now().UTC().Truncate(time.Second)
	delivered(renewed, at)
	if row := look(); row.ExpectedFingerprint != renewed || !row.LastCheckedAt.Equal(at) {
		t.Fatalf("an answer about the earlier certificate replaced the delivery: %+v", row)
	}
	if n := waiting(notify.DestinationVerification); n != 0 {
		t.Fatalf("warnings about a healthy server = %d", n)
	}

	// The listener is down: the warning names the server, not only 127.0.0.1.
	delivered(served, at)
	site.Close()
	sweep()
	if row := look(); row.Reached {
		t.Fatalf("a listener that is down: %+v", row)
	}
	var payload []byte
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT payload FROM outbox WHERE tenant_id=$1 AND destination=$2`, h.tenant, notify.DestinationVerification).Scan(&payload)
	}); err != nil {
		t.Fatal(err)
	}
	var alert notify.Alert
	if err := json.Unmarshal(payload, &alert); err != nil {
		t.Fatal(err)
	}
	if alert.Kind != notify.KindEndpointUnreachable || alert.Place != "payroll-web2" || alert.Vantage != "local" {
		t.Fatalf("warning = %+v; want the unreachable listener of payroll-web2, seen from its host", alert)
	}
}
