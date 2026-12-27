// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// A host reports a changed file of a destination that belongs to another host, with a
// certificate that is not its own. The owner of that certificate is told, and "put back" hands
// the other destination's job and settings to the host that reported it.
func TestServedHostSpeaksOnlyForItsOwnDestinations(t *testing.T) {
	host := newHealingHost(t, "victim.test", "720h", nil)
	ctx := t.Context()
	fingerprint := host.issueFirst()
	const serverName = "agent.trstctl.local"
	other := enrollAgentWithRoles(t, host.servedHarness, "dishonest-host", serverName, []string{mtls.AgentRoleHost})
	creds, err := other.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := transport.Dial(host.channelAddr, creds)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := transport.NewAgentClient(conn)
	if _, err := client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: "dishonest-host", Version: "scope", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	_, err = client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: "dishonest-host", Version: "scope", Status: "active",
		ManagedFiles: &transport.ManagedFilesReport{Watched: 1, Changed: []transport.ManagedFileChange{{
			Path: "/etc/nginx/tls/server.key", TargetID: host.target.ID, Connector: "nginx", DeliveredAt: time.Now().UTC(),
			Fingerprint: fingerprint, PrivateKey: true, Differences: []string{transport.ManagedFileMissing}, CanRestore: true,
		}}}})
	if err != nil {
		t.Fatalf("the heartbeat of the host: %v", err)
	}
	token := seedScopedToken(t, host.store, host.tenant, "identities:read", "identities:write", "certs:read", "connectors:read", "connectors:write")
	code, body := secretsReq(t, host.servedHarness, http.MethodGet, "/api/v1/hosts/file-changes", token, nil)
	var list struct {
		Items []struct{ ID, Host, Target string }
	}
	if code != http.StatusOK || json.Unmarshal(body, &list) != nil || len(list.Items) != 0 {
		t.Fatalf("a host reported a changed file for the destination of another host: %d %s", code, body)
	}
	jobs, err := client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"connector.rollback"}, Limit: 1, LeaseSeconds: 60})
	if err != nil || len(jobs.Jobs) != 0 {
		t.Errorf("jobs of the dishonest host = %+v, %v", jobs, err)
	}
	var alerts int
	if err := host.store.WithTenant(ctx, host.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND idempotency_key LIKE 'host-files:%'`, host.tenant).Scan(&alerts)
	}); err != nil {
		t.Fatal(err)
	}
	if alerts != 0 {
		t.Errorf("the owner of another host's destination was told %d times", alerts)
	}

	// The destination's own host is heard, but only about what was delivered there.
	report := func(fingerprint string) {
		t.Helper()
		if _, err := host.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: host.agent, Version: "scope", Status: "active",
			ManagedFiles: &transport.ManagedFilesReport{Watched: 1, Changed: []transport.ManagedFileChange{{
				Path: "/etc/nginx/tls/server.key", TargetID: host.target.ID, Connector: "another", DeliveredAt: time.Now().UTC(),
				Fingerprint: fingerprint, PrivateKey: true, Differences: []string{transport.ManagedFileMissing}, CanRestore: true,
			}}}}); err != nil {
			t.Fatal(err)
		}
	}
	report("aa")
	if _, body = secretsReq(t, host.servedHarness, http.MethodGet, "/api/v1/hosts/file-changes", token, nil); json.Unmarshal(body, &list) != nil || len(list.Items) != 0 {
		t.Fatalf("a certificate that was never delivered there is listed: %s", body)
	}
	report(fingerprint)
	var own struct {
		Items []struct{ ID, Connector string }
	}
	if _, body = secretsReq(t, host.servedHarness, http.MethodGet, "/api/v1/hosts/file-changes", token, nil); json.Unmarshal(body, &own) != nil ||
		len(own.Items) != 1 || own.Items[0].Connector != host.target.Type {
		t.Fatalf("the destination's own host = %s", body)
	}

	// The destination moves to another host before somebody presses the button.
	moved := host.target
	var config map[string]any
	if err := json.Unmarshal(moved.Config, &config); err != nil {
		t.Fatal(err)
	}
	config["required_agent_id"] = agentRowID(host.tenant, "dishonest-host")
	if moved.Config, err = json.Marshal(config); err != nil {
		t.Fatal(err)
	}
	if _, err := host.srv.orch.UpsertDeploymentTarget(ctx, host.tenant, moved); err != nil {
		t.Fatal(err)
	}
	if code, body = secretsReqKey(t, host.servedHarness, http.MethodPost, "/api/v1/hosts/file-changes/"+own.Items[0].ID+"/put-back", token, "scope-put-back", nil); code != http.StatusConflict {
		t.Fatalf("put back after the destination moved = %d %s", code, body)
	}
}
