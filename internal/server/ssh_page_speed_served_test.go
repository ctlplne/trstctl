// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/sshkrl"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// seedSSHEstate fills a tenant with SSH certificates, revocations and hosts
// the way a large estate does: certificates and revocations as events, hosts
// as discovered key locations and as agents that reported a KRL receipt.
func seedSSHEstate(t *testing.T, h *servedHarness, certificates, revocations, hosts int) {
	t.Helper()
	ctx := context.Background()
	for i := 1; i <= certificates; i++ {
		data, _ := json.Marshal(map[string]any{
			"type": "user", "key_id": fmt.Sprintf("estate-%d", i), "serial": uint64(1000 + i), "principals": 1,
			"principal_names": []string{"deploy"}, "valid_after": "2026-12-25T00:00:00Z",
			"valid_before": "2026-12-25T01:00:00Z", "profile": "default",
		})
		if _, err := h.log.Append(ctx, events.Event{Type: "ssh.cert.issued", TenantID: h.tenant, Data: data}); err != nil {
			t.Fatalf("seed certificate %d: %v", i, err)
		}
	}
	for i := 1; i <= revocations; i++ {
		data, _ := json.Marshal(map[string]any{"serial": uint64(1000 + i)})
		if _, err := h.log.Append(ctx, events.Event{Type: "ssh.cert.revoked", TenantID: h.tenant, Data: data}); err != nil {
			t.Fatalf("seed revocation %d: %v", i, err)
		}
	}
	for i := 0; i < hosts; i++ {
		for k := 0; k < 3; k++ {
			if _, err := h.store.UpsertSSHKey(ctx, store.SSHKey{
				TenantID: h.tenant, Fingerprint: fmt.Sprintf("SHA256:estate-%d-%d", i, k), KeyType: "ssh-ed25519",
				Source: "ssh_scan", Location: fmt.Sprintf("host-%03d.example:22", i), StandingAccess: k == 0,
			}); err != nil {
				t.Fatalf("seed key: %v", err)
			}
		}
		receipt, _ := json.Marshal(map[string]any{
			"krl_tenant_id": h.tenant, "installed_version": 1, "installed_sha256": "00", "outcome": "installed",
			"fetched_version": 1, "fetched_sha256": "00", "checked_at_unix": time.Now().Unix(),
			"installed_at_unix": time.Now().Unix(), "poll_every_seconds": 30,
		})
		err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO agents (id, tenant_id, name, status, last_seen_at, ssh_krl, ssh_krl_reported_at)
				VALUES ($1, $2, $3, 'active', now(), $4::jsonb, now())`, uuid.NewString(), h.tenant, fmt.Sprintf("host-%03d", i), receipt)
			return err
		})
		if err != nil {
			t.Fatalf("seed agent: %v", err)
		}
	}
}

func timedGet(t *testing.T, h *servedHarness, token, path string) time.Duration {
	t.Helper()
	started := time.Now()
	status, body := secretsReq(t, h, http.MethodGet, path, token, nil)
	elapsed := time.Since(started)
	if status != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, status, body)
	}
	return elapsed
}

// The SSH page reads status, fleet and revocation receipts. With a large
// estate each answer comes back in under a second, also right after the
// event log has moved on, and a revocation that was answered is in the next
// list.
func TestServedSSHPageAnswersQuicklyOnALargeEstate(t *testing.T) {
	h := newServedHarnessWithEventOptions(t, config.Protocols{SSH: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}}, nil)
	registerServedTenant(t, h, "SSH page speed tenant")
	token := seedScopedToken(t, h.store, h.tenant, "certs:write", "certs:read")
	seedStarted := time.Now()
	seedSSHEstate(t, h, 5000, 2000, 300)
	t.Logf("seeded in %s", time.Since(seedStarted).Round(time.Millisecond))
	paths := []string{"/api/v1/ssh/status", "/api/v1/ssh/fleet", "/api/v1/ssh/krl/receipts"}
	// A burst of events is one page load, not several: the list catches up in the first answer.
	firstLoad := time.Now()
	tries := 0
	for _, path := range paths {
		for {
			tries++
			started := time.Now()
			status, body := secretsReq(t, h, http.MethodGet, path, token, nil)
			t.Logf("first load %-28s %d %s", path, status, time.Since(started).Round(time.Millisecond))
			if status == http.StatusOK {
				break
			}
			if status != http.StatusServiceUnavailable || tries > 30 {
				t.Fatalf("GET %s = %d %s", path, status, body)
			}
		}
	}
	t.Logf("first page load: %d requests, %s", tries, time.Since(firstLoad).Round(time.Millisecond))
	if os.Getenv("SSH_PAGE_BEFORE") == "" && tries != len(paths) {
		t.Fatalf("the first page load took %d requests for %d answers", tries, len(paths))
	}
	var worst time.Duration
	for round := 0; round < 4; round++ {
		for _, path := range paths {
			elapsed := timedGet(t, h, token, path)
			t.Logf("round %d %-28s %s", round, path, elapsed.Round(time.Millisecond))
			if elapsed > worst {
				worst = elapsed
			}
		}
		// The log moves on between page loads, as it does in a busy estate.
		data, _ := json.Marshal(map[string]any{"serial": uint64(900000 + round)})
		if _, err := h.log.Append(context.Background(), events.Event{Type: "ssh.cert.revoked", TenantID: h.tenant, Data: data}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(sshKRLSyncInterval + 100*time.Millisecond)
	}
	if worst >= time.Second {
		t.Fatalf("the slowest answer took %s, want under a second", worst)
	}
	// A revocation that was answered is in the next list.
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/ssh/certificates/revoke", token, "speed-revoke", map[string]any{"serial": 777777})
	if status != http.StatusOK {
		t.Fatalf("revoke = %d %s", status, body)
	}
	served := servedKRL(t, h)
	if version, err := sshkrl.Version(served); err != nil || version != h.srv.protocols.ssh.KRLVersion() {
		t.Fatalf("the served list has version %d (%v), want %d", version, err, h.srv.protocols.ssh.KRLVersion())
	}
	if !h.srv.protocols.ssh.krl.IsRevoked(777777, "") {
		t.Fatal("the list does not carry the revocation that was just answered")
	}
}
