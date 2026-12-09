// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

func TestServedTenantSetupChecklistSurvivesAnotherClientAndRenameReplay(t *testing.T) {
	c, tenant := claimedLab(t)
	ctx := t.Context()
	admin := seedServedAPIToken(t, ctx, c.h.store, tenant, claimUser, []string{"*"})
	original, err := c.h.store.GetTenant(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	const checklist = "/api/v1/setup/checklist"
	read := func(token string) map[string]any {
		t.Helper()
		status, body := secretsReq(t, c.h, http.MethodGet, checklist, token, nil)
		if status != 200 {
			t.Fatalf("checklist returned %d: %s", status, body)
		}
		var result map[string]any
		if err := json.Unmarshal(body, &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	if first := read(admin); first["organization_name"] != original.Name || first["organization_named"] != false || first["guide_complete"] != false || first["first_workload_certificate"] != false {
		t.Fatalf("unexpected first-run state: %v", first)
	}
	for range 2 {
		status, body := secretsReqKey(t, c.h, http.MethodPut, "/api/v1/tenant/name", admin, "setup-rename", map[string]string{"name": "Example operations"})
		if status != 200 {
			t.Fatalf("rename returned %d: %s", status, body)
		}
	}
	status, body := secretsReqKey(t, c.h, http.MethodPut, checklist+"/completion", admin, "setup-finish", map[string]bool{"completed": true})
	if status != 200 {
		t.Fatalf("finish returned %d: %s", status, body)
	}
	reader := seedServedAPIToken(t, ctx, c.h.store, tenant, "another-reader", []string{"access:read"})
	const confirmBackup = "/api/v1/setup/key-backup/confirm"
	if read(reader)["key_backup_confirmed"] != false {
		t.Fatal("fresh tenant reported a confirmed backup")
	}
	status, _ = secretsReqKey(t, c.h, http.MethodPost, confirmBackup, reader, "reader-backup", map[string]bool{"confirmed": true})
	if status != http.StatusForbidden {
		t.Fatalf("read-only backup confirmation returned %d", status)
	}
	status, _ = secretsReqKey(t, c.h, http.MethodPost, confirmBackup, admin, "unexpected-backup-input", map[string]any{"confirmed": true, "kit": "fixture-only"})
	if status != http.StatusBadRequest {
		t.Fatalf("backup confirmation accepted a kit field: HTTP %d", status)
	}
	for range 2 {
		status, _ = secretsReqKey(t, c.h, http.MethodPost, confirmBackup, admin, "backup-receipt", map[string]bool{"confirmed": true})
		if status != http.StatusOK {
			t.Fatalf("backup confirmation returned HTTP %d", status)
		}
	}
	if read(reader)["key_backup_confirmed"] != true {
		t.Fatal("a second client could not see the confirmation")
	}
	next := read(reader)
	if next["organization_name"] != "Example operations" || next["organization_named"] != true || next["guide_complete"] != true || next["first_workload_certificate"] != false {
		t.Fatalf("another client saw different tenant setup facts: %v", next)
	}
	after, err := c.h.store.GetTenant(ctx, tenant)
	if err != nil || after.Name != original.Name || after.EventSeq != original.EventSeq {
		t.Fatalf("lost registration receipt: %v", err)
	}
	label, err := c.h.store.TenantDisplayName(ctx, tenant)
	if err != nil || label != "Example operations" {
		t.Fatalf("customer document label = %q: %v", label, err)
	}
	neighbor := uuid.NewString()
	if err := c.h.srv.orch.RegisterTenant(ctx, neighbor, "Neighbor organization", "register-neighbor"); err != nil {
		t.Fatal(err)
	}
	neighborReader := seedServedAPIToken(t, ctx, c.h.store, neighbor, "neighbor-reader", []string{"access:read"})
	if state := read(neighborReader); state["organization_name"] != "Neighbor organization" || state["guide_complete"] != false || state["organization_named"] != false || state["key_backup_confirmed"] != false {
		t.Fatalf("neighbor saw another tenant's setup settings: %v", state)
	}
	status, _ = secretsReqKey(t, c.h, http.MethodPut, "/api/v1/tenant/name", reader, "reader-rename", map[string]string{"name": "No permission"})
	if status != http.StatusForbidden {
		t.Fatalf("read-only rename got %d", status)
	}
	// A certificate-only renewal updates last_seen_at, but the agent has not
	// reported a heartbeat yet. Only the heartbeat projector may set this fact.
	stamp := time.Now().UTC()
	agent := store.Agent{ID: uuid.NewString(), TenantID: tenant, Name: "renewed-agent", Status: "active", LastSeenAt: &stamp, CreatedAt: stamp}
	if err := c.h.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error { return c.h.store.ApplyAgentCertRenewedTx(ctx, tx, agent) }); err != nil {
		t.Fatal(err)
	}
	if read(reader)["agent_seen"] != false {
		t.Fatal("a renewal was counted as a first heartbeat")
	}
	if err := c.h.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error { return c.h.store.ApplyAgentHeartbeatTx(ctx, tx, agent) }); err != nil {
		t.Fatal(err)
	}
	if read(reader)["agent_seen"] != true {
		t.Fatal("an accepted legacy heartbeat was omitted")
	}
	var renamed, finished, backedUp int
	if err := c.h.log.Replay(ctx, 0, func(e events.Event) error {
		if e.TenantID == tenant {
			switch e.Type {
			case "tenant.renamed":
				renamed++
			case "setup.guide.completion_set":
				finished++
			case "setup.key_backup.confirmed":
				backedUp++
			}
		}
		return nil
	}); err != nil || renamed != 1 || finished != 1 || backedUp != 1 {
		t.Fatalf("rename=%d completion=%d backup=%d error=%v", renamed, finished, backedUp, err)
	}
}
