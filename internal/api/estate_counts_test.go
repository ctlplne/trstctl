// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	guuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func countsRequest(t *testing.T, a *API, tenantID, target string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Header.Set("X-Tenant-ID", tenantID)
	req.Header.Set("X-Roles", "admin")
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	var body map[string]any
	_ = json.NewDecoder(rec.Body).Decode(&body)
	return rec.Code, body
}

func newCountsAPI(t *testing.T) (*API, *store.Store, string, string) {
	t.Helper()
	st, log := newTenantLifecycleProjectionStore(t)
	mine, other := guuid.NewString(), guuid.NewString()
	for i, id := range []string{mine, other} {
		if err := orchestrator.NewOrchestrator(log, st, nil).RegisterTenant(t.Context(), id, "Counts", []string{"counts-a", "counts-b"}[i]); err != nil {
			t.Fatal(err)
		}
	}
	return New(st, nil, nil, WithInsecureHeaderResolver()), st, mine, other
}

// The migration list holds the newest runs; its summary counts every run of the tenant, and only that tenant's.
func TestMigrationRunListSummaryCountsEveryRun(t *testing.T) {
	a, st, mine, other := newCountsAPI(t)
	ctx := t.Context()
	at := time.Now().UTC()
	record := func(tenant string, status migration.RunStatus, seq uint64) {
		if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return st.ApplyMigrationRunRecordedTx(ctx, tx, tenant, migration.Run{ID: guuid.NewString(), Status: status}, seq, at)
		}); err != nil {
			t.Fatal(err)
		}
	}
	record(mine, migration.RunRunning, 1)
	record(mine, migration.RunHalted, 2)
	record(mine, migration.RunPlanned, 3)
	record(other, migration.RunRunning, 1)
	code, body := countsRequest(t, a, mine, "/api/v1/migrations/runs")
	summary, _ := body["summary"].(map[string]any)
	if code != http.StatusOK || summary["total"] != float64(3) || summary["active"] != float64(2) || summary["attention"] != float64(1) {
		t.Fatalf("status %d, summary %v; want total 3, active 2, attention 1", code, summary)
	}
}

// The issuance list returns the waiting and total counts of the whole tenant.
func TestIssuanceRequestListCountsWaitingAndTotal(t *testing.T) {
	a, st, mine, other := newCountsAPI(t)
	ctx := t.Context()
	now := time.Now().UTC()
	open := func(tenant string) string {
		id := guuid.NewString()
		if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return st.ApplyIssuanceRequestOpenedTx(ctx, tx, store.IssuanceRequest{ID: id, TenantID: tenant, Subject: "svc.example.test", Requester: "alice", ExpiresAt: now.Add(time.Hour), CreatedAt: now})
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	denied := open(mine)
	open(mine)
	open(other)
	if err := st.WithTenant(ctx, mine, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE issuance_requests SET status = 'denied' WHERE tenant_id = $1 AND id = $2`, mine, denied)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	code, body := countsRequest(t, a, mine, "/api/v1/issuance-requests")
	if code != http.StatusOK || body["open"] != float64(1) || body["total"] != float64(2) {
		t.Fatalf("status %d, open %v, total %v; want 1 and 2", code, body["open"], body["total"])
	}
}

// attention=true lists only what is current and failed or under way, counts it
// on the first page only, keeps to the caller's tenant, and refuses what it
// cannot answer.
func TestAttentionListsAreCurrentFirstPageCountedAndTenantScoped(t *testing.T) {
	a, st, mine, other := newCountsAPI(t)
	ctx := t.Context()
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	ident := []string{guuid.NewString(), guuid.NewString(), guuid.NewString()}
	receipt := func(tenant, identity, target, status string, minute int) store.ConnectorDeliveryReceipt {
		at := base.Add(time.Duration(minute) * time.Minute)
		return store.ConnectorDeliveryReceipt{ID: guuid.NewString(), TenantID: tenant, IdentityID: &identity, Destination: "connector.deploy", Connector: "kubernetes", Target: target, Status: status, CreatedAt: at, UpdatedAt: at}
	}
	run := func(tenant, identity, status string, minute int, seq uint64) store.RotationRun {
		at := base.Add(time.Duration(minute) * time.Minute)
		return store.RotationRun{ID: guuid.NewString(), TenantID: tenant, IdentityID: identity, Status: status, Trigger: "test", CreatedAt: at, UpdatedAt: at, LatestEventSequence: seq}
	}
	if err := st.WithTenant(ctx, mine, func(tx pgx.Tx) error {
		for _, r := range []store.ConnectorDeliveryReceipt{
			receipt(mine, ident[0], "repaired", "failed", 1), receipt(mine, ident[0], "repaired", "delivered", 2),
			receipt(mine, ident[1], "broken", "failed", 3), receipt(mine, ident[2], "waiting", "queued", 4),
		} {
			if err := st.ApplyConnectorDeliveryRecordedTx(ctx, tx, r); err != nil {
				return err
			}
		}
		for i, r := range []store.RotationRun{run(mine, ident[0], "failed", 1, 1), run(mine, ident[0], "succeeded", 2, 2), run(mine, ident[1], "failed", 3, 3), run(mine, ident[2], "running", 4, 4)} {
			_ = i
			if err := st.ApplyRotationRunRecordedTx(ctx, tx, r); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.WithTenant(ctx, other, func(tx pgx.Tx) error {
		if err := st.ApplyConnectorDeliveryRecordedTx(ctx, tx, receipt(other, ident[1], "foreign", "failed", 5)); err != nil {
			return err
		}
		return st.ApplyRotationRunRecordedTx(ctx, tx, run(other, ident[1], "failed", 5, 5))
	}); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/api/v1/connectors/deliveries", "/api/v1/lifecycle/rotation-runs"} {
		code, first := countsRequest(t, a, mine, path+"?attention=true&limit=1")
		items, _ := first["items"].([]any)
		if code != http.StatusOK || len(items) != 1 || first["total"] != float64(2) || first["failed"] != float64(1) {
			t.Fatalf("%s first page: status %d, %d items, total %v, failed %v; want 1 item of 2 current, 1 failed", path, code, len(items), first["total"], first["failed"])
		}
		cursor, _ := first["next_cursor"].(string)
		if cursor == "" {
			t.Fatalf("%s: a page of one among two has no cursor", path)
		}
		_, second := countsRequest(t, a, mine, path+"?attention=true&limit=1&cursor="+cursor)
		if _, ok := second["total"]; ok {
			t.Fatalf("%s: a later page carries totals: %v", path, second)
		}
		if rest, _ := second["items"].([]any); len(rest) != 1 {
			t.Fatalf("%s second page = %d items, want 1", path, len(rest))
		}
		if code, _ := countsRequest(t, a, mine, path+"?attention=maybe"); code != http.StatusBadRequest {
			t.Fatalf("%s: attention=maybe gave %d, want 400", path, code)
		}
		if code, _ := countsRequest(t, a, mine, path+"?attention=true&identity_id="+ident[0]); code != http.StatusBadRequest {
			t.Fatalf("%s: attention with identity_id gave %d, want 400", path, code)
		}
		_, plain := countsRequest(t, a, mine, path+"?limit=100")
		if _, ok := plain["total"]; ok {
			t.Fatalf("%s: a plain list carries totals", path)
		}
	}
	if _, theirs := countsRequest(t, a, other, "/api/v1/lifecycle/rotation-runs?attention=true"); theirs["total"] != float64(1) {
		t.Fatalf("the other tenant sees total %v, want its own 1", theirs["total"])
	}
}
