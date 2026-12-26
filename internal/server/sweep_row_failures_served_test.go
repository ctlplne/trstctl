// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/orchestrator"
)

// A row that fails in a scheduled sweep is reported, and the rows after it are
// still handled.
func TestScheduledSweepsGoOnPastABrokenRow(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.OwnershipAttestationCadence = 90 * 24 * time.Hour
	})
	ctx := t.Context()
	admin := seedScopedToken(t, h.store, h.tenant, "owners:write", "identities:write")
	create := func(path string, request any) string {
		t.Helper()
		code, body := secretsReq(t, h, http.MethodPost, path, admin, request)
		var response struct {
			ID string `json:"id"`
		}
		if code != http.StatusCreated || json.Unmarshal(body, &response) != nil {
			t.Fatalf("prepare %s: status=%d body=%s", path, code, body)
		}
		return response.ID
	}
	var owners []string
	for _, name := range []string{"first-site", "second-site"} {
		owner := create("/api/v1/owners", map[string]any{"kind": "workload", "name": name,
			"application_id": name, "environment": "evaluation", "email": name + "@example.test"})
		create("/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": name + ".example.test", "owner_id": owner})
		owners = append(owners, owner)
	}
	// The sweep takes owners by ID, so the broken one comes first.
	if owners[1] < owners[0] {
		owners[0], owners[1] = owners[1], owners[0]
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.store.SystemPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, ticket := range []string{"broken-ticket", "good-ticket"} {
		exec(`INSERT INTO itsm_tickets (tenant_id, id, system, status, external_id, opened_at, updated_at, event_sequence)
			VALUES ($1, $2, 'servicenow', 'open', 'x', now() - interval '3 hours',
			        now() - CASE WHEN $2 = 'broken-ticket' THEN interval '3 hours' ELSE interval '2 hours' END, 1)`, h.tenant, ticket)
	}
	exec(`CREATE FUNCTION test_broken_sweep_row() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'this row cannot be handled'; END $$`)
	exec(`CREATE TRIGGER test_broken_owner BEFORE UPDATE ON owners
		FOR EACH ROW WHEN (OLD.id = '` + owners[0] + `') EXECUTE FUNCTION test_broken_sweep_row()`)
	exec(`CREATE TRIGGER test_broken_ticket BEFORE INSERT ON outbox
		FOR EACH ROW WHEN (NEW.idempotency_key LIKE '%broken-ticket%') EXECUTE FUNCTION test_broken_sweep_row()`)

	queued, err := h.srv.runOwnershipReattestationOnce(ctx)
	if queued != 1 || err == nil || !strings.Contains(err.Error(), owners[0]) {
		t.Fatalf("reattestation behind a broken owner: queued=%d err=%v", queued, err)
	}
	err = h.srv.runTicketSweepAt(ctx, time.Now())
	if err == nil || !strings.Contains(err.Error(), "broken-ticket") {
		t.Fatalf("broken ticket was not reported: %v", err)
	}
	var reads int
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND destination = $2`,
		h.tenant, orchestrator.DestinationITSMTicketRead).Scan(&reads); err != nil || reads != 1 {
		t.Fatalf("ticket reads queued behind the broken one = %d, %v", reads, err)
	}
}
