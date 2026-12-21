// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Blind trial 2: an operator watching mail got the renewal failure but never
// learned the incident ended. The lifecycle sweep announces each recovery once:
// a retried renewal that deployed, and an operator who accepted the serving
// certificate. A renewal that never failed announces nothing.
func TestServedRenewalRecoveryIsAnnouncedOnce(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := context.Background()
	orch := orchestrator.NewOrchestrator(h.log, h.store, orchestrator.NewOutbox(h.store))
	owner, err := orch.CreateOwner(ctx, h.tenant, "team", "payments", "payments@example.test")
	if err != nil {
		t.Fatal(err)
	}
	walk := func(name string, steps ...orchestrator.State) string {
		t.Helper()
		identity, err := orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID})
		if err != nil {
			t.Fatal(err)
		}
		for _, to := range steps {
			if to == orchestrator.StateRenewing {
				// A retry waits for the earlier renewal's outbox row to end.
				if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
					_, err := tx.Exec(ctx, `UPDATE outbox SET status='failed' WHERE tenant_id=$1 AND destination='ca.renew'`, h.tenant)
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
			if err := orch.Transition(ctx, h.tenant, identity.ID, to, "walk to "+string(to)); err != nil {
				t.Fatalf("%s -> %s: %v", name, to, err)
			}
		}
		return identity.ID
	}
	retried := walk("retried.example.test", orchestrator.StateIssued, orchestrator.StateDeployed, orchestrator.StateRenewing,
		orchestrator.StateRenewalFailed, orchestrator.StateRenewing, orchestrator.StateDeployed)
	accepted := walk("accepted.example.test", orchestrator.StateIssued, orchestrator.StateDeployed, orchestrator.StateRenewing,
		orchestrator.StateRenewalFailed, orchestrator.StateDeployed)
	walk("routine.example.test", orchestrator.StateIssued, orchestrator.StateDeployed, orchestrator.StateRenewing, orchestrator.StateDeployed)

	notices := func() map[string]notify.Alert {
		t.Helper()
		out := map[string]notify.Alert{}
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT idempotency_key, payload FROM outbox WHERE tenant_id=$1 AND destination=$2`,
				h.tenant, notify.DestinationRenewalRecovered)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var key string
				var payload []byte
				if err := rows.Scan(&key, &payload); err != nil {
					return err
				}
				var alert notify.Alert
				if err := json.Unmarshal(payload, &alert); err != nil {
					return err
				}
				out[alert.IdentityID] = alert
				if !strings.HasPrefix(key, "renewal-recovered:"+alert.IdentityID+":") {
					t.Errorf("notice key %q does not name identity %s", key, alert.IdentityID)
				}
			}
			return rows.Err()
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}

	now := time.Now().UTC()
	queued, err := h.srv.runRenewalRecoveryNoticesAt(ctx, now)
	if err != nil || queued != 2 {
		t.Fatalf("first sweep queued %d notices (%v), want 2", queued, err)
	}
	got := notices()
	if len(got) != 2 {
		t.Fatalf("recovery notices = %d, want 2: %+v", len(got), got)
	}
	if a := got[retried]; a.Kind != notify.KindRenewalRecovered || !strings.Contains(a.Detail, "retried renewal") ||
		a.OwnerEmail != "payments@example.test" {
		t.Fatalf("retried recovery notice = %+v", a)
	}
	if a := got[accepted]; a.Kind != notify.KindRenewalRecovered || !strings.Contains(a.Detail, "accepted the certificate") {
		t.Fatalf("accepted recovery notice = %+v", a)
	}
	if again, err := h.srv.runRenewalRecoveryNoticesAt(ctx, now.Add(time.Minute)); err != nil || again != 0 {
		t.Fatalf("a second sweep queued %d more (%v), want none", again, err)
	}
	if late, err := h.srv.runRenewalRecoveryNoticesAt(ctx, now.Add(renewalRecoveryNoticeWindow+time.Hour)); err != nil || late != 0 {
		t.Fatalf("a sweep after the window queued %d (%v), want none", late, err)
	}
}
