// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// One site that cannot be renewed holds only itself. The sweep used to end at the first one, so an
// unfinished revocation, or a destination that no longer exists, let every site behind it run out.
func TestOneSiteThatCannotRenewDoesNotStopTheOthers(t *testing.T) {
	ctx := t.Context()
	h := newIssuanceDispatcherHarness(t)
	owner, err := h.orch.CreateOwnerRecord(ctx, store.Owner{TenantID: h.tenant, Kind: store.OwnerTeam, Name: "Web team"})
	if err != nil {
		t.Fatal(err)
	}
	seedDestinationHost(t, h.store, h.tenant)
	deployed := func(n int) store.Identity {
		t.Helper()
		target := agentExecutedTarget(t)
		target.TenantID, target.Name = h.tenant, fmt.Sprintf("edge-%d", n)
		target.ID = fmt.Sprintf("44444444-4444-4444-4444-44444444c%03d", n)
		target.Config = json.RawMessage(strings.ReplaceAll(string(target.Config), "/etc/nginx/", fmt.Sprintf("/etc/nginx/%d/", n)))
		legacy := target
		legacy.Config = json.RawMessage(fmt.Sprintf(`{"cert_path":"/etc/nginx/%d/tls.crt"}`, n))
		if err := h.store.UpsertDeploymentTarget(ctx, legacy); err != nil {
			t.Fatal(err)
		}
		attrs, err := json.Marshal(map[string]string{"deployment_target_id": target.ID, "connector": target.Type, "target": target.Name})
		if err != nil {
			t.Fatal(err)
		}
		// The sweep goes through the sites in the order of their identities.
		ident, err := h.orch.EnsureIdentity(ctx, h.tenant, fmt.Sprintf("%d0000000-0000-4000-8000-000000000000", n), store.Identity{
			Kind: store.KindX509Certificate, Name: fmt.Sprintf("site%d.example.test", n), OwnerID: owner.ID, Attributes: attrs,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.orch.Transition(ctx, h.tenant, ident.ID, orchestrator.StateIssued, "initial issue"); err != nil {
			t.Fatal(err)
		}
		for {
			n, err := h.outbox.Dispatch(ctx, h.handler)
			if err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				break
			}
		}
		reportFirstDelivery(t, h, ident.ID)
		if current, err := h.store.GetIdentity(ctx, h.tenant, ident.ID); err != nil || current.Status != string(orchestrator.StateDeployed) {
			t.Fatalf("%s did not reach its host: %q %v", ident.Name, current.Status, err)
		}
		if err := h.store.UpsertDeploymentTarget(ctx, target); err != nil {
			t.Fatal(err)
		}
		return ident
	}
	revoked, homeless, healthy := deployed(1), deployed(2), deployed(3)
	exec := func(statement string, args ...any) {
		t.Helper()
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, statement, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// The first site has a revocation that could not be finished, the second one lost its destination.
	exec(`INSERT INTO identity_terminal_commands (tenant_id,identity_id,event_id,event_type,event_time,event_schema_version,event_payload,payload_sha256,request_binding,target_state)
		VALUES ($1,$2,gen_random_uuid(),'identity.revoked',now(),1,'{}',repeat('0',64),repeat('0',64),'revoked')`, h.tenant, revoked.ID)
	exec(`UPDATE identities SET attributes = jsonb_set(attributes, '{deployment_target_id}', '"44444444-4444-4444-4444-44444444cfff"')
		WHERE tenant_id = $1 AND id = $2`, h.tenant, homeless.ID)

	logged := &lockedLog{}
	srv := &Server{store: h.store, orch: h.orch, lifecycleRenewBefore: 24 * time.Hour, logger: slog.New(slog.NewTextHandler(logged, nil))}
	due := dispatcherCertificates(t, h)[0].NotAfter.Add(-12 * time.Hour)
	n, err := srv.queueTenantLifecycleRenewals(ctx, h.tenant, due.Add(24*time.Hour), due)
	if n != 1 || err == nil || !strings.Contains(err.Error(), "identity "+revoked.ID) || strings.Contains(err.Error(), healthy.ID) {
		t.Fatalf("queued = %d, report = %v", n, err)
	}
	if text := logged.String(); !strings.Contains(text, homeless.ID) || !strings.Contains(text, "destination_removed") {
		t.Fatalf("nothing says why the site without a destination waits: %s", text)
	}
	for id, want := range map[string]orchestrator.State{
		revoked.ID: orchestrator.StateDeployed, homeless.ID: orchestrator.StateDeployed, healthy.ID: orchestrator.StateRenewing,
	} {
		current, err := h.store.GetIdentity(ctx, h.tenant, id)
		if err != nil || current.Status != string(want) {
			t.Errorf("site %s is %q, want %q (%v)", current.Name, current.Status, want, err)
		}
	}
}
