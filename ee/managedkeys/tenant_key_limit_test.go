// SPDX-License-Identifier: LicenseRef-trstctl-EE

package managedkeys

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/server"
)

// C0080: a tenant that already holds its share of a provider's key space is
// refused before a command exists: no event, no outbox row, nothing for the
// signer to do. Its earlier request still replays, and another tenant sharing
// the provider is not affected.
func TestDurableGenerateStopsAtTheTenantKeyLimitC0080(t *testing.T) {
	ctx := context.Background()
	st := openDatesStore(t)
	const (
		tenant  = "11111111-2222-4333-8444-c0080c008001"
		other   = "11111111-2222-4333-8444-c0080c008002"
		binding = "7de7890fd3d4a5d98398c6c3c5af8c08e07fc174e7e1f071f9f5496c097e47d0"
	)
	for _, id := range []string{tenant, other} {
		if _, err := st.SystemPool().Exec(ctx, `INSERT INTO tenants (tenant_id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, "c0080 "+id); err != nil {
			t.Fatalf("register tenant: %v", err)
		}
	}
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true}, events.WithRequiredPrivacyEventPolicies())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	selection := SelectionFromConfig(config.ManagedKeys{Enabled: true, Provider: "tpm2", TenantKeyLimits: map[string]int{"tpm2": 2}})
	built, err := NewDurableFactory(selection)(server.ManagedKeyServiceDeps{
		Store: st, Log: log, Idempotency: orchestrator.NewIdempotency(st), ApprovalChecker: refuseDestructive{}})
	if err != nil {
		t.Fatal(err)
	}
	svc := built.(*durableService)
	svc.waitDuration = time.Millisecond
	commands := func(tenantID string) (operations, outbox int) {
		t.Helper()
		if err := st.SystemPool().QueryRow(ctx,
			`SELECT (SELECT count(*) FROM managed_key_operations WHERE tenant_id = $1),
			        (SELECT count(*) FROM outbox WHERE tenant_id = $1)`, tenantID).Scan(&operations, &outbox); err != nil {
			t.Fatal(err)
		}
		return operations, outbox
	}
	queued := func(tenantID, key string) {
		t.Helper()
		// No signer runs here, so an admitted generation stays queued and the
		// service reports it as still pending.
		if _, err := svc.Generate(ctx, tenantID, "", crypto.ECDSAP256, key, binding); err == nil || errors.Is(err, api.ErrManagedKeyLimitReached) {
			t.Fatalf("generation %s = %v, want an admitted, pending command", key, err)
		}
	}
	queued(tenant, "c0080-1")
	queued(tenant, "c0080-2")
	if _, err := svc.Generate(ctx, tenant, "", crypto.ECDSAP256, "c0080-3", binding); !errors.Is(err, api.ErrManagedKeyLimitReached) {
		t.Fatalf("a third generation for a limit of two = %v, want ErrManagedKeyLimitReached", err)
	}
	refusedOperation, err := durableOperationID(tenant, "c0080-3")
	if err != nil {
		t.Fatal(err)
	}
	refusedEvent := uuid.NewSHA1(uuid.NameSpaceOID, []byte("managed-key-command\x00"+tenant+"\x00"+refusedOperation)).String()
	_, appended, err := log.EventByID(ctx, refusedEvent)
	if operations, outbox := commands(tenant); err != nil || appended || operations != 2 || outbox != 2 {
		t.Fatalf("the refused generation left a command: event=%t operations=%d outbox=%d err=%v", appended, operations, outbox, err)
	}
	// The same request again is still refused; the admitted ones still replay.
	if _, err := svc.Generate(ctx, tenant, "", crypto.ECDSAP256, "c0080-3", binding); !errors.Is(err, api.ErrManagedKeyLimitReached) {
		t.Fatalf("the refused request, retried = %v", err)
	}
	queued(tenant, "c0080-1")
	queued(other, "c0080-other-1")
	if operations, _ := commands(tenant); operations != 2 {
		t.Fatalf("a replay created a command: %d", operations)
	}
}
