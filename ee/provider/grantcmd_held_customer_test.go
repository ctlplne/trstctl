// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/eventstest"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	corestore "trstctl.com/trstctl/internal/store"
)

// A grant made on the host over a customer that its own people hold needs a reason, ends in
// their history (which their Home page reads) and queues a notice to them. A retry adds none.
func TestGrantCommandOnAHeldCustomerTellsTheCustomer(t *testing.T) {
	ctx := t.Context()
	st := openProviderStore(t)
	truncateProviderAuthority(t, st)
	natsConfig := config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true}
	customer := CustomerID("held-customer")
	setup, err := eventstest.OpenFixture(ctx, natsConfig)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tenant := Tenant{ID: customer, Slug: "held-customer", Name: "Held customer", Status: TenantActive, CreatedAt: now, UpdatedAt: now}
	if _, err := NewAuthorityRuntime(st, setup).Mutations.Append(ctx, "provision-held", AuditTenantProvisioned, customer,
		AuthorityEvent{Tenant: &tenant, EffectiveAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := setup.Close(); err != nil {
		t.Fatal(err)
	}
	if err := st.WithTenant(ctx, customer, func(tx pgx.Tx) error {
		return st.ApplyTenantMemberUpsertedTx(ctx, tx, corestore.TenantMember{TenantID: customer, Subject: "boss",
			Email: "boss@customer.example", Roles: []string{"admin"}, Source: "local"})
	}); err != nil {
		t.Fatal(err)
	}
	args := []string{"-operator", "operator-7", "-customer", customer, "-operations", "read",
		"-granted-by", "platform-admin", "-idempotency-key", "held-1"}
	run := func(args []string) error {
		var stdout, stderr bytes.Buffer
		return RunGrantCommand(ctx, providerTestDSN, natsConfig, args, &stdout, &stderr)
	}
	if err := run(args); err == nil || !strings.Contains(err.Error(), "Add -reason") {
		t.Fatalf("a grant without a reason = %v", err)
	}
	args = append(args, "-reason", "quarterly review")
	for range 2 {
		if err := run(args); err != nil {
			t.Fatal(err)
		}
	}

	log, err := eventstest.OpenFixture(ctx, natsConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	var history []string
	if err := log.Replay(ctx, 0, func(e events.Event) error {
		if e.TenantID == customer && e.Type == projections.EventProviderHostAction && e.Actor != nil {
			history = append(history, e.Actor.Subject+" "+string(e.Data))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || !strings.HasPrefix(history[0], "platform-admin (provider) ") ||
		!strings.Contains(history[0], projections.HostActionGrant) ||
		!strings.Contains(history[0], "quarterly review") {
		t.Fatalf("history = %q", history)
	}
	var notices int
	if err := st.SystemPool().QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1
		AND idempotency_key LIKE 'provider:host-grant:%'
		AND convert_from(payload, 'UTF8') LIKE '%quarterly review%'`, customer).Scan(&notices); err != nil {
		t.Fatal(err)
	}
	if notices != 1 {
		t.Fatalf("notices to the customer = %d", notices)
	}
}
