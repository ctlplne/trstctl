//go:build !trstctl_core

// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"io"
	"net"
	"sort"
	"strconv"
	"testing"
	"time"

	embeddedpostgres "trstctl.com/trstctl/third_party/embedded-postgres"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/store"
)

// keptByOffboarding names the tables with a tenant_id column that an offboard
// does not delete from, each with the reason. A new table with a tenant_id is
// erased by core (store.TenantScopedTables), by the projection that owns it, or
// is named here.
var keptByOffboarding = map[string]string{
	"ca_signer_handle_claims": "a fixed system partition with no customer rows; the offboard retires the ownership fields",
	"oidc_logout_receipts":    "a fixed sign-in partition; a late provider logout must stay refused",
	"certificates":            "deleted only when the tenant has one, so that no empty write mark is left",
}

func TestOffboardingReachesEveryTenantTable(t *testing.T) {
	ctx := events.ContextWithActor(t.Context(), events.Actor{Subject: "customer-admin", Roles: []string{"admin"}})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pg := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().Ephemeral().Version(embeddedpostgres.V16).
		Port(uint32(port)).RuntimePath(dir + "/rt").DataPath(dir + "/data").BinariesPath(dir + "/bin"). // #nosec G115 -- a TCP port fits (CWE-190)
		Logger(io.Discard).StartTimeout(90 * time.Second))
	if err := pg.Start(); err != nil {
		t.Fatalf("start PostgreSQL: %v", err)
	}
	t.Cleanup(func() { _ = pg.Stop() })
	st, err := store.Open(ctx, "postgres://postgres:postgres@127.0.0.1:"+strconv.Itoa(port)+"/postgres")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	for _, migrations := range extraMigrationSources() {
		st.WithExtraMigrations(migrations)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })

	// Every family and edition attaches exactly as the program does it.
	deps := &server.Deps{Store: st, Log: log}
	if err := attachAll(ctx, &config.Config{}, nil, commercialLicense(t, license.TierProvider), deps); err != nil {
		t.Fatal(err)
	}
	projector := projections.New(st, deps.LicensedProjectionOptions...)

	// A statement trigger fires even when no row matches, so it shows which
	// tables the erasure reaches without filling each one.
	exec := func(sql string) {
		t.Helper()
		if _, err := st.SystemPool().Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`CREATE TABLE erasure_reach (table_name text NOT NULL)`)
	exec(`CREATE FUNCTION record_erasure_reach() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS
		$$ BEGIN INSERT INTO public.erasure_reach VALUES (TG_TABLE_NAME); RETURN NULL; END $$`)
	rows, err := st.SystemPool().Query(ctx, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped
		WHERE n.nspname = 'public' AND c.relkind IN ('r','p') AND NOT c.relispartition ORDER BY c.relname`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	rows.Close()
	for _, table := range tables {
		exec(`CREATE TRIGGER record_erasure_reach AFTER DELETE ON ` + table + ` FOR EACH STATEMENT EXECUTE FUNCTION record_erasure_reach()`)
	}

	tenantID := "7c0d0d7e-6c51-4a57-9a0e-1a3f1c7b9e21"
	payload := []byte(`{"name":"Leaving"}`)
	registration, err := orchestrator.ExecuteTenantRegistration(ctx, log, st, projector, orchestrator.NewIdempotency(st),
		orchestrator.TenantRegistrationCommand{TenantID: tenantID, Name: "Leaving", IdempotencyKey: "register", RequestMaterial: payload,
			PayloadAt: func(time.Time) ([]byte, error) { return payload, nil }})
	if err != nil {
		t.Fatal(err)
	}
	orch := orchestrator.NewOrchestrator(log, st, nil, orchestrator.WithProjector(projector))
	exec(`TRUNCATE erasure_reach`)
	if _, err := orch.OffboardTenant(context.WithoutCancel(ctx), orchestrator.TenantOffboardCommand{TenantID: tenantID, RegistrationIdentity: registration.ID}); err != nil {
		t.Fatalf("offboard with every extension attached: %v", err)
	}
	reached := map[string]bool{}
	found, err := st.SystemPool().Query(ctx, `SELECT DISTINCT table_name FROM erasure_reach`)
	if err != nil {
		t.Fatal(err)
	}
	for found.Next() {
		var name string
		if err := found.Scan(&name); err != nil {
			t.Fatal(err)
		}
		reached[name] = true
	}
	found.Close()
	var missed []string
	for _, table := range tables {
		if !reached[table] && keptByOffboarding[table] == "" {
			missed = append(missed, table)
		}
	}
	sort.Strings(missed)
	if len(missed) != 0 {
		t.Fatalf("offboarding never deletes from %d of %d tables with a tenant_id: %v", len(missed), len(tables), missed)
	}
}
