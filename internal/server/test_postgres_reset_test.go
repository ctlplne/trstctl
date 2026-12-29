// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Membership claims are intentionally durable across a service restart,
// but a separate test must start with neither pending claims nor role grants.
func TestServerFixtureResetClearsMemberCommandsAndRoles(t *testing.T) {
	st := newServerTestStore(t)
	ctx := t.Context()
	const tenant = servedTestTenant
	now := time.Now().UTC().Truncate(time.Microsecond)
	event := func(kind string, data any) events.Event {
		t.Helper()
		body, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		return events.Event{ID: uuid.NewString(), TenantID: tenant, Type: kind, SchemaVersion: events.DefaultSchemaVersion, Time: now, Data: body}
	}
	update := event(projections.EventTenantMemberUpserted, projections.TenantMemberUpserted{Subject: "changing", Roles: []string{"viewer"}, Source: "manual"})
	if _, created, err := st.ClaimTenantMemberUpsertCommand(ctx, tenant, "changing", update, false); err != nil || !created {
		t.Fatalf("claim upsert created=%v err=%v", created, err)
	}
	if _, _, created, err := st.ClaimTenantMemberOffboardCommand(ctx, tenant, "leaving", func(count int) (events.Event, error) {
		return event(projections.EventTenantMemberOffboarded, projections.TenantMemberOffboarded{Subject: "leaving", OffboardedBy: "admin", Reason: "reset test", RevokedTokenCount: count}), nil
	}); err != nil || !created {
		t.Fatalf("claim offboarding created=%v err=%v", created, err)
	}
	if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		return st.ApplyTenantCustomRoleUpsertedTx(ctx, tx, store.TenantCustomRole{TenantID: tenant, Name: "reset-duty", Permissions: []string{"notifications:read"}, CreatedAt: now, UpdatedAt: now, EventSequence: 1})
	}); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		u, err := st.ListPendingTenantMemberUpsertCommands(ctx, tenant, 10)
		if err != nil {
			t.Fatal(err)
		}
		o, err := st.ListPendingTenantMemberOffboardCommands(ctx, tenant, 10)
		if err != nil {
			t.Fatal(err)
		}
		r, err := st.ListTenantCustomRoles(ctx, tenant, "reset-duty")
		if err != nil {
			t.Fatal(err)
		}
		if len(u) != want || len(o) != want || len(r) != want {
			t.Fatalf("member updates=%d offboardings=%d custom roles=%d, want %d each", len(u), len(o), len(r), want)
		}
	}
	check(1)
	resetServerTestStore(t, st)
	check(0)
}

func TestServerFixtureResetClearsLeaseAccess(t *testing.T) {
	st := newServerTestStore(t)
	ctx := t.Context()
	const leaseID = "repeatable-lease"
	if err := st.WithTenant(ctx, servedTestTenant, func(tx pgx.Tx) error {
		return st.ApplyDynamicSecretLeaseAccessTx(ctx, tx, store.DynamicSecretLeaseAccess{
			TenantID: servedTestTenant, LeaseID: leaseID, Provider: "pg", Status: store.DynamicSecretAccessResolved,
			TargetKind: "postgresql_database", TargetRef: "postgresql://first/db", CheckedAt: time.Now(),
		}, 1)
	}); err != nil {
		t.Fatal(err)
	}
	resetServerTestStore(t, st)
	observations, err := st.DynamicSecretLeaseAccessFor(ctx, servedTestTenant, []string{leaseID})
	if err != nil || len(observations) != 0 {
		t.Fatalf("fresh lease fixture has %d previous observations, error=%v", len(observations), err)
	}
}

func TestServerFixtureResetClearsMigrationRuns(t *testing.T) {
	st := newServerTestStore(t)
	ctx := t.Context()
	run := migration.Run{ID: "3501c227-0467-414c-9188-682bf367868b", Status: migration.RunComplete}
	if err := st.WithTenant(ctx, servedTestTenant, func(tx pgx.Tx) error {
		return st.ApplyMigrationRunRecordedTx(ctx, tx, servedTestTenant, run, 42, time.Now())
	}); err != nil {
		t.Fatal(err)
	}
	resetServerTestStore(t, st)
	runs, err := st.ListMigrationRuns(ctx, servedTestTenant, 1)
	if err != nil || len(runs) != 0 {
		t.Fatalf("fresh server fixture has %d previous migration runs, error=%v", len(runs), err)
	}
}

// A foreign key may be NULL. Its table can hold rows even when the referenced
// tenant table is empty. An empty table can also own an advanced sequence.
func TestServerFixtureResetClearsNullableChildrenAndUnusedSequences(t *testing.T) {
	st := newServerTestStore(t)
	ctx := t.Context()
	pool := st.SystemPool()
	if _, err := pool.Exec(ctx, `CREATE TABLE fixture_reset_nullable_child(
		id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
		tenant_id uuid REFERENCES tenants(tenant_id))`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := pool.Exec(ctx, `DROP TABLE fixture_reset_nullable_child`); err != nil {
			t.Error(err)
		}
	}()
	if _, err := pool.Exec(ctx, `INSERT INTO fixture_reset_nullable_child DEFAULT VALUES`); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	resetServerTestStore(t, st)
	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM fixture_reset_nullable_child`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("retained rows=%d error=%v", rows, err)
	}
	for range 3 {
		if _, err := pool.Exec(ctx, `SELECT setval(pg_get_serial_sequence('fixture_reset_nullable_child','id'),901,false)`); err != nil {
			t.Fatal(err)
		}
		resetServerTestStore(t, st)
		var next int64
		if err := pool.QueryRow(ctx, `SELECT nextval(pg_get_serial_sequence('fixture_reset_nullable_child','id'))`).Scan(&next); err != nil || next != 1 {
			t.Fatalf("next empty-table id=%d error=%v", next, err)
		}
	}
	t.Logf("four sparse fixture resets took %v", time.Since(start))
}

// PostgreSQL fires statement-level TRUNCATE triggers even on a heap that has
// never held a row. Keep all three temporary objects on one real connection.
func TestServerFixtureResetFiresTruncateTriggerOnEmptyTable(t *testing.T) {
	st := newServerTestStore(t)
	ctx := t.Context()
	err := pgx.BeginFunc(ctx, st.SystemPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `CREATE TEMP TABLE fixture_empty(id int) ON COMMIT DROP;
            CREATE TEMP TABLE fixture_trigger_result(id int) ON COMMIT DROP;
            CREATE FUNCTION pg_temp.note_fixture_reset() RETURNS trigger LANGUAGE plpgsql AS
            $$ BEGIN INSERT INTO pg_temp.fixture_trigger_result VALUES (1); RETURN NULL; END $$;
            CREATE TRIGGER note_fixture_reset AFTER TRUNCATE ON fixture_empty
            FOR EACH STATEMENT EXECUTE FUNCTION pg_temp.note_fixture_reset()`); err != nil {
			return err
		}
		if err := resetServerTestRelations(ctx, tx, "pg_temp.fixture_empty"); err != nil {
			return err
		}
		var fired int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM pg_temp.fixture_trigger_result").Scan(&fired); err != nil {
			return err
		}
		if fired != 1 {
			t.Errorf("empty table truncate trigger fired %d times, want 1", fired)
		}
		_, err := tx.Exec(ctx, "DROP TRIGGER note_fixture_reset ON fixture_empty; DROP FUNCTION pg_temp.note_fixture_reset()")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Future tenant tables can have no foreign key to tenants. Check a new one
// that does not appear in the explicit list of package fixture tables.
func TestServerFixtureResetClearsUnlinkedTenantTable(t *testing.T) {
	st := newServerTestStore(t)
	ctx := t.Context()
	pool := st.SystemPool()
	if _, err := pool.Exec(ctx, `CREATE TABLE fixture_reset_unlinked(tenant_id uuid PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := pool.Exec(ctx, `DROP TABLE fixture_reset_unlinked`); err != nil {
			t.Error(err)
		}
	}()
	if _, err := pool.Exec(ctx, `INSERT INTO fixture_reset_unlinked(tenant_id) VALUES ($1)`, servedTestTenant); err != nil {
		t.Fatal(err)
	}
	count := func(want int) {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM fixture_reset_unlinked WHERE tenant_id=$1`, servedTestTenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Fatalf("unlinked tenant rows=%d, want %d", n, want)
		}
	}
	count(1)
	// A reset requested for only a temporary table must leave the tenant row alone.
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `CREATE TEMP TABLE fixture_reset_scoped(id int) ON COMMIT DROP`); err != nil {
			return err
		}
		return resetServerTestRelations(ctx, tx, "pg_temp.fixture_reset_scoped")
	}); err != nil {
		t.Fatal(err)
	}
	count(1)
	resetServerTestStore(t, st)
	count(0)
}
