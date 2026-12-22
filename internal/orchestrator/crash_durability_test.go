// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	embeddedpostgres "trstctl.com/trstctl/third_party/embedded-postgres"
)

// crashingPostgres is a PostgreSQL of the test's own that loses what a crash loses: the
// log records that nobody waited for. Its background log writer is kept from hiding that.
type crashingPostgres struct {
	dir  string
	port int
}

func startCrashingPostgres(t *testing.T) *crashingPostgres {
	t.Helper()
	db := &crashingPostgres{dir: t.TempDir(), port: freePort()}
	pg := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().
		Version(embeddedpostgres.V16).
		Port(uint32(db.port)). // #nosec G115 -- a TCP port fits (CWE-190)
		RuntimePath(filepath.Join(db.dir, "rt")).
		DataPath(filepath.Join(db.dir, "data")).
		BinariesPath(filepath.Join(db.dir, "bin")).
		StartParameters(map[string]string{"wal_writer_delay": "10000ms"}).
		Logger(io.Discard).
		StartTimeout(60 * time.Second))
	if err := pg.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.control(context.Background(), "stop", "-m", "immediate") })
	return db
}

func (db *crashingPostgres) control(ctx context.Context, args ...string) error {
	args = append([]string{"-w", "-D", filepath.Join(db.dir, "data"), "-l", filepath.Join(db.dir, "crash.log")}, args...)
	out, err := exec.CommandContext(ctx, filepath.Join(db.dir, "bin", "bin", "pg_ctl"), args...).CombinedOutput() // #nosec G204 -- the test's own PostgreSQL binary and directory (CWE-78)
	if err != nil {
		return fmt.Errorf("pg_ctl %v: %w: %s", args, err, out)
	}
	return nil
}

func (db *crashingPostgres) crash(t *testing.T) {
	t.Helper()
	if err := db.control(t.Context(), "stop", "-m", "immediate"); err != nil {
		t.Fatal(err)
	}
}

func (db *crashingPostgres) restart(t *testing.T) {
	t.Helper()
	if err := db.control(t.Context(), "-o", fmt.Sprintf("-p %d -c wal_writer_delay=10000ms", db.port), "start"); err != nil {
		t.Fatal(err)
	}
}

func (db *crashingPostgres) open(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(t.Context(), fmt.Sprintf("postgres://postgres:postgres@localhost:%d/postgres", db.port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// Some commits of a command do not wait for the disk (store.LeaveFlushToCompletion).
// What makes that safe is that the commit which comes before anybody outside learns
// anything does wait, and carries all of them: a crash of PostgreSQL right after a
// caller was told, or while a receiver is being called, takes nothing back.
func TestWhatWasToldOutsideSurvivesAPostgreSQLCrash(t *testing.T) {
	if testing.Short() {
		t.Skip("starts and crashes a PostgreSQL of its own")
	}
	db := startCrashingPostgres(t)
	s := db.open(t)
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertTenant(t.Context(), store.Tenant{TenantID: tenantA, Name: "crash"}); err != nil {
		t.Fatal(err)
	}
	project := func(ctx context.Context, s *store.Store, name string) error {
		return s.WithTenantEvent(ctx, tenantA, func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO owners (id, tenant_id, kind, name) VALUES (gen_random_uuid(), $1, 'team', $2)`, tenantA, name)
			return err
		})
	}
	projected := func(s *store.Store, name string) (n int) {
		t.Helper()
		if err := s.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM owners WHERE name=$1`, name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// The caller was told, and PostgreSQL crashes at that moment.
	told, err := orchestrator.NewIdempotency(s).DoBound(store.LeaveFlushToCompletion(t.Context()), tenantA, "told", "binding",
		func(ctx context.Context) ([]byte, error) { return []byte("answer"), project(ctx, s, "told") })
	if err != nil || string(told) != "answer" {
		t.Fatalf("the command: %q, %v", told, err)
	}
	db.crash(t)
	db.restart(t)
	s = db.open(t)
	again, err := orchestrator.NewIdempotency(s).DoBound(t.Context(), tenantA, "told", "binding",
		func(context.Context) ([]byte, error) { return nil, errors.New("the command ran a second time") })
	if err != nil || string(again) != "answer" {
		t.Errorf("a retry after the crash got %q, %v; want the recorded answer", again, err)
	}
	if n := projected(s, "told"); n != 1 {
		t.Errorf("after the crash the command's change is there %d times, want once", n)
	}

	// A receiver is being called when PostgreSQL crashes: the attempt is on record.
	if err := s.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		_, err := orchestrator.NewOutbox(s).Enqueue(t.Context(), tx, orchestrator.Entry{TenantID: tenantA, Destination: "crash.receiver", Payload: []byte(`{}`), IdempotencyKey: "crash-attempt"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	called := false
	if n, err := orchestrator.NewOutbox(s).Dispatch(t.Context(), orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error {
		called = true
		db.crash(t)
		return nil
	})); err == nil {
		t.Errorf("a delivery whose database crashed reported %d deliveries", n)
	}
	db.restart(t)
	s = db.open(t)
	var status string
	var attempts, pending int
	if err := s.SystemPool().QueryRow(t.Context(), `SELECT status, attempts, cardinality(receiver_pending_ids) FROM outbox WHERE idempotency_key='crash-attempt'`).
		Scan(&status, &attempts, &pending); err != nil {
		t.Fatal(err)
	}
	if !called || status != "processing" || attempts != 1 || pending != 1 {
		t.Errorf("after the crash the attempt is %s, %d attempts, %d pending (called=%t); want processing, 1, 1", status, attempts, pending, called)
	}

	// The same crash does take back a change that nothing waited for, which is how this
	// test knows that the changes above were carried by a later commit.
	for attempt := 1; ; attempt++ {
		name := fmt.Sprintf("untold-%d", attempt)
		if err := project(store.LeaveFlushToCompletion(t.Context()), s, name); err != nil {
			t.Fatal(err)
		}
		db.crash(t)
		db.restart(t)
		s = db.open(t)
		if projected(s, name) == 0 {
			break
		}
		if attempt == 5 {
			t.Fatal("no crash ever took back a commit that did not wait: either every commit waits or this is no crash")
		}
	}
}
