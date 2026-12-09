// SPDX-License-Identifier: BUSL-1.1

package serving

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/store"
)

// Databases gives each test a separately migrated database. A package's TestMain
// uses Run so fuzz-only and parser-only invocations start no database at all.
type Databases struct {
	once  sync.Once
	root  string
	admin string
	stop  func() error
	err   error
}

func (db *Databases) Run(m *testing.M) int {
	code := m.Run()
	if db.stop != nil {
		if err := db.stop(); err != nil {
			fmt.Fprintln(os.Stderr, "stop package test PostgreSQL:", err)
			return 1
		}
	}
	if db.root != "" && db.err == nil {
		if err := os.RemoveAll(db.root); err != nil {
			fmt.Fprintln(os.Stderr, "remove owned test PostgreSQL:", err)
			return 1
		}
	}
	return code
}

func (db *Databases) start() {
	// External platforms can supply a disposable PostgreSQL administrator URL.
	// Never use the control plane's configured production database.
	db.admin = os.Getenv("TRSTCTL_TEST_POSTGRES_ADMIN_URL")
	if db.admin != "" {
		return
	}
	db.root, db.err = os.MkdirTemp("", "trstctl-package-pg-")
	if db.err == nil {
		db.admin, db.stop, db.err = server.StartPinnedBundledPostgres(db.root, 0)
	}
}

// Open creates a random database, registers cleanup and migrates it before use.
// A caller-provided administrator connection is used only to create/drop that
// owned database. Replays and tests cannot read another fixture's state.
func (db *Databases) Open(t testing.TB) *store.Store {
	t.Helper()
	db.once.Do(db.start)
	if db.err != nil {
		t.Fatalf("start test PostgreSQL (a disposable external cluster can use TRSTCTL_TEST_POSTGRES_ADMIN_URL): %v", db.err)
	}
	target, err := url.Parse(db.admin)
	if err != nil || (target.Scheme != "postgres" && target.Scheme != "postgresql") {
		t.Fatal("test PostgreSQL requires a postgres:// administrator URL")
	}
	name := "trstctl_test_" + uuid.NewString()
	admin, err := pgx.Connect(t.Context(), db.admin)
	if err != nil {
		t.Fatal("cannot connect to the test PostgreSQL administrator")
	}
	identifier := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(t.Context(), "CREATE DATABASE "+identifier); err != nil {
		_ = admin.Close(context.Background())
		t.Fatalf("create isolated test database: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, dropErr := admin.Exec(ctx, "DROP DATABASE "+identifier)
		if err := errors.Join(dropErr, admin.Close(ctx)); err != nil {
			t.Errorf("close owned test database: %v", err)
		}
	})
	target.Path, target.RawPath = "/"+name, ""
	query := target.Query()
	query.Del("dbname")
	query.Del("database")
	target.RawQuery = query.Encode()
	st, err := store.Open(t.Context(), target.String())
	if err != nil {
		t.Fatal("cannot open the isolated test database")
	}
	t.Cleanup(st.Close)
	var connected string
	if err := st.SystemPool().QueryRow(t.Context(), "SELECT current_database()").Scan(&connected); err != nil || connected != name {
		t.Fatal("test PostgreSQL did not connect to the newly created database")
	}
	if err := st.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	return st
}

// TenantLog opens the installed admission path in an isolated store and records
// the tenant's real registration before any protocol can produce audit events.
func (db *Databases) TenantLog(t testing.TB, tenantID string) *events.Log {
	t.Helper()
	st := db.Open(t)
	log, _ := NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true}).Open(t)
	orch := orchestrator.NewOrchestrator(log, st, nil)
	if err := orch.RegisterTenant(t.Context(), tenantID, "Protocol enrollment", "register-tenant"); err != nil {
		t.Fatal(err)
	}
	return log
}
