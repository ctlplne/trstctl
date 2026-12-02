// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/storetest"
)

func TestOpenMigratedStoreCarriesVerifiedRewrapFleetCutover(t *testing.T) {
	admin := newServerTestStore(t)
	fixture := storetest.ProvisionRewrapCutover(t, admin, serverTestPostgresDSN(t))
	cfg := &config.Config{Postgres: config.Postgres{
		Mode: config.PostgresExternal, DSN: fixture.DSN,
		RewrapOldLoginRole:           fixture.Cutover.OldLoginRole,
		RewrapNewLoginRole:           fixture.Cutover.NewLoginRole,
		RewrapMaintenanceAttestation: fixture.Cutover.MaintenanceAttestation,
	}}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s, stop, err := openMigratedStore(t.Context(), cfg, logger, nil)
	if err != nil {
		t.Fatal(err)
	}
	if stop != nil {
		t.Cleanup(func() { _ = stop() })
	}
	t.Cleanup(s.Close)
	const tenantID = "49900000-0000-4000-8000-0000000000ca"
	if err := s.UpsertTenant(t.Context(), store.Tenant{TenantID: tenantID, Name: "cutover config fixture"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplicationSecretTenantEpoch(t.Context(), tenantID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BeginTenantApplicationSecretRewrap(t.Context(), tenantID, "migrate"); err != nil {
		t.Fatalf("runtime config did not carry the verified login cutover: %v", err)
	}
}

func TestRewrapCutoverFixtureKeepsUnrelatedLoginOutsidePeerMap(t *testing.T) {
	admin := newServerTestStore(t)
	fixture := storetest.ProvisionRewrapCutover(t, admin, serverTestPostgresDSN(t))
	role := "r2_other_" + uuid.NewString()[:8]
	quoted := pgx.Identifier{role}.Sanitize()
	if _, err := admin.SystemPool().Exec(t.Context(), "CREATE ROLE "+quoted+" LOGIN PASSWORD 'fixture-pass'"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.SystemPool().Exec(context.Background(), "DROP ROLE IF EXISTS "+quoted); err != nil {
			t.Errorf("drop unrelated test login: %v", err)
		}
	})
	dsn, err := url.Parse(fixture.DSN)
	if err != nil {
		t.Fatal(err)
	}
	dsn.User = url.UserPassword(role, "fixture-pass")
	conn, err := pgx.Connect(t.Context(), dsn.String())
	if conn != nil {
		_ = conn.Close(t.Context())
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "28000" {
		t.Fatalf("unrelated login must remain outside the private peer map, got %v", err)
	}
}
