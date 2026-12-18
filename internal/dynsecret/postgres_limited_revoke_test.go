// SPDX-License-Identifier: BUSL-1.1

package dynsecret

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// A PostgreSQL 16 issuer with CREATEROLE can administer the account it
// creates without inheriting that account's privileges. It cannot DROP OWNED.
func TestPostgresLeaseLimitedIssuerRevocation(t *testing.T) {
	ctx := t.Context()
	dsn, stop := startDynsecretPostgres(t)
	defer stop()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("open local PostgreSQL")
	}
	defer func() { _ = admin.Close(ctx) }()
	setup := func(sql string) {
		t.Helper()
		if _, e := admin.Exec(ctx, sql); e != nil {
			t.Fatalf("prepare local roles: %v", e)
		}
	}
	pw, err := randomSecretHex(24)
	if err != nil {
		t.Fatal("create issuer password")
	}
	defer secret.Wipe(pw)
	if err := createPostgresRole(ctx, admin, "orders_issuer", pw, "infinity"); err != nil {
		t.Fatal("create test issuer")
	}
	setup("ALTER ROLE orders_issuer WITH CREATEROLE NOSUPERUSER NOINHERIT")
	setup("CREATE SCHEMA reporting")
	setup("CREATE TABLE reporting.totals (paid integer)")
	setup("INSERT INTO reporting.totals VALUES (42)")
	setup("GRANT CONNECT ON DATABASE postgres TO orders_issuer WITH GRANT OPTION")
	setup("GRANT USAGE ON SCHEMA reporting TO orders_issuer WITH GRANT OPTION")
	setup("GRANT SELECT ON ALL TABLES IN SCHEMA reporting TO orders_issuer WITH GRANT OPTION")
	connInfo, err := checkedPostgresCredential([]byte(dsn), "orders_issuer", pw, "")
	if err != nil {
		t.Fatal("issuer configuration")
	}
	defer secret.Wipe(connInfo)
	b, err := NewPostgresBackend(PostgresConfig{DSN: connInfo, Database: "postgres", Schema: "reporting", UsernamePrefix: "orders"})
	if err != nil {
		t.Fatal("configure issuer")
	}
	defer b.Close()
	for _, tc := range []string{"issuer grants only", "unrelated dependency", "live session"} {
		t.Run(tc, func(t *testing.T) {
			ref, credential, err := b.Create(ctx, "reader")
			if err != nil {
				t.Fatalf("could not issue reader: %v", err)
			}
			defer secret.Wipe(credential)
			login := func() (*pgx.Conn, error) { return connectPostgresAdmin(ctx, credential, nil) }
			user, err := login()
			if err != nil {
				t.Fatal("initial login failed")
			}
			defer func() { _ = user.Close(ctx) }()
			var paid int
			if err := user.QueryRow(ctx, "SELECT paid FROM reporting.totals").Scan(&paid); err != nil || paid != 42 {
				t.Fatal("reader cannot query reporting schema")
			}
			if tc != "live session" {
				_ = user.Close(ctx)
			}
			if tc == "unrelated dependency" {
				setup("GRANT CREATE ON DATABASE postgres TO " + pgQuoteIdent(ref))
			}
			var inherited bool
			if err := admin.QueryRow(ctx, "SELECT pg_has_role('orders_issuer',$1::name,'USAGE')", ref).Scan(&inherited); err != nil || inherited {
				t.Fatal("fixture must have no inherited rights on issued login")
			}
			first := b.Revoke(ctx, ref)
			var reason interface{ SafeDeliveryClass() string }
			if tc == "live session" {
				if !errors.As(first, &reason) || reason.SafeDeliveryClass() != "postgres_session_termination_denied" {
					t.Errorf("session permission failure has no safe reason")
				}
			} else if errors.As(first, &reason) && reason.SafeDeliveryClass() == "postgres_session_termination_denied" {
				t.Error("unrelated cleanup failure blamed on active sessions")
			}
			if conn, err := login(); err == nil {
				_ = conn.Close(ctx)
				t.Fatal("revoked credential still starts a fresh session")
			}
			if tc == "issuer grants only" {
				if first != nil {
					t.Fatalf("cannot remove provider's own grants: %v", first)
				}
			} else {
				if first == nil {
					t.Fatal("cleanup reported success despite unresolved dependency or live session")
				}
				var enabled bool
				if err := admin.QueryRow(ctx, "SELECT rolcanlogin FROM pg_roles WHERE rolname=$1", ref).Scan(&enabled); err != nil || enabled {
					t.Fatal("incomplete cleanup must retain a disabled role")
				}
				if tc == "unrelated dependency" {
					setup("REVOKE CREATE ON DATABASE postgres FROM " + pgQuoteIdent(ref))
				} else {
					if err := user.Ping(ctx); err != nil {
						t.Fatal("expected a session the issuer was unable to end")
					}
					setup("GRANT pg_signal_backend TO orders_issuer WITH INHERIT TRUE")
				}
				if err := b.Revoke(ctx, ref); err != nil {
					t.Fatalf("retry after permission repair: %v", err)
				}
				if tc == "live session" && user.Ping(ctx) == nil {
					t.Fatal("session survived confirmed removal")
				}
			}
			var gone bool
			if err := admin.QueryRow(ctx, "SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=$1) AND NOT EXISTS (SELECT 1 FROM pg_stat_activity WHERE usename=$1)", ref).Scan(&gone); err != nil || !gone {
				t.Fatal("role or sessions remain after success")
			}
			if err := b.Revoke(ctx, ref); err != nil {
				t.Fatalf("repeat revocation: %v", err)
			}
		})
	}
}
