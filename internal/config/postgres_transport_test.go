// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

// C0396: an external PostgreSQL DSN that a network attacker can downgrade to plaintext
// (sslmode disable, allow, prefer, or unset) is refused for any non-loopback host.
func TestExternalPostgresDSNRequiresTLSOffLoopback(t *testing.T) {
	refused := []string{
		"postgres://u:p@db.internal:5432/trstctl?sslmode=disable",
		"postgres://u:p@db.internal:5432/trstctl?sslmode=allow",
		"postgres://u:p@db.internal:5432/trstctl?sslmode=prefer",
		"postgres://u:p@db.internal:5432/trstctl",
		"host=db.internal user=u dbname=trstctl",
		"postgres://u:p@10.0.0.7/trstctl?sslmode=disable",
	}
	for _, dsn := range refused {
		err := (Postgres{Mode: PostgresExternal, DSN: dsn}).ValidateTransport()
		if err == nil || !strings.Contains(err.Error(), "unencrypted") {
			t.Errorf("%q: err = %v, want a plaintext refusal", dsn, err)
		}
	}
	accepted := []string{
		"postgres://u:p@db.internal:5432/trstctl?sslmode=require",
		"postgres://u:p@db.internal:5432/trstctl?sslmode=verify-ca&sslrootcert=/etc/ca.pem",
		"postgres://u:p@db.internal:5432/trstctl?sslmode=verify-full&sslrootcert=/etc/ca.pem",
		"postgres://u:p@127.0.0.1:5432/trstctl?sslmode=disable",
		"postgres://u:p@localhost/trstctl",
		"postgres://u:p@[::1]:5432/trstctl?sslmode=prefer",
		"host=/var/run/postgresql user=u dbname=trstctl sslmode=disable",
	}
	for _, dsn := range accepted {
		if err := (Postgres{Mode: PostgresExternal, DSN: dsn}).ValidateTransport(); err != nil {
			t.Errorf("%q: unexpected refusal %v", dsn, err)
		}
	}
	if err := (Postgres{Mode: PostgresExternal, DSN: refused[0], AllowPlaintext: true}).ValidateTransport(); err != nil {
		t.Errorf("allow_plaintext did not permit an evaluation DSN: %v", err)
	}
}

func TestLoadRefusesAPlaintextExternalPostgresDSN(t *testing.T) {
	env := map[string]string{ // #nosec G101 -- fixture DSN, not a credential (CWE-798)
		"TRSTCTL_POSTGRES_MODE": "external",
		"TRSTCTL_POSTGRES_DSN":  "postgres://u:p@db.internal:5432/trstctl?sslmode=disable",
	}
	if _, err := Load(func(k string) string { return env[k] }); err == nil || !strings.Contains(err.Error(), "postgres.dsn") || !strings.Contains(err.Error(), "unencrypted") {
		t.Fatalf("Load = %v, want the plaintext DSN refused", err)
	}
}
