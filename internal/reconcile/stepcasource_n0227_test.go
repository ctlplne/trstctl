// SPDX-License-Identifier: BUSL-1.1

package reconcile

import (
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestN0227StepCADSNRefusesPlaintextFallback pins that a remote DSN that can
// fall back to plaintext (disable, allow, or the default prefer) is refused,
// while require or stronger and loopback are accepted.
func TestN0227StepCADSNRefusesPlaintextFallback(t *testing.T) {
	for _, dsn := range []string{
		"postgres://u:p@db.example.com:5432/stepca",
		"postgres://u:p@db.example.com:5432/stepca?sslmode=prefer",
		"postgres://u:p@db.example.com:5432/stepca?sslmode=allow",
		"postgres://u:p@db.example.com:5432/stepca?sslmode=disable",
	} {
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		if err := requireStepCATLS(cfg); err == nil {
			t.Errorf("%s was accepted", dsn)
		}
	}
	for _, dsn := range []string{
		"postgres://u:p@db.example.com:5432/stepca?sslmode=require",
		"postgres://u:p@db.example.com:5432/stepca?sslmode=verify-full",
		"postgres://u:p@127.0.0.1:5432/stepca?sslmode=disable",
	} {
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		if err := requireStepCATLS(cfg); err != nil {
			t.Errorf("%s was refused: %v", dsn, err)
		}
	}
}
