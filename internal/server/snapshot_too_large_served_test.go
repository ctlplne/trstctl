// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// PostgreSQL ends one JSON document at 256 MB. Above that, every attempt read all rows for
// nothing, every five minutes, and an alert that nobody could clear called it a failure.
func TestServedSnapshotThatCannotFitIsNoFailure(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	if !h.srv.snapshotOnce(t.Context()) {
		t.Fatal("a snapshot of a small installation is reported as too large")
	}
	// Three certificate files of 45 MB, which JSON doubles, do what fifty thousand usual ones do.
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `INSERT INTO certificates (id, tenant_id, subject, issuer, serial, fingerprint, status, certificate_pem)
			SELECT gen_random_uuid(), $1, 'CN=large', 'CA', n::text, 'large-'||n, 'active', convert_to(repeat('x', 45000000), 'UTF8') FROM generate_series(1, 3) n`, h.tenant)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.proj.Snapshot(t.Context()); !errors.Is(err, store.ErrSnapshotTooLarge) {
		t.Fatalf("the snapshot ends with %v; want ErrSnapshotTooLarge", err)
	}
	if h.srv.snapshotOnce(t.Context()) {
		t.Error("the worker would try again after the usual interval")
	}
	var metrics strings.Builder
	if err := h.srv.registry.WriteProm(&metrics); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"trstctl_read_model_snapshot_too_large 1", "trstctl_read_model_snapshot_failures_total 0"} {
		if !strings.Contains(metrics.String(), line+"\n") {
			t.Errorf("the metrics do not say %q", line)
		}
	}
}
