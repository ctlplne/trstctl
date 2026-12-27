// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// A restore gives out audit sequence numbers again. The first start says so in the audit log
// of every organization, naming the cut, and says it once.
func TestServedRestoreIsNamedInTheAuditLog(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	cut := time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)
	if _, err := h.store.SystemPool().Exec(ctx, `INSERT INTO trstctl_recovery.restore_notices (tenant_id, operation_id, cut_at)
		VALUES ($1::uuid, '49900000-0000-4000-8000-0000000000c9'::uuid, $2)`, h.tenant, cut); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	warnOfRestore(ctx, h.store, h.log, logger)
	warnOfRestore(ctx, h.store, h.log, logger)
	var records []projections.RestoreCompleted
	if err := h.log.Replay(ctx, 0, func(e events.Event) error {
		if e.Type != projections.EventRestoreCompleted || e.TenantID != h.tenant {
			return nil
		}
		var record projections.RestoreCompleted
		if err := json.Unmarshal(e.Data, &record); err != nil {
			return err
		}
		records = append(records, record)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || !records[0].CutAt.Equal(cut) || records[0].RestoredAt.IsZero() {
		t.Fatalf("restore records = %+v", records)
	}
}
