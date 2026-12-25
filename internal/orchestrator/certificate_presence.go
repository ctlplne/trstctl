// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"log/slog"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// certificatePresenceNamespace derives the ID of a presence event from its content, so a repeated
// completion of one run records a change once.
var certificatePresenceNamespace = uuid.MustParse("0c7c2a7e-5d0e-4c57-9f0b-6a5f0d1d8a21")

// recordCertificatePresence follows a completed scan: certificates that no complete scan finds any
// more are out of use, and those that the run met again are in use. The change is an event of its
// own that takes the tenant's certificate order before it is appended, because a scan runs beside
// issuance. A failure is only logged. The scan itself is complete and must not run again for it,
// and the next scan of the same source finds the same difference.
func (o *Orchestrator) recordCertificatePresence(ctx context.Context, tenantID, runID string) {
	err := func() error {
		// Most runs change nothing, and a look costs no lock.
		var presence store.CertificatePresence
		if err := o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) (err error) {
			presence, err = o.store.CertificatePresenceAfterRunTx(ctx, tx, tenantID, runID)
			return err
		}); err != nil || presenceEmpty(presence) {
			return err
		}
		return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
			if err := o.store.LockCertificateMetadataOrderTx(ctx, tx, tenantID); err != nil {
				return err
			}
			// Read again under the order: another scan or a revocation may have ended first.
			presence, err := o.store.CertificatePresenceAfterRunTx(ctx, tx, tenantID, runID)
			if err != nil {
				return err
			}
			for !presenceEmpty(presence) {
				change := projections.CertificatePresenceChanged{RunID: runID}
				n := min(len(presence.NotFound), projections.MaxCertificatePresenceChanges)
				change.NotFound, presence.NotFound = presence.NotFound[:n], presence.NotFound[n:]
				m := min(len(presence.Replaced), projections.MaxCertificatePresenceChanges-n)
				change.Replaced, presence.Replaced = presence.Replaced[:m], presence.Replaced[m:]
				k := min(len(presence.InUse), projections.MaxCertificatePresenceChanges-n-m)
				change.InUse, presence.InUse = presence.InUse[:k], presence.InUse[k:]
				r := min(len(presence.ReplacedByScan), projections.MaxCertificatePresenceChanges-n-m-k)
				change.ReplacedByScan, presence.ReplacedByScan = presence.ReplacedByScan[:r], presence.ReplacedByScan[r:]
				raw, err := json.Marshal(change)
				if err != nil {
					return err
				}
				var recorded events.Event
				if err := o.emitPreparedTx(ctx, tx, events.Event{
					ID:   uuid.NewSHA1(certificatePresenceNamespace, append([]byte(tenantID+"\x00"), raw...)).String(),
					Type: projections.EventCertificatePresenceChanged, TenantID: tenantID, Data: raw,
				}, true, &recorded); err != nil {
					return err
				}
			}
			return nil
		})
	}()
	if err != nil {
		slog.Default().WarnContext(ctx, "a finished scan did not update which certificates are in use; the next scan of the same source does",
			slog.String("tenant_id", tenantID), slog.String("run_id", runID), slog.String("error", err.Error()))
	}
}

func presenceEmpty(p store.CertificatePresence) bool {
	return len(p.NotFound)+len(p.Replaced)+len(p.InUse)+len(p.ReplacedByScan) == 0
}
