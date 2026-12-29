// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
)

// EventRestoreNoticeAcknowledged records that an administrator checked what a restore from a
// backup undid. The administrator is the event's actor.
const EventRestoreNoticeAcknowledged = "platform.restore_notice_acknowledged"

// EventRestoreCompleted is the first record an organization's audit log gets after a restore.
// It names the cut: sequence numbers after the last record from before CutAt are given out
// again, so a system that keeps the stream tells the two apart by this record.
const EventRestoreCompleted = "platform.restore_completed"

// RestoreCompleted is the payload of platform.restore_completed.
type RestoreCompleted struct {
	CutAt      time.Time `json:"cut_at"`
	RestoredAt time.Time `json:"restored_at"`
}

// RestoreNoticeAcknowledged is the payload of platform.restore_notice_acknowledged. CutAt
// names the restore: the moment to which the deployment went back.
type RestoreNoticeAcknowledged struct {
	CutAt time.Time `json:"cut_at"`
	At    time.Time `json:"at"`
}

func init() {
	knownSchemaVersions[EventRestoreNoticeAcknowledged] = map[int]bool{1: true}
	knownSchemaVersions[EventRestoreCompleted] = map[int]bool{1: true}
}

func (p *Projector) applyRestoreNoticeTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	if e.Type == EventRestoreCompleted {
		return true, nil // audit only: the restore itself leaves the notice
	}
	if e.Type != EventRestoreNoticeAcknowledged {
		return false, nil
	}
	var pl RestoreNoticeAcknowledged
	if err := decode(e, &pl); err != nil {
		return true, err
	}
	return true, p.store.AcknowledgeRestoreNoticesTx(ctx, tx, e.TenantID, e.Actor.Subject, pl.CutAt, pl.At)
}

func restoreNoticePrivacyPolicies() map[string]events.PrivacyEventPolicy {
	const opaque = events.PrivacyFieldOpaqueExact
	return map[string]events.PrivacyEventPolicy{
		EventRestoreNoticeAcknowledged: privacyRules(privacyRule("/cut_at", opaque), privacyRule("/at", opaque)),
		EventRestoreCompleted:          privacyRules(privacyRule("/cut_at", opaque), privacyRule("/restored_at", opaque)),
	}
}
