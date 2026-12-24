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

// RestoreNoticeAcknowledged is the payload of platform.restore_notice_acknowledged. CutAt
// names the restore: the moment to which the deployment went back.
type RestoreNoticeAcknowledged struct {
	CutAt time.Time `json:"cut_at"`
	At    time.Time `json:"at"`
}

func init() {
	knownSchemaVersions[EventRestoreNoticeAcknowledged] = map[int]bool{1: true}
}

func (p *Projector) applyRestoreNoticeTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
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
	}
}
