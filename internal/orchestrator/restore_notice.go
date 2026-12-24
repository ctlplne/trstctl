// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"trstctl.com/trstctl/internal/projections"
)

// AcknowledgeRestoreNotice records that the administrator who acts in ctx checked what the
// restore to cutAt undid.
func (o *Orchestrator) AcknowledgeRestoreNotice(ctx context.Context, tenantID string, cutAt, at time.Time) error {
	if tenantID == "" || cutAt.IsZero() {
		return errors.New("orchestrator: confirming a restore needs a tenant and the time of the backup")
	}
	raw, err := json.Marshal(projections.RestoreNoticeAcknowledged{CutAt: cutAt.UTC(), At: at.UTC()})
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventRestoreNoticeAcknowledged, tenantID, raw)
	return err
}
