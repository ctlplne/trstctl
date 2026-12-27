// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// RecordInstallationRetry ends the failed job of a first installation, so that a new one
// can be queued. A repeat of one request records it once.
func (o *Orchestrator) RecordInstallationRetry(ctx context.Context, tenantID, identityID string, jobID int64, requestKey, reason string) error {
	data, err := json.Marshal(projections.InstallationRetryRequested{IdentityID: identityID,
		OutboxRef: projections.EventOutboxRef(tenantID, jobID), Reason: reason})
	if err != nil {
		return err
	}
	id := uuid.NewSHA1(uuid.NameSpaceOID, []byte("installation-retry\x00"+tenantID+"\x00"+identityID+"\x00"+requestKey)).String()
	_, err = o.emitPrepared(ctx, events.Event{ID: id, Type: projections.EventInstallationRetryRequested, TenantID: tenantID, Data: data})
	return err
}
