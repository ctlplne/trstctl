// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// RequestOfflineBreakglassRevocation records that a person wants a reconciled emergency
// certificate revoked. A repeat records the same event.
func (o *Orchestrator) RequestOfflineBreakglassRevocation(ctx context.Context, tenantID string, asked projections.BreakglassOfflineRevocationRequested) error {
	if o == nil || o.log == nil || o.store == nil {
		return errors.New("emergency certificate revocation is not configured")
	}
	raw, err := json.Marshal(asked)
	if err != nil {
		return err
	}
	id := uuid.NewSHA1(uuid.NameSpaceOID, []byte("breakglass-offline-revocation\x00"+tenantID+"\x00"+asked.RequestID)).String()
	_, err = o.emitPrepared(ctx, events.Event{ID: id, TenantID: tenantID, Type: projections.EventBreakglassOfflineRevocationRequested, Data: raw})
	return err
}
