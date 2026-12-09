// SPDX-License-Identifier: BUSL-1.1

package eventprivacy

import (
	"strings"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
)

const (
	ProviderErasureRequested = "provider.tenant_erasure.requested"
	ProviderErasureCompleted = "provider.tenant_erasure.completed"
	OffboardCompletionPrefix = "provider-offboard-completed-"
)

// OffboardConfirmation points to two source positions. The customer, caller,
// signed-in identity and request body stay in their original protected events.
type OffboardConfirmation struct {
	RequestSequence  uint64 `json:"request_sequence"`
	OffboardSequence uint64 `json:"offboard_sequence"`
}

func ParseOffboardConfirmation(event events.Event) (OffboardConfirmation, string, error) {
	var body OffboardConfirmation
	requestID, found := strings.CutPrefix(event.ID, OffboardCompletionPrefix)
	request, err := uuid.Parse(requestID)
	tenant, tenantErr := uuid.Parse(event.TenantID)
	if !found || err != nil || request == uuid.Nil || request.String() != requestID || tenantErr != nil ||
		tenant == uuid.Nil || tenant.String() != event.TenantID || event.Type != ProviderErasureCompleted || event.SchemaVersion != 2 ||
		event.Actor != nil || event.Protection != nil || event.SensitiveErased || decodeControl(event.Data, &body) != nil ||
		body.RequestSequence == 0 || body.OffboardSequence <= body.RequestSequence || (event.Sequence != 0 && event.Sequence <= body.OffboardSequence) {
		return OffboardConfirmation{}, "", ErrSource
	}
	return body, requestID, nil
}
