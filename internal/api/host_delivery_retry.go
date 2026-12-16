// SPDX-License-Identifier: BUSL-1.1
package api

import (
	"context"
	"errors"
	"net/http"

	"trstctl.com/trstctl/internal/store"
)

//trstctl:mutation
func (a *API) retryHostDelivery(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Idempotency-Key")
	a.mutateDurable(w, r, key, func(ctx context.Context, tenantID string) (int, any, error) {
		id := r.PathValue("id")
		var request store.HostDeliveryRetry
		if err := decodeJSON(r, &request); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if !validUUIDText(id) || !validUUIDText(request.IdentityID) || !validUUIDText(request.TargetID) || request.TargetRevision == "" || request.Attempt < 1 || request.Fingerprint == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "submit the complete retry object from the failed delivery receipt")
		}
		target, err := a.store.GetDeploymentTarget(ctx, tenantID, request.TargetID)
		if store.IsNotFound(err) {
			return 0, nil, errStatus(http.StatusConflict, store.ErrHostRetryChanged.Error())
		}
		if err != nil {
			return 0, nil, err
		}
		if err := a.requireTargetHostProfileUsable(ctx, tenantID, target, "retry this delivery"); err != nil {
			return 0, nil, err
		}
		if err := a.orch.RetryHostDelivery(ctx, tenantID, id, request); err != nil {
			if errors.Is(err, store.ErrHostRetryChanged) {
				return 0, nil, errStatus(http.StatusConflict, err.Error())
			}
			return 0, nil, err
		}
		return http.StatusAccepted, map[string]any{"receipt_id": id, "status": "queued", "retry": request}, nil
	})
}
