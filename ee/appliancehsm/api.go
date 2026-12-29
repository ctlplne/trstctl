// SPDX-License-Identifier: LicenseRef-trstctl-EE

package appliancehsm

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"
	"trstctl.com/trstctl/ee/appliancehsm/device"

	"trstctl.com/trstctl/internal/api"
)

var _ api.ApplianceHSMService = (*Service)(nil)

type list[T any] struct {
	Items []T `json:"items"`
}

type markRequest struct {
	TargetID  string `json:"target_id"`
	KeyObject string `json:"key_object"`
}

// ServeApplianceHSM implements api.ApplianceHSMService. The route has already
// checked the caller's permission.
func (s *Service) ServeApplianceHSM(a *api.API, op string, w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.Tenant(r)
	if !ok {
		a.WriteProblemUnauthorized(w)
		return
	}
	switch op {
	case "listApplianceHSMSupport":
		a.WriteJSON(w, http.StatusOK, list[device.Row]{Items: device.Table()})
	case "listApplianceHSMKeys":
		keys, err := s.Keys(r.Context(), tenantID)
		if err != nil {
			a.WriteError(w, err)
			return
		}
		if keys == nil {
			keys = []Key{}
		}
		a.WriteJSON(w, http.StatusOK, list[Key]{Items: keys})
	case "markApplianceHSMKeyRemoved":
		var req markRequest
		if err := api.DecodeJSONStrict(r, &req); err != nil {
			a.WriteError(w, err)
			return
		}
		a.MutateDurable(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, _ string) (int, any, error) {
			actor, err := api.AuthenticatedPrincipalSubject(ctx)
			if err != nil {
				return 0, nil, err
			}
			key, err := s.MarkRemoved(ctx, tenantID, req.TargetID, req.KeyObject, actor)
			if errors.Is(err, errNoSuchKey) {
				return 0, nil, api.ErrStatus(http.StatusNotFound, "No such key remains in a network HSM.")
			}
			return http.StatusOK, key, err
		})
	}
}

// Worker runs the sweep of one control plane.
type Worker struct {
	Logger *slog.Logger

	mu      sync.Mutex
	service *Service
}

// Use gives the worker the service once it exists.
func (w *Worker) Use(s *Service) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.service = s
}

func (w *Worker) get() *Service {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.service
}

// Name identifies the worker.
func (w *Worker) Name() string { return "appliance_hsm_keys" }

// Run sweeps every minute until ctx ends.
func (w *Worker) Run(ctx context.Context) error {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		if s := w.get(); s != nil {
			if err := s.Sweep(ctx); err != nil && w.Logger != nil && ctx.Err() == nil {
				w.Logger.Warn("the keys in appliance HSMs could not be looked after", slog.String("error", err.Error()))
			}
		}
	}
}
