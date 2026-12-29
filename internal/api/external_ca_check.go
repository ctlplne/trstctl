// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// ExternalCACheckStep is one thing a connection check asked the CA.
type ExternalCACheckStep struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// ExternalCACheckResult is the outcome of one connection check. A check issues
// nothing.
type ExternalCACheckResult struct {
	ID        string                `json:"id"`
	OK        bool                  `json:"ok"`
	CheckedAt time.Time             `json:"checked_at"`
	Steps     []ExternalCACheckStep `json:"steps"`
}

// ExternalCACheckService verifies a configured CA's address, trust and
// credentials without issuing.
type ExternalCACheckService interface {
	CheckExternalCA(ctx context.Context, tenantID, id, idempotencyKey string) (ExternalCACheckResult, error)
}

// ExternalCALastAnswer is when a CA last answered, and to what.
type ExternalCALastAnswer struct {
	To     string    `json:"to"`
	OK     bool      `json:"ok"`
	Reason string    `json:"reason,omitempty"`
	At     time.Time `json:"at"`
}

//trstctl:mutation
func (a *API) checkExternalCA(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := strings.TrimSpace(r.PathValue("id"))
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	binding, err := mutationRequestRouteBinding(principal, r.Method, r.URL.EscapedPath(), r.URL.RawQuery, crypto.SHA256Hex(nil))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateDurableBound(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		service, ok := a.externalCAs.(ExternalCACheckService)
		if !ok {
			return 0, nil, ErrExternalCAUnavailable
		}
		result, err := service.CheckExternalCA(ctx, tenantID, id, idempotencyKey)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, result, nil
	})
}
