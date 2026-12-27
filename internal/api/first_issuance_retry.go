// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

type FirstIssuanceRetryReadiness struct {
	VaultRefusalSHA256 string `json:"vault_refusal_sha256,omitempty"`
	Allowed            bool   `json:"allowed"`
	Reason             string `json:"reason"`
}

type FirstIssuanceRetryService interface {
	RetryFirstIssuance(context.Context, string, string, string, string, string) (store.FirstIssuanceRetryReceipt, error)
	FirstIssuanceRetryReadiness(context.Context, string, string, string) (FirstIssuanceRetryReadiness, error)
}

func WithFirstIssuanceRetry(service FirstIssuanceRetryService) Option {
	return func(c *config) { c.firstIssuanceRetry = service }
}

type vaultRefusalService interface {
	RetryAfterVaultRefusal(context.Context, string, string, string, string, string, string) (store.FirstIssuanceRetryReceipt, error)
}

type firstIssuanceRetryRequest struct {
	RequestKey         string `json:"request_key"`
	Reason             string `json:"reason"`
	VaultRefusalSHA256 string `json:"vault_refusal_sha256,omitempty"`
	// ConfirmedCertificate answers the question about a certificate on the destination.
	ConfirmedCertificate string `json:"confirmed_certificate_sha256,omitempty"`
}

type firstIssuanceRetryResponse struct {
	IdentityID   string `json:"identity_id"`
	RequestKey   string `json:"request_key"`
	RetryEventID string `json:"retry_event_id"`
	State        string `json:"state"`
	Attempts     int    `json:"attempts"`
	AttemptGrant int    `json:"attempt_grant"`
}

func canRetryVaultSigning(ctx context.Context, tenantID string) bool {
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	scope := authz.Scope{TenantID: tenantID}
	return ok && principal.Can(authz.IdentitiesWrite, scope) && principal.Can(authz.CertsIssue, scope)
}

//trstctl:mutation
func (a *API) retryFirstIssuance(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	var req firstIssuanceRetryRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	req.RequestKey, req.Reason = strings.TrimSpace(req.RequestKey), strings.TrimSpace(req.Reason)
	// request_key may be empty after a refused certificate: the identity's note
	// names the order.
	if len(req.RequestKey) > 256 || req.Reason == "" || len(req.Reason) > 1024 {
		a.writeError(w, errStatus(http.StatusBadRequest, "reason (at most 1024 bytes) is required; request_key is at most 256 bytes"))
		return
	}
	if pin := req.VaultRefusalSHA256; pin != "" {
		tenantID, ok := a.tenant(r)
		if !ok || !canRetryVaultSigning(r.Context(), tenantID) {
			a.writeError(w, errStatus(http.StatusForbidden, "a new signing attempt requires identity write and certificate issuance permissions"))
			return
		}
		if len(pin) != 64 || strings.ToLower(pin) != pin {
			a.writeError(w, errStatus(http.StatusBadRequest, "review the Vault refusal again before requesting signing"))
			return
		}
		if _, e := hex.DecodeString(pin); e != nil {
			a.writeError(w, errStatus(http.StatusBadRequest, "review the Vault refusal again before requesting signing"))
			return
		}
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	canonical, err := json.Marshal(req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	binding, err := mutationRequestRouteBinding(principal, r.Method, r.URL.EscapedPath(), r.URL.RawQuery, crypto.SHA256Hex(canonical))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateDurableBound(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.firstIssuanceRetry == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "issuance recovery is not configured")
		}
		var receipt store.FirstIssuanceRetryReceipt
		var err error
		if req.VaultRefusalSHA256 == "" {
			if err := a.answerBeforeInstallRetry(ctx, tenantID, r.PathValue("id"), idempotencyKey, req.ConfirmedCertificate); err != nil {
				return 0, nil, err
			}
		}
		if req.VaultRefusalSHA256 != "" {
			service, ok := a.firstIssuanceRetry.(vaultRefusalService)
			if !ok {
				return 0, nil, errStatus(http.StatusConflict, "signing after a Vault refusal is unavailable")
			}
			receipt, err = service.RetryAfterVaultRefusal(ctx, tenantID, r.PathValue("id"), req.RequestKey, idempotencyKey, req.Reason, req.VaultRefusalSHA256)
		} else {
			receipt, err = a.firstIssuanceRetry.RetryFirstIssuance(ctx, tenantID, r.PathValue("id"), req.RequestKey, idempotencyKey, req.Reason)
		}
		if errors.Is(err, store.ErrIssuanceRetryUnavailable) {
			return 0, nil, errStatusFrom(http.StatusConflict, err)
		}
		if err != nil {
			return 0, nil, err
		}
		return http.StatusAccepted, firstIssuanceRetryResponse{
			IdentityID: receipt.IdentityID, RequestKey: receipt.RequestKey, RetryEventID: receipt.EventID,
			State: "pending", Attempts: receipt.Attempts, AttemptGrant: 1,
		}, nil
	})
}
