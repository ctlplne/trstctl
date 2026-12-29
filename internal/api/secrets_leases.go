// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/leaseworker"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

type dynamicLeaseIssueRequest struct {
	Provider           string `json:"provider"`
	Role               string `json:"role"`
	TTLSeconds         int    `json:"ttl_seconds"`
	PreviewFingerprint string `json:"preview_fingerprint,omitempty"`
}

type dynamicLeaseRenewRequest struct {
	ExtendSeconds int `json:"extend_seconds"`
}

type dynamicLeaseResponse struct {
	ID              string          `json:"id"`
	Provider        string          `json:"provider"`
	Role            string          `json:"role"`
	State           string          `json:"state"`
	Credential      secretJSONBytes `json:"credential,omitempty"`
	IssuedAt        time.Time       `json:"issued_at"`
	ExpiresAt       time.Time       `json:"expires_at"`
	HardExpiresAt   *time.Time      `json:"hard_expires_at,omitempty"`
	NativeExpiresAt *time.Time      `json:"native_expires_at,omitempty"`
	// NativeExpiryKind names whose native expiry NativeExpiresAt is: an AWS
	// STS session, an OAuth access token or a GitHub App installation token
	// (OD-5).
	NativeExpiryKind string `json:"native_expiry_kind,omitempty"`
	// RoleChaining: the AWS STS session was issued able to assume other
	// roles, so NativeExpiresAt is an hour past its own expiry (N3-L3).
	RoleChaining bool `json:"role_chaining,omitempty"`
	// RequestedBy is the subject whose request opened the lease (G1-L1).
	RequestedBy           string     `json:"requested_by,omitempty"`
	RevocationStatus      string     `json:"revocation_status,omitempty"`
	RevokedAt             *time.Time `json:"revoked_at,omitempty"`
	RevocationCompletedAt *time.Time `json:"revocation_completed_at,omitempty"`
	// RevocationMethod is how an AWS STS lease's session (N3) or a GitHub
	// App or OAuth lease's token (OD-5) ended.
	RevocationMethod string `json:"revocation_method,omitempty"`
	// LastFailureCause says why a pending lease is not issued yet, from the
	// closed set target_unreachable, target_certificate_untrusted,
	// target_refused_sign_in and target_refused_change.
	LastFailureCause string `json:"last_failure_cause,omitempty"`
	// A waiting lease says what the provider answered; a waiting revocation
	// keeps its own fields below.
	targetRefusal
	// While a revocation waits for the provider: how often it was tried, why
	// the last try failed (the same closed set) and when the next try is.
	RevocationAttempts      int        `json:"revocation_attempts,omitempty"`
	RevocationLastCause     string     `json:"revocation_last_cause,omitempty"`
	RevocationNextAttemptAt *time.Time `json:"revocation_next_attempt_at,omitempty"`
}

// ---- dynamic secret leases (dynsecret, F65) --------------------------------

// issueDynamicLease generates one scoped backend credential and opens a lease. The
// credential is returned only in this response (or an idempotent replay of it);
// later reads return metadata only.
//
//trstctl:mutation
func (a *API) issueDynamicLease(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	var req dynamicLeaseIssueRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	req, err := normalizeDynamicLeaseIssueRequest(req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	binding, err := dynamicLeaseIssueBinding(principal, req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateSealedDynamicLease(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		provider, found := a.secrets.configuredDynamicSecretProvider(tenantID, req.Provider)
		if !found {
			return 0, nil, errStatus(http.StatusUnprocessableEntity, "dynamic secret provider is not configured for this tenant")
		}
		// A235-L2: issuing from a provider in a restricted environment needs
		// write there; to a caller not granted it the provider is missing.
		if err := a.requireDynamicProviderWrite(ctx, tenantID, provider, errStatus(http.StatusUnprocessableEntity, "dynamic secret provider is not configured for this tenant")); err != nil {
			return 0, nil, err
		}
		if err := validateDynamicLeaseProviderRequest(provider, req); err != nil {
			return 0, nil, err
		}
		if req.PreviewFingerprint != "" {
			want, fingerprintErr := a.dynamicSecretPreviewFingerprint(tenantID, principal, provider, req)
			if fingerprintErr != nil {
				return 0, nil, fingerprintErr
			}
			if !crypto.ConstantTimeEqual([]byte(req.PreviewFingerprint), []byte(want)) {
				return 0, nil, errStatus(http.StatusConflict, "reviewed dynamic-secret plan is stale; preview the current request again")
			}
		}
		engine, err := a.secrets.dynamicLeaseEngine(tenantID)
		if err != nil {
			return 0, nil, err
		}
		ttl := time.Duration(req.TTLSeconds) * time.Second
		var lease dynsecret.Lease
		var credential []byte
		if issuer, ok := engine.(boundDynamicLeaseIssuer); ok {
			lease, credential, err = issuer.IssueBound(ctx, req.Provider, req.Role, ttl, idempotencyKey, binding)
		} else {
			lease, credential, err = engine.Issue(ctx, req.Provider, req.Role, ttl, idempotencyKey)
		}
		if err != nil {
			return 0, nil, a.dynamicLeaseIssueError(ctx, tenantID, err)
		}
		return http.StatusCreated, toDynamicLeaseResponse(lease, credential), nil
	})
}

type boundDynamicLeaseIssuer interface {
	IssueBound(context.Context, string, string, time.Duration, string, string) (dynsecret.Lease, []byte, error)
}

type boundDynamicLeaseRenewer interface {
	RenewBound(context.Context, string, time.Duration, string, string) (dynsecret.Lease, error)
}

type boundDynamicLeaseRotator interface {
	RotateBound(context.Context, string, time.Duration, string, string) (dynsecret.Lease, []byte, error)
}

type boundDynamicLeaseRevoker interface {
	RevokeBound(context.Context, string, string, string) (dynsecret.Lease, error)
}

// mutateSealedDynamicLease is the AN-5 recorder for the one credential-bearing
// response. The generic mutation recorder persists response JSON verbatim; this
// variant envelope-seals it first, so idempotent replay still returns the original
// credential without placing plaintext in idempotency_keys.result.
func (a *API) mutateSealedDynamicLease(w http.ResponseWriter, r *http.Request, idempotencyKey, binding string, fn func(context.Context, string) (int, any, error)) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problem.New(http.StatusUnauthorized, "missing or invalid tenant"))
		return
	}
	if idempotencyKey == "" {
		a.writeProblem(w, problem.New(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	if !a.allowHTTPIdempotencyKey(w, r, tenantID, idempotencyKey, binding) {
		return
	}
	if a.secrets == nil || a.secrets.be.KEK == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "dynamic secret lease response sealing is not configured"))
		return
	}
	aad := []byte(tenantID + "/dynamic-secret-lease/idempotency/" + idempotencyKey)
	sealedResult, err := a.idem.DoDurableEffectBound(r.Context(), tenantID, idempotencyKey, binding, func(ctx context.Context) ([]byte, error) {
		status, body, callErr := fn(ctx, tenantID)
		if callErr != nil {
			return nil, callErr
		}
		bodyJSON := json.RawMessage("null")
		if body != nil {
			if response, ok := body.(secretResponse); ok {
				defer response.wipeSecrets()
			}
			encoded, marshalErr := json.Marshal(body)
			if marshalErr != nil {
				return nil, marshalErr
			}
			defer secret.Wipe(encoded)
			bodyJSON = encoded
		}
		plaintext, marshalErr := json.Marshal(cachedResponse{Status: status, Body: bodyJSON, Binding: binding})
		if marshalErr != nil {
			return nil, marshalErr
		}
		defer secret.Wipe(plaintext)
		return a.secrets.seal(ctx, tenantID, plaintext, aad)
	})
	if err != nil {
		if errors.Is(err, orchestrator.ErrIdempotencyConflict) {
			err = errStatus(http.StatusConflict, "Idempotency-Key was already used for a different authenticated request")
		}
		a.writeError(w, err)
		return
	}
	plaintext, err := a.secrets.open(r.Context(), tenantID, sealedResult, aad)
	if err != nil {
		a.writeError(w, err)
		return
	}
	defer secret.Wipe(plaintext)
	var cached cachedResponse
	if err := json.Unmarshal(plaintext, &cached); err != nil {
		a.writeError(w, err)
		return
	}
	defer secret.Wipe(cached.Body)
	if !crypto.ConstantTimeEqual([]byte(cached.Binding), []byte(binding)) {
		a.writeError(w, errStatus(http.StatusConflict, "Idempotency-Key was already used for a different authenticated request"))
		return
	}
	if cached.Status == http.StatusNoContent {
		w.WriteHeader(cached.Status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(cached.Status)
	_, _ = w.Write(cached.Body)
}

func dynamicLeaseIssueBinding(principal string, req dynamicLeaseIssueRequest) (string, error) {
	canonical := struct {
		Operation  string `json:"operation"`
		Principal  string `json:"principal"`
		Provider   string `json:"provider"`
		Role       string `json:"role"`
		TTLSeconds int    `json:"ttl_seconds"`
	}{Operation: "dynamic-secret.issue", Principal: principal, Provider: req.Provider, Role: req.Role, TTLSeconds: req.TTLSeconds}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	defer secret.Wipe(encoded)
	return crypto.SHA256Hex(encoded), nil
}

func (a *API) getDynamicLease(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	engine, err := a.secrets.dynamicLeaseEngine(tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	lease, err := getDynamicLeaseContext(r.Context(), engine, r.PathValue("lease_id"))
	if err != nil {
		a.writeError(w, dynamicLeaseError(err))
		return
	}
	if a.secrets.isHoneyOnlyProvider(tenantID, lease.Provider) || lease.Role == dynsecret.DecoyRole {
		a.writeProblem(w, problem.New(http.StatusNotFound, "no such dynamic secret lease"))
		return
	}
	// A235-L2: a lease of a provider in a restricted environment the caller
	// is not granted answers as missing.
	if err := a.requireDynamicLeaseProvider(r.Context(), tenantID, lease.Provider, false); err != nil {
		a.writeError(w, err)
		return
	}
	view := toDynamicLeaseResponse(lease, nil)
	if lease.State == dynsecret.LeasePending {
		if cause, err := a.store.DynamicLeaseIssueFailureCause(r.Context(), tenantID, lease.ID); err == nil {
			view.LastFailureCause = cause
		}
	}
	if lease.State != dynsecret.LeaseActive {
		view.targetRefusal = refusalView(a.store.DynamicLeaseIssueRefusal(r.Context(), tenantID, lease.ID))
	}
	if lease.RevocationStatus == string(store.DynamicSecretRevocationPending) {
		if progress, err := a.store.DynamicLeaseRevocationProgressOf(r.Context(), tenantID, lease.ID); err == nil && progress.NextAttemptAt != nil {
			view.RevocationAttempts, view.RevocationLastCause, view.RevocationNextAttemptAt = progress.Attempts, progress.LastCause, progress.NextAttemptAt
		}
	}
	a.writeJSON(w, http.StatusOK, view)
}

// dynamicLeaseIssueError answers a failed issue. A request that timed out
// while the provider still cannot be reached names the cause, as the lease does.
func (a *API) dynamicLeaseIssueError(ctx context.Context, tenantID string, err error) error {
	answer := dynamicLeaseError(err)
	var pending *dynsecret.PendingLeaseError
	var public *apiError
	if !errors.As(err, &pending) || pending.LeaseID == "" || !errors.As(answer, &public) {
		return answer
	}
	if cause, lookupErr := a.store.DynamicLeaseIssueFailureCause(ctx, tenantID, pending.LeaseID); lookupErr == nil && cause != "" {
		public.ext["last_failure_cause"] = cause
	}
	if refused := refusalView(a.store.DynamicLeaseIssueRefusal(ctx, tenantID, pending.LeaseID)); refused.Refusal != "" {
		public.ext["refusal"], public.ext["next_attempt_at"] = refused.Refusal, refused.NextAttemptAt
		public.detail += " The provider refused it: " + refused.Refusal
	}
	return answer
}

//trstctl:mutation
func (a *API) renewDynamicLease(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	leaseID := r.PathValue("lease_id")
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	var req dynamicLeaseRenewRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	if req.ExtendSeconds <= 0 {
		a.writeError(w, errStatus(http.StatusBadRequest, "extend_seconds must be positive"))
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	binding, err := dynamicLeaseMutationBinding("renew", principal, leaseID, req.ExtendSeconds)
	if err != nil {
		a.writeError(w, err)
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	lookup, err := a.secrets.dynamicLeaseEngine(tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	current, err := getDynamicLeaseContext(r.Context(), lookup, leaseID)
	if err != nil {
		a.writeError(w, dynamicLeaseError(err))
		return
	}
	if a.secrets.isHoneyOnlyProvider(tenantID, current.Provider) || current.Role == dynsecret.DecoyRole {
		a.writeProblem(w, problem.New(http.StatusNotFound, "no such dynamic secret lease"))
		return
	}
	if err := CheckReviewedLease(r.Context(), current); err != nil {
		a.writeError(w, err)
		return
	}
	// A235-L2: renewing needs write in the provider's restricted environment.
	if err := a.requireDynamicLeaseProvider(r.Context(), tenantID, current.Provider, true); err != nil {
		a.writeError(w, err)
		return
	}
	configured, found := a.secrets.configuredDynamicSecretProvider(tenantID, current.Provider)
	rotating := found && (configured.Type == "kubernetes" || configured.Type == "aws-iam" || configured.Type == "aws-sts")
	mutate := func(ctx context.Context, tenantID string) (int, any, error) {
		engine, err := a.secrets.dynamicLeaseEngine(tenantID)
		if err != nil {
			return 0, nil, err
		}
		if rotating {
			rotator, ok := engine.(boundDynamicLeaseRotator)
			if !ok {
				return 0, nil, errStatus(http.StatusServiceUnavailable, "immutable credential rotating renewal is unavailable")
			}
			replacement, credential, rotateErr := rotator.RotateBound(ctx, leaseID, time.Duration(req.ExtendSeconds)*time.Second, idempotencyKey, binding)
			if rotateErr != nil {
				return 0, nil, dynamicLeaseError(rotateErr)
			}
			return http.StatusOK, toDynamicLeaseResponse(replacement, credential), nil
		}
		var lease dynsecret.Lease
		if renewer, ok := engine.(boundDynamicLeaseRenewer); ok {
			lease, err = renewer.RenewBound(ctx, leaseID, time.Duration(req.ExtendSeconds)*time.Second, idempotencyKey, binding)
		} else {
			lease, err = engine.Renew(ctx, leaseID, time.Duration(req.ExtendSeconds)*time.Second)
		}
		if err != nil {
			return 0, nil, dynamicLeaseError(err)
		}
		return http.StatusOK, toDynamicLeaseResponse(lease, nil), nil
	}
	if rotating {
		a.mutateSealedDynamicLease(w, r, idempotencyKey, binding, mutate)
	} else {
		a.mutateDurableBound(w, r, idempotencyKey, binding, mutate)
	}
}

//trstctl:mutation
func (a *API) revokeDynamicLease(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	leaseID := r.PathValue("lease_id")
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	binding, err := dynamicLeaseMutationBinding("revoke", principal, leaseID, 0)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateDurableBound(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		engine, err := a.secrets.dynamicLeaseEngine(tenantID)
		if err != nil {
			return 0, nil, err
		}
		current, err := getDynamicLeaseContext(ctx, engine, leaseID)
		if err != nil {
			return 0, nil, dynamicLeaseError(err)
		}
		if a.secrets.isHoneyOnlyProvider(tenantID, current.Provider) || current.Role == dynsecret.DecoyRole {
			return 0, nil, errStatus(http.StatusNotFound, "no such dynamic secret lease")
		}
		if err := CheckReviewedLease(ctx, current); err != nil {
			return 0, nil, err
		}
		// A235-L2: revoking needs write in the provider's restricted environment.
		if err := a.requireDynamicLeaseProvider(ctx, tenantID, current.Provider, true); err != nil {
			return 0, nil, err
		}
		var lease dynsecret.Lease
		if revoker, ok := engine.(boundDynamicLeaseRevoker); ok {
			lease, err = revoker.RevokeBound(ctx, leaseID, idempotencyKey, binding)
		} else {
			if err = engine.Revoke(ctx, leaseID); err == nil {
				lease, err = getDynamicLeaseContext(ctx, engine, leaseID)
			}
		}
		if err != nil {
			return 0, nil, dynamicLeaseError(err)
		}
		return http.StatusOK, toDynamicLeaseResponse(lease, nil), nil
	})
}

func dynamicLeaseMutationBinding(operation, principal, leaseID string, extendSeconds int) (string, error) {
	canonical := struct {
		Operation     string `json:"operation"`
		Principal     string `json:"principal"`
		LeaseID       string `json:"lease_id"`
		ExtendSeconds int    `json:"extend_seconds,omitempty"`
	}{Operation: "dynamic-secret." + operation, Principal: principal, LeaseID: leaseID, ExtendSeconds: extendSeconds}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	defer secret.Wipe(encoded)
	return crypto.SHA256Hex(encoded), nil
}

type contextDynamicLeaseReader interface {
	GetLeaseContext(context.Context, string) (dynsecret.Lease, error)
}

func getDynamicLeaseContext(ctx context.Context, lifecycle dynsecret.Lifecycle, leaseID string) (dynsecret.Lease, error) {
	if reader, ok := lifecycle.(contextDynamicLeaseReader); ok {
		return reader.GetLeaseContext(ctx, leaseID)
	}
	return lifecycle.GetLease(leaseID)
}

func toDynamicLeaseResponse(l dynsecret.Lease, credential []byte) dynamicLeaseResponse {
	var hardExpiresAt *time.Time
	if !l.HardExpiresAt.IsZero() {
		hardExpiresAt = &l.HardExpiresAt
	}
	var nativeExpiresAt *time.Time
	if expiration, ok := dynsecret.NativeExpiration(l.BackendRef); ok {
		nativeExpiresAt = &expiration
	}
	return dynamicLeaseResponse{
		ID: l.ID, Provider: l.Provider, Role: l.Role, State: string(l.State),
		Credential: secretJSONBytes(credential), IssuedAt: l.IssuedAt, ExpiresAt: l.ExpiresAt,
		HardExpiresAt: hardExpiresAt, NativeExpiresAt: nativeExpiresAt, NativeExpiryKind: dynsecret.NativeExpiryKind(l.BackendRef),
		RoleChaining:     dynsecret.AWSSTSRoleChaining(l.BackendRef),
		RequestedBy:      l.RequestedBy,
		RevocationStatus: l.RevocationStatus,
		RevokedAt:        l.RevokedAt, RevocationCompletedAt: l.RevocationCompletedAt, RevocationMethod: l.RevocationMethod,
	}
}

func dynamicLeaseError(err error) error {
	var pending *dynsecret.PendingLeaseError
	switch {
	case errors.As(err, &pending) && pending.LeaseID != "":
		problem := errStatus(http.StatusGatewayTimeout, "The lease request is saved and can still complete. Check the lease ID for status or retry with the same Idempotency-Key. Revoke the lease if it becomes active and is no longer needed.")
		problem.ext = map[string]any{"code": "lease_request_pending", "lease_id": pending.LeaseID}
		return problem
	case errors.Is(err, dynsecret.ErrUnknownProvider):
		return errStatusFrom(http.StatusUnprocessableEntity, err)
	case errors.Is(err, dynsecret.ErrLeaseNotFound):
		return errStatus(http.StatusNotFound, "no such dynamic secret lease")
	case errors.Is(err, dynsecret.ErrLeaseNotActive):
		return errStatus(http.StatusConflict, "dynamic secret lease is not active")
	case errors.Is(err, dynsecret.ErrRenewalUnconfirmed):
		return errStatus(http.StatusConflict, "PostgreSQL renewal unconfirmed. Check the lease and provider, replace the credential and confirm revocation of the old role.")
	case errors.Is(err, dynsecret.ErrLeaseHardExpiry):
		return errStatus(http.StatusUnprocessableEntity, "renewal cannot pass the provider's original hard expiry; revoke this lease and create a new credential")
	case errors.Is(err, dynsecret.ErrLeaseMinimumTTL):
		return errStatus(http.StatusUnprocessableEntity, "Kubernetes rotating renewal needs at least 600 seconds of remaining lifetime")
	case errors.Is(err, dynsecret.ErrAWSSTSMinimumTTL):
		return errStatus(http.StatusUnprocessableEntity, "AWS STS rotating renewal needs at least 900 seconds of remaining lifetime")
	case errors.Is(err, dynsecret.ErrLeaseNotRenewable):
		return errStatus(http.StatusUnprocessableEntity, "a one-time code can't be renewed; issue a new lease for the next code")
	case errors.Is(err, dynsecret.ErrCertificateNotExtendable):
		return errStatus(http.StatusUnprocessableEntity, "an SSH certificate can't be extended; issue a new lease for a new certificate")
	case errors.Is(err, dynsecret.ErrLeaseNotExtendable):
		return errStatus(http.StatusUnprocessableEntity, "an access token can't be extended; issue a new lease for a new token")
	case errors.Is(err, store.ErrIdempotencyConflict):
		return errStatus(http.StatusConflict, "Idempotency-Key was already used for a different dynamic secret request")
	case errors.Is(err, context.DeadlineExceeded):
		return errStatus(http.StatusGatewayTimeout, "The lease operation timed out. Check its status and retry with the same Idempotency-Key.")
	default:
		return err
	}
}

func (s *secretsService) dynamicLeaseEngine(tenantID string) (dynsecret.Lifecycle, error) {
	providers := s.dynamicProviders(tenantID)
	if len(providers) == 0 && s.be.DynamicLifecycleForTenant == nil {
		return nil, errStatus(http.StatusServiceUnavailable, "dynamic secret lease providers are not configured")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if engine, ok := s.leases[tenantID]; ok {
		return engine, nil
	}
	if s.be.DynamicLifecycleForTenant != nil {
		lifecycle, err := s.be.DynamicLifecycleForTenant(tenantID)
		if errors.Is(err, dynsecret.ErrNoProviders) {
			// The tenant has configured no provider: a missing feature, the
			// same 503 the no-lifecycle case above answers.
			return nil, errStatus(http.StatusServiceUnavailable, "dynamic secret lease providers are not configured")
		}
		if err != nil {
			return nil, err
		}
		if lifecycle == nil {
			return nil, errStatus(http.StatusServiceUnavailable, "dynamic secret lease lifecycle is not configured")
		}
		s.leases[tenantID] = lifecycle
		return lifecycle, nil
	}
	queue := dynsecret.RevokeQueue(dynsecret.NewMemoryQueue())
	if s.be.DynamicRevokeQueue != nil {
		queue = s.be.DynamicRevokeQueue(tenantID)
	}
	engine, err := dynsecret.New(dynsecret.Config{
		TenantID: tenantID, Providers: providers, Queue: queue, Audit: s.be.Audit,
	})
	if err != nil {
		return nil, err
	}
	s.leases[tenantID] = engine
	return engine, nil
}

func (s *secretsService) dynamicLeaseEngines() map[string]dynsecret.Lifecycle {
	s.mu.Lock()
	defer s.mu.Unlock()
	engines := make(map[string]dynsecret.Lifecycle, len(s.leases))
	for tenant, engine := range s.leases {
		engines[tenant] = engine
	}
	return engines
}

func (s *secretsService) ensureDynamicLifecycleTenants() {
	if s.be.DynamicLifecycleTenantIDs == nil {
		return
	}
	for _, tenantID := range s.be.DynamicLifecycleTenantIDs() {
		_, _ = s.dynamicLeaseEngine(tenantID)
	}
}

func (s *secretsService) tickDynamicLeases(ctx context.Context) {
	s.ensureDynamicLifecycleTenants()
	for tenant, engine := range s.dynamicLeaseEngines() {
		s.tickDynamicLease(ctx, tenant, engine)
	}
}

func (s *secretsService) tickDynamicLease(ctx context.Context, tenant string, engine dynsecret.Lifecycle) {
	worker := leaseworker.New(engine, s.be.DynamicLeaseWorkerInterval)
	_, _, err := worker.Tick(ctx)
	source, ok := engine.(interface {
		NextLeaseDeadline(context.Context) (time.Time, error)
	})
	if !ok || ctx.Err() != nil {
		return
	}
	var at time.Time
	if err == nil {
		at, err = source.NextLeaseDeadline(ctx)
	}
	if err != nil {
		// Do not spin on an overdue row while its publication lock is busy.
		at = time.Now().Add(time.Second)
	}
	s.deadlines.offer(tenant, at)
}
