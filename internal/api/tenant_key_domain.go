// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

const legacyDeploymentKEKMode = "legacy_deployment_kek"

// TenantKeyDomainLifecycle is the API-facing view of the CORE tenant custody
// coordinator. It deliberately returns projection records, never transient key
// material or wrapper paths.
type TenantKeyDomainLifecycle interface {
	Status(context.Context, string) (store.TenantKeyDomain, error)
	Migrate(context.Context, string, tenantseal.WrapperRef) (store.TenantKeyDomain, error)
	RequestSeal(context.Context, string, string, string) (store.TenantKeyDomain, error)
	CompleteSeal(context.Context, string, string) (store.TenantKeyDomain, error)
	FailSeal(context.Context, string, string) (store.TenantKeyDomain, error)
	Unseal(context.Context, string) (store.TenantKeyDomain, error)
	Rotate(context.Context, string, tenantseal.WrapperRef) (store.TenantKeyDomain, error)
}

// TenantKeyDomainPolicy decides who may migrate or rotate a tenant key domain
// and how often. Both operations hold a deployment-wide lock while the shared
// event history is copied, so every other tenant's commands wait for them: a
// tenant-scoped permission alone must not reach them in a shared deployment.
type TenantKeyDomainPolicy struct {
	// OperatorTenantID (secrets.kek_operator_tenant_id) may always run them.
	OperatorTenantID string
	// Tenants (secrets.tenant_key_domain_tenants) may run them for their own
	// domain; "*" allows every tenant.
	Tenants []string
	// MinRotationInterval is the shortest time between two completed
	// operations of one tenant's domain. Zero turns the wait off.
	MinRotationInterval time.Duration
	// TenantCountUpToTwo reports whether the deployment has one tenant. With
	// no operator grant, a tenant may run the operations only while it is the
	// deployment's one tenant.
	TenantCountUpToTwo func(context.Context) (int, error)
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// authorizeTenantKeyDomainRewrite refuses a migrate or rotate the caller's
// tenant may not run, before any lock is taken.
func (a *API) authorizeTenantKeyDomainRewrite(ctx context.Context, tenantID string) error {
	policy := a.tenantKeyDomainPolicy
	if policy.OperatorTenantID != "" && policy.OperatorTenantID == tenantID {
		return nil
	}
	for _, allowed := range policy.Tenants {
		if allowed == "*" || allowed == tenantID {
			return nil
		}
	}
	if len(policy.Tenants) == 0 && policy.OperatorTenantID == "" && policy.TenantCountUpToTwo != nil {
		count, err := policy.TenantCountUpToTwo(ctx)
		if err != nil {
			return errStatus(http.StatusServiceUnavailable, "the deployment's tenants could not be counted")
		}
		if count <= 1 {
			return nil
		}
	}
	return errStatus(http.StatusForbidden, "migrating or rotating a tenant key domain stops other tenants' work while it runs; the operator must name this tenant in secrets.tenant_key_domain_tenants")
}

// tenantKeyDomainRewriteSpacing refuses a rotation that follows the tenant's
// last completed one too closely. An operation still in progress is resumed,
// never refused.
func (a *API) tenantKeyDomainRewriteSpacing(domain store.TenantKeyDomain) error {
	interval := a.tenantKeyDomainPolicy.MinRotationInterval
	if interval <= 0 || domain.OperationStatus != store.TenantKeyOperationCompleted {
		return nil
	}
	last := domain.MigrationCompletedAt
	if domain.RotatedAt != nil && (last == nil || domain.RotatedAt.After(*last)) {
		last = domain.RotatedAt
	}
	if last == nil {
		return nil
	}
	now := time.Now
	if a.tenantKeyDomainPolicy.Now != nil {
		now = a.tenantKeyDomainPolicy.Now
	}
	if next := last.Add(interval); now().Before(next) {
		return errStatus(http.StatusTooManyRequests, "this tenant key domain was rotated recently; the next rotation is allowed after "+next.UTC().Format(time.RFC3339))
	}
	return nil
}

type tenantKeyDomainMigrateRequest struct {
	WrapperKind string `json:"wrapper_kind"`
	WrapperID   string `json:"wrapper_id"`
}

// tenantKeyDomainRotateRequest names the wrapper the next generation goes
// under; an empty body keeps the current wrapper.
type tenantKeyDomainRotateRequest struct {
	WrapperKind string `json:"wrapper_kind"`
	WrapperID   string `json:"wrapper_id"`
}

// TenantKeyDomainSealReceipt is deliberately small and stable. It contains no
// tenant ciphertext or result data, so the seal endpoint can reconstruct the
// exact accepted response after the tenant key becomes unavailable while still
// proving the encrypted idempotency row reached completed first.
type TenantKeyDomainSealReceipt struct {
	Accepted    bool   `json:"accepted"`
	OperationID string `json:"operation_id"`
	State       string `json:"state"`
	StatusURL   string `json:"status_url"`
}

// TenantKeyDomainStatus is safe operator metadata. WrappedDomainKEK and local
// wrapper paths never cross the API boundary.
type TenantKeyDomainStatus struct {
	Served                    bool       `json:"served"`
	ProtectionMode            string     `json:"protection_mode"`
	State                     string     `json:"state"`
	DomainID                  string     `json:"domain_id,omitempty"`
	Generation                int64      `json:"generation,omitempty"`
	WrapperKind               string     `json:"wrapper_kind,omitempty"`
	WrapperID                 string     `json:"wrapper_id,omitempty"`
	NextGeneration            int64      `json:"next_generation,omitempty"`
	NextWrapperKind           string     `json:"next_wrapper_kind,omitempty"`
	NextWrapperID             string     `json:"next_wrapper_id,omitempty"`
	RotatedAt                 *time.Time `json:"rotated_at,omitempty"`
	OperationID               string     `json:"operation_id,omitempty"`
	OperationKind             string     `json:"operation_kind,omitempty"`
	OperationStatus           string     `json:"operation_status,omitempty"`
	MigrationStage            string     `json:"migration_stage,omitempty"`
	ProgressCompleted         int64      `json:"progress_completed"`
	ProgressTotal             int64      `json:"progress_total"`
	Retryable                 bool       `json:"retryable"`
	FailureCode               string     `json:"failure_code,omitempty"`
	Failure                   string     `json:"failure,omitempty"`
	LegacyHistoryExposure     string     `json:"legacy_history_exposure"`
	LastTransitionType        string     `json:"last_transition_type,omitempty"`
	LastTransitionActor       string     `json:"last_transition_actor,omitempty"`
	LastTransitionAt          *time.Time `json:"last_transition_at,omitempty"`
	LastTransitionEvidenceRef []string   `json:"last_transition_evidence_refs"`
	LocalWrapperZeroEgress    bool       `json:"local_wrapper_zero_egress"`
	RemoteWrapperState        string     `json:"remote_wrapper_state"`
	Recovery                  string     `json:"recovery"`
}

func (a *API) getTenantKeyDomain(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.tenantKeyDomains == nil {
		a.writeJSON(w, http.StatusOK, unavailableTenantKeyDomainStatus())
		return
	}
	domain, err := a.tenantKeyDomains.Status(r.Context(), tenantID)
	if errors.Is(err, store.ErrTenantKeyDomainNotFound) {
		a.writeJSON(w, http.StatusOK, legacyTenantKeyDomainStatus())
		return
	}
	if err != nil {
		a.writeJSON(w, http.StatusOK, TenantKeyDomainStatus{
			Served: true, ProtectionMode: "unavailable", State: "failed",
			Retryable: true, FailureCode: "tenant_key_domain_status_unavailable",
			LastTransitionEvidenceRef: []string{}, LocalWrapperZeroEgress: true,
			RemoteWrapperState: "disabled_in_core_local_custody",
			Failure:            "Tenant key-domain status could not be read.",
			Recovery:           "Check PostgreSQL readiness and retry this tenant-scoped status read.",
		})
		return
	}
	a.writeJSON(w, http.StatusOK, tenantKeyDomainStatusFromStore(domain))
}

//trstctl:mutation
func (a *API) migrateTenantKeyDomain(w http.ResponseWriter, r *http.Request) {
	a.mutateDurable(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if a.tenantKeyDomains == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "tenant key-domain lifecycle is not configured")
		}
		var req tenantKeyDomainMigrateRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		req.WrapperKind = strings.TrimSpace(req.WrapperKind)
		req.WrapperID = strings.TrimSpace(req.WrapperID)
		if req.WrapperKind == "" {
			req.WrapperKind = tenantseal.WrapperKindLocalFile
		}
		if !knownWrapperKind(req.WrapperKind) || req.WrapperID == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "wrapper_kind must be local_file, pkcs11 or kms and wrapper_id is required")
		}
		if err := a.authorizeTenantKeyDomainRewrite(ctx, tenantID); err != nil {
			return 0, nil, err
		}
		domain, err := a.tenantKeyDomains.Migrate(ctx, tenantID, tenantseal.WrapperRef{
			Kind: req.WrapperKind, ID: req.WrapperID,
		})
		if err != nil {
			return 0, nil, mapTenantKeyDomainError(err)
		}
		return http.StatusOK, tenantKeyDomainStatusFromStore(domain), nil
	})
}

//trstctl:mutation
func (a *API) rotateTenantKeyDomain(w http.ResponseWriter, r *http.Request) {
	a.mutateDurable(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if a.tenantKeyDomains == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "tenant key-domain lifecycle is not configured")
		}
		var req tenantKeyDomainRotateRequest
		if err := decodeOptionalJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		ref := tenantseal.WrapperRef{Kind: strings.TrimSpace(req.WrapperKind), ID: strings.TrimSpace(req.WrapperID)}
		if ref.Kind == "" && ref.ID != "" {
			ref.Kind = tenantseal.WrapperKindLocalFile
		}
		if ref.Kind != "" && (!knownWrapperKind(ref.Kind) || ref.ID == "") {
			return 0, nil, errStatus(http.StatusBadRequest, "wrapper_kind must be local_file, pkcs11 or kms with a wrapper_id, or omit both to keep the current wrapper")
		}
		if err := a.authorizeTenantKeyDomainRewrite(ctx, tenantID); err != nil {
			return 0, nil, err
		}
		// A tenant with no key domain has nothing to rotate. Answer from the
		// tenant's own record instead of taking the deployment-wide lock to
		// find that out.
		current, err := a.tenantKeyDomains.Status(ctx, tenantID)
		if errors.Is(err, store.ErrTenantKeyDomainNotFound) {
			return 0, nil, mapTenantKeyDomainError(tenantseal.ErrLifecycleConflict)
		}
		if err != nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "the tenant key-domain status could not be read")
		}
		if err := a.tenantKeyDomainRewriteSpacing(current); err != nil {
			return 0, nil, err
		}
		domain, err := a.tenantKeyDomains.Rotate(ctx, tenantID, ref)
		if err != nil {
			return 0, nil, mapTenantKeyDomainError(err)
		}
		return http.StatusOK, tenantKeyDomainStatusFromStore(domain), nil
	})
}

//trstctl:mutation
func (a *API) unsealTenantKeyDomain(w http.ResponseWriter, r *http.Request) {
	a.mutateDurable(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if a.tenantKeyDomains == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "tenant key-domain lifecycle is not configured")
		}
		domain, err := a.tenantKeyDomains.Unseal(ctx, tenantID)
		if err != nil {
			return 0, nil, mapTenantKeyDomainError(err)
		}
		return http.StatusOK, tenantKeyDomainStatusFromStore(domain), nil
	})
}

//trstctl:mutation
func (a *API) sealTenantKeyDomain(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		a.writeProblem(w, problem.New(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	binding, err := mutationRouteBinding(principal, r.Method, r.URL.EscapedPath())
	if err != nil {
		a.writeError(w, err)
		return
	}
	if a.tenantKeyDomains == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "tenant key-domain lifecycle is not configured"))
		return
	}
	if !a.allowHTTPIdempotencyKey(w, r, tenantID, idempotencyKey, binding) {
		return
	}

	recordResult := func(ctx context.Context) ([]byte, error) {
		domain, err := a.tenantKeyDomains.RequestSeal(ctx, tenantID, idempotencyKey, binding)
		if err != nil {
			return nil, mapTenantKeyDomainError(err)
		}
		if domain.OperationID == nil || domain.OperationKind != store.TenantKeyOperationSeal {
			return nil, errStatus(http.StatusInternalServerError, "tenant key-domain seal request returned no operation identity")
		}
		body, err := json.Marshal(tenantKeyDomainSealReceipt(*domain.OperationID))
		if err != nil {
			return nil, err
		}
		return json.Marshal(cachedResponse{Status: http.StatusAccepted, Body: body, Binding: binding})
	}
	raw, err := a.idem.DoDurableEffectBound(
		r.Context(), tenantID, idempotencyKey, binding, recordResult,
	)
	if err != nil {
		if errors.Is(err, orchestrator.ErrIdempotencyConflict) {
			err = errStatus(http.StatusConflict, "Idempotency-Key was already used for a different authenticated request")
		} else if recovered, recoveryErr := a.recoverSealedTenantKeyDomainReceipt(
			r.Context(), tenantID, idempotencyKey, binding, err,
		); recoveryErr == nil {
			raw = recovered
			err = nil
		} else if !errors.Is(recoveryErr, err) {
			err = recoveryErr
		}
	}
	if err != nil {
		a.writeError(w, err)
		return
	}

	var cached cachedResponse
	if err := json.Unmarshal(raw, &cached); err != nil {
		a.writeError(w, err)
		return
	}
	if !crypto.ConstantTimeEqual([]byte(cached.Binding), []byte(binding)) {
		a.writeError(w, errStatus(http.StatusConflict, "Idempotency-Key was already used for a different authenticated request"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(cached.Status)
	_, _ = w.Write(cached.Body)
}

func (a *API) recoverSealedTenantKeyDomainReceipt(
	ctx context.Context,
	tenantID, idempotencyKey, binding string,
	openErr error,
) ([]byte, error) {
	status, ok := tenantseal.StatusOf(openErr)
	if !ok || (status != tenantseal.StatusSealed && status != tenantseal.StatusSealing) {
		return nil, openErr
	}
	completed, err := a.idem.BoundResultCompleted(ctx, tenantID, idempotencyKey, binding)
	if err != nil || !completed {
		if err != nil {
			return nil, err
		}
		return nil, orchestrator.ErrInProgress
	}
	domain, err := a.tenantKeyDomains.Status(ctx, tenantID)
	if err != nil {
		return nil, mapTenantKeyDomainError(err)
	}
	expectedID, err := tenantseal.SealOperationID(tenantID, idempotencyKey, binding)
	if err != nil {
		return nil, err
	}
	if domain.OperationID == nil || *domain.OperationID != expectedID ||
		domain.OperationKind != store.TenantKeyOperationSeal ||
		(domain.State != store.TenantKeyDomainStateSealed && domain.State != store.TenantKeyDomainStateSealing) {
		return nil, errStatus(http.StatusConflict, "the completed seal receipt does not match the tenant's current seal operation")
	}
	body, err := json.Marshal(tenantKeyDomainSealReceipt(expectedID))
	if err != nil {
		return nil, err
	}
	return json.Marshal(cachedResponse{Status: http.StatusAccepted, Body: body, Binding: binding})
}

func tenantKeyDomainSealReceipt(operationID string) TenantKeyDomainSealReceipt {
	return TenantKeyDomainSealReceipt{
		Accepted: true, OperationID: operationID,
		State:     store.TenantKeyDomainStateSealQueued,
		StatusURL: "/api/v1/platform/tenant-key-domain",
	}
}

func tenantKeyDomainStatusFromStore(domain store.TenantKeyDomain) TenantKeyDomainStatus {
	operationID := ""
	if domain.OperationID != nil {
		operationID = *domain.OperationID
	}
	status := TenantKeyDomainStatus{
		Served: true, ProtectionMode: domain.ProtectionMode, State: domain.State,
		DomainID: domain.DomainID, Generation: domain.Generation,
		WrapperKind: domain.WrapperKind, WrapperID: domain.WrapperID,
		NextGeneration: domain.NextGeneration, NextWrapperKind: domain.NextWrapperKind,
		NextWrapperID: domain.NextWrapperID, RotatedAt: domain.RotatedAt,
		OperationID: operationID, OperationKind: domain.OperationKind,
		OperationStatus: domain.OperationStatus, MigrationStage: domain.MigrationStage,
		ProgressCompleted: domain.ProgressCompleted, ProgressTotal: domain.ProgressTotal,
		Retryable: domain.Retryable, FailureCode: domain.LastErrorCode,
		Failure: domain.LastError, LegacyHistoryExposure: domain.LegacyHistoryExposure,
		LastTransitionType:        domain.LastTransitionType,
		LastTransitionActor:       domain.LastTransitionActor,
		LastTransitionEvidenceRef: append([]string(nil), domain.LastTransitionEvidenceRefs...),
	}
	status.LocalWrapperZeroEgress, status.RemoteWrapperState = tenantWrapperPosture(domain.WrapperKind)
	if status.LastTransitionEvidenceRef == nil {
		status.LastTransitionEvidenceRef = []string{}
	}
	if !domain.LastTransitionAt.IsZero() {
		transitionAt := domain.LastTransitionAt
		status.LastTransitionAt = &transitionAt
	}
	status.Recovery = tenantKeyDomainRecovery(domain)
	return status
}

// tenantWrapperPosture says where a tenant's domain KEK lives. A local_file
// wrapper opens it in this process with zero egress; a pkcs11 wrapper keeps it
// in the isolated signer under an HSM key, so this process never holds it but
// does call the signer for every data-key wrap and unwrap. A kms wrapper
// (OD-10) keeps it in the signer under a key a cloud KMS key wraps: the signer
// reaches the KMS through its adapter for each use, or once per the
// operator's cache time limit.
func tenantWrapperPosture(kind string) (localZeroEgress bool, remoteState string) {
	switch kind {
	case tenantseal.WrapperKindPKCS11:
		return false, tenantWrapperSignerHSM
	case tenantseal.WrapperKindKMS:
		return false, tenantWrapperSignerKMS
	}
	return true, "disabled_in_core_local_custody"
}

const (
	tenantWrapperSignerHSM = "signer_hsm"
	tenantWrapperSignerKMS = "signer_kms"
)

func unavailableTenantKeyDomainStatus() TenantKeyDomainStatus {
	return TenantKeyDomainStatus{
		Served: false, ProtectionMode: "unavailable", State: "unavailable",
		LastTransitionEvidenceRef: []string{}, LocalWrapperZeroEgress: true,
		RemoteWrapperState: "disabled_in_core_local_custody",
		Failure:            "Tenant key-domain lifecycle is not wired.",
		Recovery:           "Run the default control-plane binary with PostgreSQL, JetStream, the audit signing key, and tenant wrapper configuration.",
	}
}

func legacyTenantKeyDomainStatus() TenantKeyDomainStatus {
	return TenantKeyDomainStatus{
		Served: true, ProtectionMode: legacyDeploymentKEKMode, State: "legacy",
		LegacyHistoryExposure:     store.TenantKeyLegacyHotHistoryPending,
		LastTransitionEvidenceRef: []string{}, LocalWrapperZeroEgress: true,
		RemoteWrapperState: "disabled_in_core_local_custody",
		Recovery:           "Provision an existing local tenant wrapper, an HSM wrapper the signer holds, or a KMS wrapper the signer keeps under a cloud KMS key, and start migration; trstctl will not create the wrapper or fall back to the deployment KEK after opt-in.",
	}
}

func tenantKeyDomainRecovery(domain store.TenantKeyDomain) string {
	if domain.OperationKind == store.TenantKeyOperationSeal &&
		domain.OperationStatus == store.TenantKeyOperationFailed {
		return "The seal did not commit and tenant crypto remains available. Fix the worker failure, then retry with a new Idempotency-Key; the exhausted key continues replaying its original accepted receipt."
	}
	if domain.OperationKind == store.TenantKeyOperationRotate &&
		domain.OperationStatus == store.TenantKeyOperationCompleted {
		return "Tenant-domain protection is available on the rotated generation. Backups, archives, and exports taken before the rotation still open with the previous generation through its wrapper; retire them, or that wrapper's key, to end that exposure."
	}
	switch domain.State {
	case store.TenantKeyDomainStateMigrating:
		return "Migration is resumable. Retry with the same wrapper kind and ID after the current operation stops progressing."
	case store.TenantKeyDomainStatePartial:
		if domain.OperationStatus == store.TenantKeyOperationFailed {
			return "Fix the reported custody or history prerequisite, then retry migration with the same wrapper kind and ID."
		}
		return "Hot state is tenant-domain protected. Retire or re-encrypt pre-migration archives, exports, and backups before asserting no legacy exposure."
	case store.TenantKeyDomainStateRotating:
		if domain.OperationStatus == store.TenantKeyOperationFailed {
			return "The rotation stopped before the new generation took over, and both generations stay readable. Fix the reported custody or history prerequisite, then retry the rotation; it resumes with the same target wrapper."
		}
		return "The rotation is resumable and both generations stay readable. Retry it with the same target wrapper if it stops progressing."
	case store.TenantKeyDomainStateSealQueued:
		return "The seal request is durable. The bounded worker will commit it only after the accepted idempotency result is complete; poll this tenant-scoped status."
	case store.TenantKeyDomainStateSealed:
		return "Use the configured operator-controlled wrapper and the unseal mutation to restore tenant cryptographic access."
	case store.TenantKeyDomainStateWrapperUnavailable:
		if domain.WrapperKind == tenantseal.WrapperKindPKCS11 {
			return "Restore the signer's tenant KEK custody for this wrapper ID (the HSM key its tenant KEK file names, the token and its PIN file, and the BYOK license) and retry; no deployment-key fallback is attempted."
		}
		if domain.WrapperKind == tenantseal.WrapperKindKMS {
			return "Restore the signer's tenant KEK custody for this wrapper ID (its KMS key, the adapter's credentials, the wrapped key file its tenant KEK file names, and the BYOK license) and retry; no deployment-key fallback is attempted."
		}
		return "Restore the exact configured local wrapper file and retry; no deployment-key fallback is attempted."
	case store.TenantKeyDomainStateWrongWrapper:
		if domain.WrapperKind == tenantseal.WrapperKindPKCS11 {
			return "Restore the HSM key that originally wrapped this tenant domain under this wrapper ID; trstctl cannot distinguish a wrong key from authenticated unwrap failure."
		}
		if domain.WrapperKind == tenantseal.WrapperKindKMS {
			return "Restore the wrapped key file (and the KMS key that wraps it) that originally protected this tenant domain under this wrapper ID; trstctl cannot distinguish a wrong key from authenticated unwrap failure."
		}
		return "Restore the wrapper key that originally protected this tenant domain; trstctl cannot distinguish a wrong key from authenticated unwrap failure."
	case store.TenantKeyDomainStateCorrupt:
		return "Stop mutation attempts and restore the tenant-domain record plus wrapper from verified recovery evidence."
	case store.TenantKeyDomainStateSealing, store.TenantKeyDomainStateUnsealing:
		return "Retry the same idempotent lifecycle operation so the event-projected transition can resume."
	default:
		return "Tenant-domain protection is available. Keep the operator wrapper and pre-migration archive evidence in the recovery plan."
	}
}

func mapTenantKeyDomainError(err error) error {
	if errors.Is(err, store.ErrRewrapFleetCutoverUnavailable) {
		ae := errStatus(http.StatusConflict, "PostgreSQL has not verified the database login cutover. Ask the database owner to set the old login to NOLOGIN, drain its sessions, and configure the new login and postgres.rewrap_* settings before retrying.")
		ae.ext = map[string]any{"code": "rewrap_fleet_cutover_unverified"}
		return ae
	}
	if errors.Is(err, store.ErrTenantKeyDomainNotFound) {
		// A tenant that has not been migrated has no domain to seal, unseal or
		// rotate: a missing precondition the caller can satisfy, not a fault.
		return errStatus(http.StatusConflict, "this tenant has no cryptographic key domain yet; migrate it with POST /api/v1/platform/tenant-key-domain/migrate before sealing, unsealing or rotating")
	}
	if errors.Is(err, store.ErrRestoreActivityUnresolved) {
		// An earlier append, delivery or restore step for this tenant has not
		// settled yet. The operation changed nothing and is safe to repeat.
		ae := errStatus(http.StatusServiceUnavailable, "an earlier operation for this tenant is still being resolved; nothing was changed, retry this request shortly")
		ae.ext = map[string]any{"code": "tenant_activity_unresolved", "retry_after_seconds": 5}
		return ae
	}
	if errors.Is(err, store.ErrRestoreInProgress) {
		ae := errStatus(http.StatusServiceUnavailable, "a full restore is in progress on this deployment; nothing was changed, retry after it completes")
		ae.ext = map[string]any{"code": "restore_in_progress", "retry_after_seconds": 5}
		return ae
	}
	if errors.Is(err, tenantseal.ErrLifecycleConflict) || errors.Is(err, tenantseal.ErrMigrationAlreadyDone) {
		return errStatus(http.StatusConflict, "tenant key-domain lifecycle state conflicts with this operation")
	}
	if errors.Is(err, tenantseal.ErrHeldKeyNotLicensed) {
		return errStatus(http.StatusForbidden, heldKeyLicenseRefusal)
	}
	if errors.Is(err, tenantseal.ErrWrapperNotConfigured) {
		return errStatus(http.StatusServiceUnavailable, "the requested tenant wrapper is not configured")
	}
	if status, ok := tenantseal.StatusOf(err); ok {
		switch status {
		case tenantseal.StatusWrapperUnavailable:
			return errStatus(http.StatusServiceUnavailable, "the configured tenant wrapper is unavailable")
		case tenantseal.StatusSealed:
			return errStatus(http.StatusLocked, "the tenant cryptographic domain is sealed")
		default:
			return errStatus(http.StatusConflict, "tenant cryptographic access failed closed: "+string(status))
		}
	}
	// The caller gets a fixed sentence; the operator needs the cause.
	slog.Error("api: tenant key-domain lifecycle operation failed", slog.String("error", err.Error()))
	return errStatus(http.StatusInternalServerError, "tenant key-domain lifecycle operation failed")
}

// heldKeyLicenseRefusal answers a new tenant or deployment KEK that an HSM or
// cloud KMS would hold, without an active Enterprise license.
const heldKeyLicenseRefusal = "a new key in an HSM or under a cloud KMS key needs an active Enterprise license; keys that already exist keep working. Renew the license, or use a local_file wrapper"

// knownWrapperKind is a wrapper kind a tenant or deployment KEK may be
// migrated to: a local operator file, an HSM key the signer holds (A123), or
// a wrapper key the signer keeps under a cloud KMS key (OD-10).
func knownWrapperKind(kind string) bool {
	switch kind {
	case tenantseal.WrapperKindLocalFile, tenantseal.WrapperKindPKCS11, tenantseal.WrapperKindKMS:
		return true
	}
	return false
}
