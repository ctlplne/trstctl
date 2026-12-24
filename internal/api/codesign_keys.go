// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/policy"
)

// Code-signing key certificates (P9): the certificate chain that names a
// managed code-signing key, for stock signing tools, and a certificate
// request signed by the key inside the signer.

// ErrCodeSigningKeyNotFound and ErrNoCodeSigningKeyCertificate are the
// service's answers for an unknown key and a key without a configured chain.
var (
	ErrCodeSigningKeyNotFound      = errors.New("codesign: no such key")
	ErrNoCodeSigningKeyCertificate = errors.New("codesign: no certificate chain is configured for this key")
)

// CodeSigningKeyService is implemented by a code-signing service that serves
// key certificates; a service without it answers like a disabled service.
type CodeSigningKeyService interface {
	KeyCertificate(ctx context.Context, tenantID, keyID string) (CodeSigningKeyCertificate, error)
	// KeyCSR signs a certificate request for the key. The idempotency key
	// names the request: under dual control it is what the single-use approval
	// is bound to (C0374).
	KeyCSR(ctx context.Context, tenantID, principal, keyID string, req CodeSigningKeyCSRRequest, idempotencyKey string) ([]byte, error)
	// AttachKeyCertificate records a chain for the key (P9-L1), checked
	// against the key, and returns the key's certificate as it now reads.
	AttachKeyCertificate(ctx context.Context, tenantID, principal, keyID, chainPEM, idempotencyKey string) (CodeSigningKeyCertificate, error)
	// DetachKeyCertificate removes the chain attached to the key (C0374).
	DetachKeyCertificate(ctx context.Context, tenantID, principal, keyID, idempotencyKey string) (CodeSigningKeyCertificateDetached, error)
	// KeyAdminApprovalEnforced reports whether the three key-administration
	// commands consume an exact single-use approval in the service.
	KeyAdminApprovalEnforced() bool
}

// CodeSigningKeyStatus is one configured key as the list shows it.
type CodeSigningKeyStatus struct {
	KeyID     string `json:"key_id"`
	State     string `json:"state"`
	Algorithm string `json:"algorithm"`
	// Location is "signer" or the name of the HSM or KMS provider that holds the key.
	Location       string     `json:"location"`
	DisabledBy     string     `json:"disabled_by,omitempty"`
	DisabledReason string     `json:"disabled_reason,omitempty"`
	DisabledAt     *time.Time `json:"disabled_at,omitempty"`
	// CertificateSource is "attached" or "configured"; the other certificate
	// fields are empty for a key that has no certificate.
	CertificateSource      string     `json:"certificate_source,omitempty"`
	CertificateSubject     string     `json:"certificate_subject,omitempty"`
	CertificateIssuer      string     `json:"certificate_issuer,omitempty"`
	CertificateFingerprint string     `json:"certificate_fingerprint,omitempty"`
	CertificateNotAfter    *time.Time `json:"certificate_not_after,omitempty"`
	LastUsedAt             *time.Time `json:"last_used_at,omitempty"`
}

// CodeSigningKeyList is the tenant's keys.
type CodeSigningKeyList struct {
	Items []CodeSigningKeyStatus `json:"items"`
}

// CodeSigningKeyStateRequest says why a key is switched off or on.
type CodeSigningKeyStateRequest struct {
	Reason string `json:"reason"`
}

// maxCodeSigningKeyReason bounds the reason of a switch.
const maxCodeSigningKeyReason = 500

// CodeSigningKeyOperations is implemented by a code-signing service that lists
// keys and switches them off and on.
type CodeSigningKeyOperations interface {
	ListKeys(ctx context.Context, tenantID string) ([]CodeSigningKeyStatus, error)
	// SetKeyDisabled switches a key off or on. Where two-person control is on,
	// it consumes a single-use approval bound to the key and the action.
	SetKeyDisabled(ctx context.Context, tenantID, principal, keyID string, disabled bool, reason, idempotencyKey string) (CodeSigningKeyStatus, error)
}

// CodeSigningKeyDisabledRefusal is the refusal of a key that is switched off.
func CodeSigningKeyDisabledRefusal(keyID, reason string) *CodeSigningRefusal {
	detail := "key " + keyID + " is switched off"
	if reason != "" {
		detail += " (" + reason + ")"
	}
	return &CodeSigningRefusal{Code: CodeSigningKeyDisabled, Detail: detail +
		". Switch it on with code-signing keys enable, or sign with another key."}
}

func (a *API) codeSigningKeyOperations() (CodeSigningKeyOperations, bool) {
	svc, ok := a.codeSigning.(CodeSigningKeyOperations)
	return svc, ok && a.codeSigning != nil
}

func (a *API) listCodeSigningKeys(w http.ResponseWriter, r *http.Request) {
	svc, ok := a.codeSigningKeyOperations()
	if !ok {
		a.writeError(w, codeSigningDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	items, err := svc.ListKeys(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if items == nil {
		items = []CodeSigningKeyStatus{}
	}
	a.writeJSON(w, http.StatusOK, CodeSigningKeyList{Items: items})
}

func (a *API) disableCodeSigningKey(w http.ResponseWriter, r *http.Request) {
	a.setCodeSigningKeyDisabled(w, r, r.Header.Get("Idempotency-Key"), true)
}

func (a *API) enableCodeSigningKey(w http.ResponseWriter, r *http.Request) {
	a.setCodeSigningKeyDisabled(w, r, r.Header.Get("Idempotency-Key"), false)
}

func (a *API) setCodeSigningKeyDisabled(w http.ResponseWriter, r *http.Request, idempotencyKey string, disabled bool) {
	svc, ok := a.codeSigningKeyOperations()
	if !ok {
		a.writeError(w, codeSigningDisabledProblem())
		return
	}
	if idempotencyKey == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	var req CodeSigningKeyStateRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Reason == "" || len(req.Reason) > maxCodeSigningKeyReason {
		a.writeError(w, errStatus(http.StatusBadRequest, "a reason of 1 to 500 characters is required: say why the key is switched off or on"))
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	keyID := strings.TrimSpace(r.PathValue("key_id"))
	action := "enable_key"
	if disabled {
		action = "disable_key"
	}
	if err := a.gateCodeSigningKeyAdmin(r, keyID, action, nil); err != nil {
		a.writeError(w, err)
		return
	}
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		status, err := svc.SetKeyDisabled(ctx, tenantID, principal, keyID, disabled, req.Reason, idempotencyKey)
		switch {
		case errors.Is(err, ErrCodeSigningKeyNotFound):
			return 0, nil, errStatus(http.StatusNotFound, "no code-signing key with this id")
		case err != nil:
			return 0, nil, mapCodeSigningKeyAdminError(err)
		}
		return http.StatusOK, status, nil
	})
}

// CodeSigningKeyCertificateDetached reports a removed attached chain.
type CodeSigningKeyCertificateDetached struct {
	KeyID string `json:"key_id"`
	// LeafFingerprint is the SHA-256 fingerprint of the removed chain's leaf.
	LeafFingerprint string `json:"leaf_fingerprint"`
	// ConfiguredChainServed is true when a chain configured beside the key is
	// served from now on; false means the key has no certificate chain.
	ConfiguredChainServed bool `json:"configured_chain_served"`
}

// ErrCodeSigningChainInvalid refuses a chain that does not fit its key.
var ErrCodeSigningChainInvalid = errors.New("codesign: the certificate chain does not fit this key")

// CodeSigningKeyCertificate is the certificate chain configured for a key.
type CodeSigningKeyCertificate struct {
	KeyID           string    `json:"key_id"`
	Algorithm       string    `json:"algorithm"`
	PublicKeyDER    []byte    `json:"public_key_der"`
	ChainPEM        string    `json:"chain_pem"`
	LeafFingerprint string    `json:"leaf_fingerprint"`
	NotAfter        time.Time `json:"not_after"`
	CodeSigningEKU  bool      `json:"code_signing_eku"`
	// Source says where the chain came from (P9-L1): "attached" through the
	// API, which wins, or "configured" beside the key.
	Source     string     `json:"source"`
	AttachedBy string     `json:"attached_by,omitempty"`
	AttachedAt *time.Time `json:"attached_at,omitempty"`
}

// CodeSigningKeyCertificateAttach is a chain to attach to a key, leaf first.
type CodeSigningKeyCertificateAttach struct {
	ChainPEM string `json:"chain_pem"`
}

// maxCodeSigningChainBytes bounds an attached chain.
const maxCodeSigningChainBytes = 64 << 10

// CodeSigningKeyCSRRequest names the certificate subject.
type CodeSigningKeyCSRRequest struct {
	CommonName string `json:"common_name"`
}

// CodeSigningKeyCSR is a certificate request signed by the key.
type CodeSigningKeyCSR struct {
	KeyID  string `json:"key_id"`
	CSRPEM string `json:"csr_pem"`
}

func (a *API) codeSigningKeys() (CodeSigningKeyService, bool) {
	svc, ok := a.codeSigning.(CodeSigningKeyService)
	return svc, ok && a.codeSigning != nil
}

func (a *API) getCodeSigningKeyCertificate(w http.ResponseWriter, r *http.Request) {
	svc, ok := a.codeSigningKeys()
	if !ok {
		a.writeError(w, codeSigningDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	cert, err := svc.KeyCertificate(r.Context(), tenantID, strings.TrimSpace(r.PathValue("key_id")))
	switch {
	case errors.Is(err, ErrCodeSigningKeyNotFound):
		a.writeError(w, errStatus(http.StatusNotFound, "no code-signing key with this id"))
	case errors.Is(err, ErrNoCodeSigningKeyCertificate):
		a.writeError(w, errStatus(http.StatusNotFound, "no certificate chain is attached or configured for this code-signing key"))
	case err != nil:
		a.writeError(w, err)
	default:
		a.writeJSON(w, http.StatusOK, cert)
	}
}

func (a *API) createCodeSigningKeyCSR(w http.ResponseWriter, r *http.Request) {
	svc, ok := a.codeSigningKeys()
	if !ok {
		a.writeError(w, codeSigningDisabledProblem())
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	var req CodeSigningKeyCSRRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	req.CommonName = strings.TrimSpace(req.CommonName)
	if req.CommonName == "" || len(req.CommonName) > 64 {
		a.writeError(w, errStatus(http.StatusBadRequest, "common_name is required (at most 64 characters)"))
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	keyID := strings.TrimSpace(r.PathValue("key_id"))
	if err := a.gateCodeSigningKeyAdmin(r, keyID, "csr", map[string]any{"common_name": req.CommonName}); err != nil {
		a.writeError(w, err)
		return
	}
	// Signing a certificate request is a use of the key: the service records it
	// before the request is returned, and a replayed Idempotency-Key returns the
	// same request without signing again.
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		csrPEM, err := svc.KeyCSR(ctx, tenantID, principal, keyID, req, idempotencyKey)
		if errors.Is(err, ErrCodeSigningKeyNotFound) {
			return 0, nil, errStatus(http.StatusNotFound, "no code-signing key with this id")
		}
		if err != nil {
			return 0, nil, mapCodeSigningKeyAdminError(err)
		}
		return http.StatusOK, CodeSigningKeyCSR{KeyID: keyID, CSRPEM: string(csrPEM)}, nil
	})
}

// attachCodeSigningKeyCertificate attaches or rotates a key's certificate
// chain (P9-L1): the chain is checked against the key's public key and the
// codeSigning usage, recorded, and served from the next request on, on every
// replica, without changing configuration or restarting.
func (a *API) attachCodeSigningKeyCertificate(w http.ResponseWriter, r *http.Request) {
	svc, ok := a.codeSigningKeys()
	if !ok {
		a.writeError(w, codeSigningDisabledProblem())
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	var req CodeSigningKeyCertificateAttach
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	if strings.TrimSpace(req.ChainPEM) == "" || len(req.ChainPEM) > maxCodeSigningChainBytes {
		a.writeError(w, errStatus(http.StatusBadRequest, "chain_pem is required: the PEM chain, leaf first, at most 64 KiB"))
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	keyID := strings.TrimSpace(r.PathValue("key_id"))
	if err := a.gateCodeSigningKeyAdmin(r, keyID, "attach_certificate", map[string]any{
		"chain_sha256": crypto.SHA256Hex([]byte(req.ChainPEM)),
	}); err != nil {
		a.writeError(w, err)
		return
	}
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		cert, err := svc.AttachKeyCertificate(ctx, tenantID, principal, keyID, req.ChainPEM, idempotencyKey)
		switch {
		case errors.Is(err, ErrCodeSigningKeyNotFound):
			return 0, nil, errStatus(http.StatusNotFound, "no code-signing key with this id")
		case errors.Is(err, ErrCodeSigningChainInvalid):
			return 0, nil, errStatusFrom(http.StatusUnprocessableEntity, err)
		case err != nil:
			return 0, nil, mapCodeSigningKeyAdminError(err)
		}
		return http.StatusOK, cert, nil
	})
}

// detachCodeSigningKeyCertificate removes the chain attached to a key
// (C0374), under the same policy gate and dual control as attaching one. The
// chain configured beside the key, if any, is served again.
func (a *API) detachCodeSigningKeyCertificate(w http.ResponseWriter, r *http.Request) {
	svc, ok := a.codeSigningKeys()
	if !ok {
		a.writeError(w, codeSigningDisabledProblem())
		return
	}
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
	keyID := strings.TrimSpace(r.PathValue("key_id"))
	if err := a.gateCodeSigningKeyAdmin(r, keyID, "detach_certificate", nil); err != nil {
		a.writeError(w, err)
		return
	}
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		detached, err := svc.DetachKeyCertificate(ctx, tenantID, principal, keyID, idempotencyKey)
		switch {
		case errors.Is(err, ErrCodeSigningKeyNotFound):
			return 0, nil, errStatus(http.StatusNotFound, "no code-signing key with this id")
		case errors.Is(err, ErrNoCodeSigningKeyCertificate):
			return 0, nil, errStatus(http.StatusNotFound, "no certificate chain is attached to this code-signing key")
		case err != nil:
			return 0, nil, mapCodeSigningKeyAdminError(err)
		}
		return http.StatusOK, detached, nil
	})
}

// mapCodeSigningKeyAdminError turns a pending or refused single-use approval
// into a 403 that names the approval request; other errors pass through.
func mapCodeSigningKeyAdminError(err error) error {
	var denied *ApprovalDeniedError
	if errors.As(err, &denied) {
		return denied.problem()
	}
	var refused *CodeSigningRefusal
	if errors.As(err, &refused) {
		return refused.problem()
	}
	var waiting *ApprovalRequiredError
	if errors.As(err, &waiting) {
		return waiting.problem()
	}
	if err != nil && strings.Contains(err.Error(), "approval_required:codesign:") {
		return errStatusFrom(http.StatusForbidden, err)
	}
	return err
}

// gateCodeSigningKeyAdmin applies the code-signing mutation gate to the two
// key-administration routes that use the key without signing an artifact:
// the certificate request and the certificate-chain attach (C0374). The tenant
// policy sees action code_sign with an "operation" attribute. Where dual
// control is on, the service consumes an exact single-use approval from a
// second member for each command; a service that cannot do that leaves the
// older rule in force, that the caller must also hold keys:approve.
func (a *API) gateCodeSigningKeyAdmin(r *http.Request, keyID, operation string, attrs map[string]any) error {
	p, ok := a.principalFor(r)
	if !ok {
		return errStatus(http.StatusUnauthorized, "an authenticated principal is required")
	}
	tenantID := p.TenantID
	svc, _ := a.codeSigningKeys()
	if a.gate.RequireApproval && (svc == nil || !svc.KeyAdminApprovalEnforced()) && !p.Can(authz.KeysApprove, authz.Scope{TenantID: tenantID}) {
		return errStatus(http.StatusForbidden, "forbidden: with dual control on, code-signing key "+operation+" requires the "+string(authz.KeysApprove)+" authority")
	}
	if a.gate.Policy == nil {
		return nil
	}
	in := map[string]any{"key_id": keyID, "operation": operation}
	for k, v := range attrs {
		in[k] = v
	}
	d, err := a.gate.Policy.Evaluate(r.Context(), policy.Input{
		Action: policy.ActionCodeSign, TenantID: tenantID, Subject: keyID, Actor: p.Subject, Attrs: in,
	})
	switch {
	case errors.Is(err, bulkhead.ErrRejected), errors.Is(err, policy.ErrPolicyEvaluationBusy), errors.Is(err, context.DeadlineExceeded):
		return errStatus(http.StatusServiceUnavailable, "policy engine busy; retry")
	case errors.Is(err, policy.ErrDecisionAuditUnavailable):
		return errStatus(http.StatusServiceUnavailable, "policy decision audit unavailable; retry")
	case err != nil:
		return errStatus(http.StatusForbidden, "denied by policy (evaluation error)")
	case !d.Allow:
		reason := d.Reason
		if reason == "" {
			reason = "denied by policy"
		}
		return errStatus(http.StatusForbidden, "denied by policy: "+reason)
	}
	return nil
}
