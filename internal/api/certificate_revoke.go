// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// CertificateRevocationAuthorityResolver is read-only. The assembled server
// verifies the actual public certificate against an issuer whose revocation
// ledger and publisher it serves. It must not guess from serials or names.
type CertificateRevocationAuthorityResolver func(context.Context, store.Certificate) (string, error)

func WithCertificateRevocationAuthority(resolver CertificateRevocationAuthorityResolver) Option {
	return func(c *config) { c.certRevocationAuthority = resolver }
}

func (a *API) revokeSelectedCertificates(w http.ResponseWriter, ctx context.Context, tenantID, commandKey, route string, principal authz.Principal, request bulkRevokeRequest) (int, any, error) {
	result, err := a.revokeCertificatesAs(ctx, tenantID, commandKey, route, principal, request)
	var denial *gateError
	if errors.As(err, &denial) {
		return 0, nil, errStatus(denial.status, denial.detail)
	}
	if errors.Is(err, orchestrator.ErrCertificateRevocationInvalid) {
		return 0, nil, errStatus(http.StatusBadRequest, fmt.Sprintf("supply 1 to %d valid certificate_ids and an RFC 5280 reason", projections.MaxCertificateRevocationBatch))
	}
	if errors.Is(err, store.ErrIdempotencyConflict) {
		return 0, nil, errStatus(http.StatusConflict, "Idempotency-Key was already used for a different certificate revocation request")
	}
	if errors.Is(err, events.ErrEventIDIndexBehind) {
		w.Header().Set("Retry-After", "1")
		return 0, nil, errStatus(http.StatusServiceUnavailable,
			"certificate revocation history is catching up; retry with the same Idempotency-Key")
	}
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, result, nil
}

// revokeCertificatesAs revokes exact certificates as principal, through the
// certificate's own gate (certs:revoke, ABAC, policy and dual control) and its
// issuing authority. It writes no response, so an access review's decision
// (Q1-L1) runs the same revocation an operator's request does. A gate denial
// is a *gateError.
func (a *API) revokeCertificatesAs(ctx context.Context, tenantID, commandKey, route string, principal authz.Principal, request bulkRevokeRequest) (orchestrator.BulkRevokeResult, error) {
	// Require mutation authority even if every supplied ID is absent. Per-object
	// policy and approval checks below still narrow this coarse permission.
	if !principal.Can(authz.CertsRevoke, authz.Scope{TenantID: tenantID}) {
		return orchestrator.BulkRevokeResult{}, &gateError{status: http.StatusForbidden, detail: "certificate revocation requires certs:revoke authority"}
	}
	if len(request.IDs) != 0 || len(request.IdentityIDs) != 0 || request.OwnerID != "" || request.IssuerID != "" || request.Kind != "" || request.Status != "" {
		return orchestrator.BulkRevokeResult{}, errStatus(http.StatusBadRequest, "certificate_ids selects exact certificates; do not mix it with identity ids or identity criteria")
	}
	if a.certRevocationAuthority == nil {
		return orchestrator.BulkRevokeResult{}, errStatus(http.StatusServiceUnavailable, "certificate revocation authority is not configured")
	}
	material, err := json.Marshal(struct {
		Domain    string            `json:"domain"`
		Route     string            `json:"route"`
		Principal string            `json:"principal"`
		Request   bulkRevokeRequest `json:"request"`
	}{"trstctl.api.certificate-revocation.v1", route, principal.Subject, request})
	if err != nil {
		return orchestrator.BulkRevokeResult{}, err
	}
	return a.orch.BulkRevokeCertificates(ctx, tenantID, commandKey, crypto.SHA256Hex(material),
		request.CertificateIDs, request.Reason, orchestrator.CertificateRevocationChecks{
			Authority: a.certRevocationAuthority,
			Authorize: func(ctx context.Context, certificate store.Certificate) error {
				ownerID := ""
				if certificate.OwnerID != nil {
					ownerID = *certificate.OwnerID
				}
				attrs := map[string]string{
					"certificate.id": certificate.ID, "certificate.subject": certificate.Subject,
					"certificate.status": certificate.Status, "certificate.fingerprint": certificate.Fingerprint,
					"owner_id": ownerID, "transition.to": "revoked", "resource.kind": "certificate",
				}
				gate := a.gate
				if !gate.RequireApproval {
					required, err := a.orch.CertificateRevocationRequiresApproval(ctx, tenantID, certificate.ID, gate.Profile)
					if err != nil {
						return err
					}
					gate.RequireApproval = required
				}
				return gate.checkBulkRevocation(ctx, principal, tenantID, certificate.ID, attrs)
			},
		})
}
