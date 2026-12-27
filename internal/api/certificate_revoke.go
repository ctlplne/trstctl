// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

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
		count := len(request.CertificateIDs)
		return 0, nil, setApprovalRefusal(denial, "certificate_approval_required",
			fmt.Sprintf("Revoking %d %s", count, plural(count, "certificate")), map[string]any{"certificate_count": count})
	}
	if errors.Is(err, orchestrator.ErrCertificateRevocationNeedsApproval) {
		return 0, nil, errStatus(http.StatusForbidden, "Revoking a CA certificate signed for a key held outside trstctl needs a second person to approve it.")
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
		return 0, nil, approvalAPIError(err)
	}
	a.noticeRevokedButServed(ctx, tenantID, request.Reason, result.Items)
	return http.StatusOK, result, nil
}

// noticeRevokedButServed says which revoked certificates an endpoint still serves.
// Revocation tells clients to refuse a certificate; it does not take it off the endpoint.
func (a *API) noticeRevokedButServed(ctx context.Context, tenantID, reason string, items []orchestrator.BulkRevokeItem) {
	var revoked []string
	for _, item := range items {
		if item.Status == "revoked" || item.Status == "queued" {
			revoked = append(revoked, item.ID)
		}
	}
	if len(revoked) == 0 {
		return
	}
	serving, err := a.store.IdentitiesServing(ctx, tenantID, revoked)
	if err != nil {
		// The revocation is recorded; the answer must not turn into a failure.
		slog.WarnContext(ctx, "could not tell which endpoints still serve a revoked certificate", slog.String("error", err.Error()))
		return
	}
	for i := range items {
		if names := serving[items[i].ID]; len(names) > 0 {
			items[i].Notice = revokedButServedNotice(names, reason)
		}
	}
}

func revokedButServedNotice(names []string, reason string) string {
	const most = 5
	who := strings.Join(names[:min(len(names), most)], ", ")
	if more := len(names) - most; more > 0 {
		who += fmt.Sprintf(" and %d more", more)
	}
	verb, one := "still serves", "it"
	if len(names) > 1 {
		verb, one = "still serve", "them"
	}
	if store.ReplacedWhenRevoked(reason) {
		return fmt.Sprintf("%s %s this certificate. The next lifecycle check starts its replacement; see GET /api/v1/lifecycle/automation-plan. The identity stays and keeps the revoked certificate in its history, so nothing is left to retire. Retire the identity only when its site goes out of service.", who, verb)
	}
	return fmt.Sprintf("%s %s this certificate, and trstctl replaces none that was revoked as %s. Take %s out of service, or authorize a new certificate.", who, verb, reason, one)
}

// revokeCertificatesAs revokes exact certificates as principal, through the
// certificate's own gate (certs:revoke, ABAC, policy and dual control) and its
// issuing authority. It writes no response, so an access review's decision
// (Q1-L1) runs the same revocation an operator's request does. A gate denial
// is a *gateError. Where two-person control applies, one approval covers the
// whole set, and the denial that asks for it names the approval request.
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
	approval, err := a.certificateSetApproval(ctx, tenantID, commandKey, principal, request)
	var spent *gateError
	if errors.As(err, &spent) && spent.approval != nil && spent.approval.Disposition == ApprovalDispositionConsumed {
		// A repeat after the command ran: the retained result answers it, or the
		// approval is refused as already used.
		use := approvalUse(*spent.approval)
		approval, err = &use, nil
	} else {
		spent = nil
	}
	if err != nil {
		return orchestrator.BulkRevokeResult{}, err
	}
	result, err := a.orch.BulkRevokeCertificates(ctx, tenantID, commandKey, crypto.SHA256Hex(material),
		request.CertificateIDs, request.Reason, orchestrator.CertificateRevocationChecks{
			Authority: a.certRevocationAuthority,
			Authorize: a.certificateRevocationAuthorize(tenantID, principal, approval != nil),
			Approval:  approval,
		})
	if spent != nil && errors.Is(err, store.ErrApprovalConsumed) {
		return orchestrator.BulkRevokeResult{}, spent
	}
	return result, err
}

// certificateRevocationAuthorize is the per-certificate gate of a batch. When the
// approval of the whole set is in hand, it runs every check but the approval.
func (a *API) certificateRevocationAuthorize(tenantID string, principal authz.Principal, approved bool) func(context.Context, store.Certificate) error {
	return func(ctx context.Context, certificate store.Certificate) error {
		gate := a.gate
		switch {
		case approved:
			gate.RequireApproval = false
		case !gate.RequireApproval:
			required, err := a.orch.CertificateRevocationRequiresApproval(ctx, tenantID, certificate.ID, gate.Profile)
			if err != nil {
				return err
			}
			gate.RequireApproval = required
		}
		return gate.checkBulkRevocation(ctx, principal, tenantID, certificate.ID, certificateRevocationAttrs(certificate))
	}
}

func certificateRevocationAttrs(certificate store.Certificate) map[string]string {
	ownerID := ""
	if certificate.OwnerID != nil {
		ownerID = *certificate.OwnerID
	}
	return map[string]string{
		"certificate.id": certificate.ID, "certificate.subject": certificate.Subject,
		"certificate.status": certificate.Status, "certificate.fingerprint": certificate.Fingerprint,
		"owner_id": ownerID, "transition.to": "revoked", "resource.kind": "certificate",
	}
}
