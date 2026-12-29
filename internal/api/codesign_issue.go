// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// CodeSigningKeyIssueRequest asks one of trstctl's CAs for the certificate of a code-signing
// key: the key signs a request, the CA issues under the profile, and the certificate is
// attached to the key.
type CodeSigningKeyIssueRequest struct {
	CAID        string `json:"ca_id"`
	ProfileName string `json:"profile_name"`
	// CommonName names the publisher. It may be left out when the profile lists exactly one name.
	CommonName string `json:"common_name,omitempty"`
	// TTLSeconds is the validity asked for. Without it the profile's default counts, or 90 days when it
	// has none, up to the profile's maximum.
	TTLSeconds int64 `json:"ttl_seconds,omitempty"`
}

// CodeSigningKeyCertificateIssuer is implemented by a code-signing service that issues the
// certificate of a key in one command. issue gets the PEM request the key signed and returns
// the PEM chain the CA issued, leaf first.
type CodeSigningKeyCertificateIssuer interface {
	IssueKeyCertificate(ctx context.Context, tenantID, principal, keyID string, req CodeSigningKeyIssueRequest, idempotencyKey string,
		issue func(ctx context.Context, csrPEM string) (chainPEM string, err error)) (CodeSigningKeyCertificate, error)
}

const defaultCodeSigningCertificateTTL = 90 * 24 * time.Hour

// issueCodeSigningKeyCertificate gets a certificate for a managed code-signing key from one of
// the tenant's CAs. The CA issues through the same gate as any managed-CA leaf, so its policy
// and the profile's approval rules apply. With two-person control the key's own steps (the
// signed request and the attachment) share one approval.
func (a *API) issueCodeSigningKeyCertificate(w http.ResponseWriter, r *http.Request) {
	svc, ok := a.codeSigningKeys()
	issuer, canIssue := svc.(CodeSigningKeyCertificateIssuer)
	if !ok || !canIssue {
		a.writeError(w, codeSigningDisabledProblem())
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	var req CodeSigningKeyIssueRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	keyID := strings.TrimSpace(r.PathValue("key_id"))
	if a.caHierarchy == nil {
		a.writeError(w, ErrCAHierarchyUnavailable)
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	req, err = a.completeKeyIssueRequest(r.Context(), tenantID, req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.gateCodeSigningKeyAdmin(r, keyID, "issue_certificate", map[string]any{
		"common_name": req.CommonName, "ca_id": req.CAID, "profile": req.ProfileName,
	}); err != nil {
		a.writeError(w, err)
		return
	}
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		cert, err := issuer.IssueKeyCertificate(ctx, tenantID, principal, keyID, req, idempotencyKey,
			func(ctx context.Context, csrPEM string) (string, error) {
				issued, err := a.issueManagedLeaf(ctx, tenantID, req.CAID, caIssueLeafJSON{
					CSRPem: csrPEM, TTLSeconds: req.TTLSeconds, ProfileName: req.ProfileName,
				}, nil)
				return issued.CertificatePEM, err
			})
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

// completeKeyIssueRequest fills what the profile can say (the publisher name and the validity)
// and refuses a request that cannot work before anybody is asked to approve it.
func (a *API) completeKeyIssueRequest(ctx context.Context, tenantID string, req CodeSigningKeyIssueRequest) (CodeSigningKeyIssueRequest, error) {
	req.CAID, req.ProfileName = strings.TrimSpace(req.CAID), strings.TrimSpace(req.ProfileName)
	req.CommonName = strings.TrimSpace(req.CommonName)
	if req.CAID == "" || req.ProfileName == "" {
		return req, errStatus(http.StatusBadRequest, "ca_id and profile_name are required: name the CA that issues and the code-signing profile")
	}
	if req.TTLSeconds < 0 {
		return req, errStatus(http.StatusBadRequest, "ttl_seconds cannot be negative")
	}
	if a.store == nil {
		return req, errStatus(http.StatusServiceUnavailable, "the store is not available")
	}
	record, err := a.store.GetActiveProfile(ctx, tenantID, req.ProfileName)
	if store.IsNotFound(err) {
		return req, errStatus(http.StatusBadRequest, "profile "+req.ProfileName+" is not active; create it first with profiles create")
	}
	if err != nil {
		return req, err
	}
	var spec profile.CertificateProfile
	if err := json.Unmarshal(record.Spec, &spec); err != nil {
		return req, err
	}
	if req.CommonName == "" {
		if len(spec.AllowedSubjectNames) != 1 {
			return req, errStatus(http.StatusBadRequest, "common_name is required: the profile lists several publisher names, or none")
		}
		req.CommonName = spec.AllowedSubjectNames[0]
	}
	if len(req.CommonName) > 64 {
		return req, errStatus(http.StatusBadRequest, "common_name is at most 64 characters")
	}
	if req.TTLSeconds == 0 {
		ttl := cmp.Or(time.Duration(spec.DefaultValidity), defaultCodeSigningCertificateTTL)
		if ceiling := time.Duration(spec.MaxValidity); ceiling > 0 && ceiling < ttl {
			ttl = ceiling
		}
		req.TTLSeconds = int64(ttl / time.Second)
	}
	return req, nil
}
