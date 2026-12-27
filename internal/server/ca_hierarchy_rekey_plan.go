// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/decommission/release"
	"trstctl.com/trstctl/internal/store"
)

func emptyCASpec(spec api.CASpec) bool {
	return spec.CommonName == "" && spec.Organization == "" && len(spec.PermittedDNSDomains) == 0 && spec.MaxPathLen == 0 &&
		len(spec.ExtendedKeyUsages) == 0 && spec.TTLSeconds == 0 && spec.SignatureAlgorithm == ""
}

func rekeyAuthoritySpec(ca store.CAAuthority, ttlSeconds int64) api.CASpec {
	return api.CASpec{
		CommonName: ca.CommonName, Organization: crypto.SubjectOrganizationPEM([]byte(ca.CertificatePEM)), PermittedDNSDomains: append([]string(nil), ca.PermittedDNSNames...),
		MaxPathLen: ca.MaxPathLen, ExtendedKeyUsages: append([]string(nil), ca.EKUs...),
		TTLSeconds: ttlSeconds, SignatureAlgorithm: "ecdsa-p256",
	}
}

// ceremonyPurposeAndSpec binds a re-key approval to the authority's current
// profile, the requested lifetime, and the operator's reason. Preview and
// start share this validation so the displayed plan is the executed plan.
func (h *caHierarchyService) ceremonyPurposeAndSpec(ctx context.Context, tenantID string, req api.CACeremonyStartRequest) (string, api.CASpec, error) {
	// Settings that the approval does not bind must not travel beside it.
	switch req.Operation {
	case "revoke_ca", "cross_sign_ca", "import_offline_cross_sign", "release_managed_ca_leaf", operationPublishLastCRL:
		if !emptyCASpec(req.Spec) {
			return "", api.CASpec{}, fmt.Errorf("%w: %s takes no spec: what it signs or ends is named by the authority and the certificate", api.ErrCAHierarchyInvalid, req.Operation)
		}
	}
	if req.Operation == "revoke_ca" {
		if strings.TrimSpace(req.AuthorityID) == "" {
			return "", api.CASpec{}, fmt.Errorf("%w: authority_id is required for revoke_ca", api.ErrCAHierarchyInvalid)
		}
		if _, err := caRevocationReasonCode(strings.TrimSpace(req.Reason)); err != nil {
			return "", api.CASpec{}, err
		}
		authority, err := h.store.GetCAAuthority(ctx, tenantID, strings.TrimSpace(req.AuthorityID))
		if err != nil {
			return "", api.CASpec{}, err
		}
		if err := validateAuthorityRevocation(authority); err != nil {
			return "", api.CASpec{}, err
		}
		purpose, err := revokeCAPurpose(authority, strings.TrimSpace(req.Reason))
		return purpose, api.CASpec{}, err
	}
	if req.Operation == operationPublishLastCRL {
		authority, err := h.store.GetCAAuthority(ctx, tenantID, strings.TrimSpace(req.AuthorityID))
		if err != nil {
			return "", api.CASpec{}, err
		}
		purpose, err := lastCRLPurpose(authority)
		return purpose, api.CASpec{}, err
	}
	if req.Operation == operationGrantUpstreamStandingApproval {
		purpose, err := h.upstreamStandingApprovalCeremonyPurpose(ctx, tenantID, req)
		return purpose, req.Spec, err
	}
	if req.Operation == "release_managed_ca_leaf" {
		if req.Threshold < 2 {
			return "", api.CASpec{}, fmt.Errorf("%w: release requires at least two distinct custodians", api.ErrCAHierarchyInvalid)
		}
		review, err := release.NewReviewer(h.store, h.log).Preview(ctx, tenantID, req.AuthorityID,
			release.Request{CertificateID: req.DependentID,
				ExpectedCertificateSHA256: req.ExpectedCertificateSHA256,
				Reason:                    req.Reason, RiskAccepted: req.RiskAccepted}, time.Now().UTC())
		if err != nil {
			if errors.Is(err, release.ErrInvalid) {
				return "", api.CASpec{}, fmt.Errorf("%w: %v", api.ErrCAHierarchyInvalid, err)
			}
			return "", api.CASpec{}, fmt.Errorf("%w: %v", api.ErrCAHierarchyConflict, err)
		}
		return review.Purpose(), api.CASpec{}, nil
	}
	if req.Operation != "rekey_ca" {
		if (req.Operation == "import_existing_ca" || req.Operation == "prepare_existing_ca" || req.Operation == "import_ca_key") && req.ParentID != "" {
			chainDER, _, err := certificateChainPEM(req.CertificatePEM)
			if err != nil {
				return "", api.CASpec{}, err
			}
			parent, err := h.store.GetCAAuthority(ctx, tenantID, req.ParentID)
			if err != nil {
				return "", api.CASpec{}, err
			}
			if req.Operation == "import_existing_ca" || req.Operation == "import_ca_key" {
				if err := validateImportedCAParent(parent, chainDER); err != nil {
					return "", api.CASpec{}, err
				}
			} else if err := validatePreparedCAIssuerParent(parent, chainDER); err != nil {
				return "", api.CASpec{}, err
			}
		}
		purpose, err := hierarchyPurposeFromStartRequest(req)
		if err != nil {
			return "", api.CASpec{}, err
		}
		switch req.Operation {
		case "create_intermediate", "issue_intermediate_csr":
			issuer, err := h.store.GetCAAuthority(ctx, tenantID, strings.TrimSpace(req.ParentID))
			if err != nil {
				return "", api.CASpec{}, err
			}
			if err := validateOnlineCeremonyIssuer(issuer); err != nil {
				return "", api.CASpec{}, err
			}
			if err := validateIntermediateIssuerPathLength(issuer); err != nil {
				return "", api.CASpec{}, err
			}
		case "cross_sign_ca":
			issuer, err := h.store.GetCAAuthority(ctx, tenantID, strings.TrimSpace(req.AuthorityID))
			if err != nil {
				return "", api.CASpec{}, err
			}
			if err := validateOnlineCeremonyIssuer(issuer); err != nil {
				return "", api.CASpec{}, err
			}
		}
		return purpose, req.Spec, nil
	}
	if strings.TrimSpace(req.AuthorityID) == "" {
		return "", api.CASpec{}, fmt.Errorf("%w: authority_id is required for rekey_ca", api.ErrCAHierarchyInvalid)
	}
	if req.Spec.TTLSeconds <= 0 || req.Spec.TTLSeconds > math.MaxInt64/int64(time.Second) {
		return "", api.CASpec{}, fmt.Errorf("%w: spec.ttl_seconds must be a positive number of seconds for a re-key", api.ErrCAHierarchyInvalid)
	}
	if strings.TrimSpace(req.Reason) == "" {
		return "", api.CASpec{}, fmt.Errorf("%w: reason is required for rekey_ca", api.ErrCAHierarchyInvalid)
	}
	authority, err := h.store.GetCAAuthority(ctx, tenantID, strings.TrimSpace(req.AuthorityID))
	if err != nil {
		return "", api.CASpec{}, err
	}
	if err := validateAuthorityRekey(authority); err != nil {
		return "", api.CASpec{}, err
	}
	if authority.Kind == "intermediate" {
		if authority.ParentID == nil || *authority.ParentID == "" {
			return "", api.CASpec{}, fmt.Errorf("%w: intermediate CA has no parent authority", api.ErrCAHierarchyInvalid)
		}
		parent, err := h.store.GetCAAuthority(ctx, tenantID, *authority.ParentID)
		if err != nil {
			return "", api.CASpec{}, err
		}
		if err := validateOnlineRekeyParent(parent); err != nil {
			return "", api.CASpec{}, err
		}
	}
	spec := rekeyAuthoritySpec(authority, req.Spec.TTLSeconds)
	if field := rekeySpecMismatch(req.Spec, spec); field != "" {
		return "", api.CASpec{}, fmt.Errorf("%w: spec.%s must equal %s for a re-key of this authority; a re-key keeps the authority's profile and changes only its key and lifetime",
			api.ErrCAHierarchyInvalid, field, rekeySpecWant(field, spec))
	}
	purpose, err := rekeyCAPurpose(authority.ID, spec, req.Reason)
	return purpose, spec, err
}

// rekeySpecMismatch names the first field of the requested spec that differs from the spec that
// the authority's own profile gives, or "".
func rekeySpecMismatch(got, want api.CASpec) string {
	switch {
	case got.CommonName != want.CommonName:
		return "common_name"
	case got.MaxPathLen != want.MaxPathLen:
		return "max_path_len"
	case !sameStringSet(got.PermittedDNSDomains, want.PermittedDNSDomains):
		return "permitted_dns_domains"
	case !sameStringSet(got.ExtendedKeyUsages, want.ExtendedKeyUsages):
		return "extended_key_usages"
	case !strings.EqualFold(got.SignatureAlgorithm, want.SignatureAlgorithm):
		return "signature_algorithm"
	}
	return ""
}

// rekeySpecWant is the value of one spec field that the re-key needs, in words.
func rekeySpecWant(field string, want api.CASpec) string {
	switch field {
	case "common_name":
		return fmt.Sprintf("%q", want.CommonName)
	case "max_path_len":
		return strconv.Itoa(want.MaxPathLen)
	case "permitted_dns_domains":
		return fmt.Sprintf("%q", want.PermittedDNSDomains)
	case "extended_key_usages":
		return fmt.Sprintf("%q", want.ExtendedKeyUsages)
	}
	return fmt.Sprintf("%q", want.SignatureAlgorithm)
}

func validateOnlineCeremonyIssuer(issuer store.CAAuthority) error {
	if issuer.SignerHandle == "" {
		return fmt.Errorf("%w: offline issuer cannot perform online signing; use the offline certificate or CSR import ceremony", api.ErrCAHierarchyInvalid)
	}
	if issuer.Status != "active" {
		return fmt.Errorf("%w: online signing issuer must be active", api.ErrCAHierarchyConflict)
	}
	return nil
}

func validateOnlineRekeyParent(parent store.CAAuthority) error {
	if parent.SignerHandle == "" {
		return fmt.Errorf("%w: offline parent cannot sign an online CA re-key; use prepare_existing_ca and have the external issuer sign its public CSR", api.ErrCAHierarchyInvalid)
	}
	if parent.Status != "active" {
		return fmt.Errorf("%w: re-key parent CA must be active", api.ErrCAHierarchyConflict)
	}
	return nil
}

func rekeyCAPurpose(authorityID string, spec api.CASpec, reason string) (string, error) {
	authorityID = strings.TrimSpace(authorityID)
	if authorityID == "" {
		return "", fmt.Errorf("%w: authority_id is required for rekey_ca", api.ErrCAHierarchyInvalid)
	}
	payload, err := json.Marshal(struct {
		AuthorityID string     `json:"authority_id"`
		Spec        api.CASpec `json:"spec"`
		Reason      string     `json:"reason"`
	}{authorityID, spec, strings.TrimSpace(reason)})
	if err != nil {
		return "", err
	}
	return "ca-rekey-v2:" + crypto.SHA256Hex(payload), nil
}

// validateIntermediateIssuerPathLength refuses, before custodians approve and
// before the ceremony's key is made, an intermediate under a CA whose
// path-length constraint is exhausted. Found only at execution, the failure
// used to destroy the approved ceremony.
func validateIntermediateIssuerPathLength(issuer store.CAAuthority) error {
	der, err := firstCertDER(issuer.CertificatePEM)
	if err != nil {
		return err
	}
	if err := crypto.ParentCanSignIntermediate(der); err != nil {
		if errors.Is(err, crypto.ErrParentPathLengthExhausted) {
			return fmt.Errorf("%w: CA %q has max_path_len 0, so it cannot sign an intermediate CA; create the root with max_path_len of at least 1 to build a hierarchy under it",
				api.ErrCAHierarchyInvalid, issuer.CommonName)
		}
		return err
	}
	return nil
}
