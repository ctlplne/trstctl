// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

// The entries of a ceremony's review record.
const (
	reviewCommonName   = "common name"
	reviewNames        = "permitted DNS domains"
	reviewPathLength   = "path length"
	reviewUsages       = "key usages"
	reviewLifetime     = "lifetime in seconds"
	reviewKeyAlgorithm = "key algorithm"
	reviewOperation    = "operation"
	reviewAuthority    = "authority"
	reviewParent       = "parent"
	reviewReason       = "reason"
	// What a new authority takes over from its parent when the settings name none.
	reviewInheritedNames  = "inherited permitted DNS domains"
	reviewInheritedUsages = "inherited key usages"
	// What a certificate that already stands, or that a cross-signature will be, says.
	reviewOtherNames = "other permitted names"
	reviewExcluded   = "excluded names"
	reviewSHA256     = "certificate SHA-256"
	reviewKeySHA256  = "public key SHA-256"
	reviewNotAfter   = "valid until"
	// reviewOrganization is absent for a CA without one.
	reviewOrganization = "organization"
	// reviewRequest keeps what the ceremony was started with, as JSON.
	reviewRequest = "approved request"
	reviewOutside = "key from outside"
	// Whom a standing approval admits.
	reviewPrincipal   = "principal"
	reviewTrustDomain = "trust domain"
	reviewValidFor    = "approval in seconds"
)

// reviewedCASettings is how a ceremony remembers the settings that its custodians reviewed: JSON
// text of setting name to value, so that a request that differs can name the setting.
func reviewedCASettings(spec api.CASpec) string {
	return reviewedText(reviewedSettings(spec))
}

func reviewedSettings(spec api.CASpec) map[string]string {
	list := func(values []string) string {
		sorted := slices.Sorted(slices.Values(values))
		return strings.Join(sorted, ", ")
	}
	algorithm := strings.ToLower(spec.SignatureAlgorithm)
	if algorithm == "" {
		algorithm = defaultCAKeyAlgorithm
	}
	record := map[string]string{
		reviewCommonName:   spec.CommonName,
		reviewNames:        list(spec.PermittedDNSDomains),
		reviewPathLength:   strconv.Itoa(spec.MaxPathLen),
		reviewUsages:       list(spec.ExtendedKeyUsages),
		reviewLifetime:     strconv.FormatInt(spec.TTLSeconds, 10),
		reviewKeyAlgorithm: algorithm,
	}
	if spec.Organization != "" {
		record[reviewOrganization] = spec.Organization
	}
	return record
}

func reviewedText(record map[string]string) string {
	text, err := json.Marshal(record)
	if err != nil || len(text) > maxReviewedCASettings {
		return ""
	}
	return string(text)
}

// defaultCAKeyAlgorithm is the key a CA gets when the request names none.
const defaultCAKeyAlgorithm = "ecdsa-p256"

// maxReviewedCASettings is what the read model keeps of the settings. A CA with a longer list of
// names has a ceremony that says only that the settings differ.
const maxReviewedCASettings = 16384

// ceremonyReviewRecord is what a custodian reads before deciding. Everything in it comes from
// what the approval binds: the settings of a new authority, or the certificate itself where the
// ceremony takes or signs one, with the authorities it touches. Only the reason is the opener's
// own words. A request is compared on the settings, so the other entries never count as a
// difference. A ceremony that cannot be described is not started.
func (h *caHierarchyService) ceremonyReviewRecord(ctx context.Context, tenantID string, req api.CACeremonyStartRequest, spec api.CASpec) (string, error) {
	record := map[string]string{}
	if strings.TrimSpace(spec.CommonName) != "" {
		record = reviewedSettings(spec)
	}
	record[reviewOperation] = req.Operation
	record[reviewReason] = strings.TrimSpace(req.Reason)
	authority, parent, err := h.reviewedAuthorities(ctx, tenantID, req)
	if err != nil {
		return "", err
	}
	if authority != nil {
		record[reviewAuthority] = authority.CommonName
	}
	if parent != nil {
		record[reviewParent] = parent.CommonName
	}
	if err := h.describeCeremonyPayload(ctx, tenantID, req, authority, parent, record); err != nil {
		return "", err
	}
	text := withApprovedRequest(record, req)
	if text == "" {
		return "", fmt.Errorf("%w: these settings are too long to show to the custodians in full. Shorten the reason or the list of names", api.ErrCAHierarchyInvalid)
	}
	return text, nil
}

// withApprovedRequest is the record's text with the request in it, or without the request when
// the two together are longer than the read model keeps. A signer handle is not shown to
// readers, so a request that names one is left out.
func withApprovedRequest(record map[string]string, req api.CACeremonyStartRequest) string {
	req.Threshold, req.FindExistingRoot = 0, false
	if request, err := json.Marshal(req); err == nil && req.SignerHandle == "" {
		record[reviewRequest] = string(request)
		if text := reviewedText(record); text != "" {
			return text
		}
		delete(record, reviewRequest)
	}
	return reviewedText(record)
}

// reviewedAuthorities finds the authority that a ceremony acts on and the parent above it.
func (h *caHierarchyService) reviewedAuthorities(ctx context.Context, tenantID string, req api.CACeremonyStartRequest) (authority, parent *store.CAAuthority, err error) {
	parentID := strings.TrimSpace(req.ParentID)
	if id := strings.TrimSpace(req.AuthorityID); id != "" {
		found, err := h.store.GetCAAuthority(ctx, tenantID, id)
		if err != nil {
			return nil, nil, err
		}
		authority = &found
		if parentID == "" && found.ParentID != nil {
			parentID = *found.ParentID
		}
	}
	if parentID != "" {
		found, err := h.store.GetCAAuthority(ctx, tenantID, parentID)
		if err != nil {
			return nil, nil, err
		}
		parent = &found
	}
	return authority, parent, nil
}

func (h *caHierarchyService) describeCeremonyPayload(ctx context.Context, tenantID string, req api.CACeremonyStartRequest, authority, parent *store.CAAuthority, record map[string]string) error {
	switch req.Operation {
	case "create_root", "rekey_ca", "release_managed_ca_leaf":
		return nil
	case "create_intermediate", "create_offline_intermediate", "prepare_existing_ca":
		inheritCASettings(parent, record)
		return nil
	case "issue_intermediate_csr":
		inheritCASettings(parent, record)
		return describeCSRKey(req.CSRPem, record)
	case operationGrantUpstreamStandingApproval:
		inheritCASettings(authority, record)
		record[reviewPrincipal], record[reviewTrustDomain] = req.Principal, req.TrustDomain
		record[reviewValidFor] = strconv.FormatInt(req.ValidForSeconds, 10)
		return nil
	case "revoke_ca", operationPublishLastCRL:
		der, err := firstCertDER(authority.CertificatePEM)
		if err != nil {
			return err
		}
		info, err := certinfo.Inspect(der)
		if err != nil {
			return err
		}
		record[reviewSHA256] = info.SHA256Fingerprint
		return nil
	case "import_offline_root", "rekey_offline_root":
		return describeCertificatePEM(req.CertificatePEM, record)
	case "import_existing_ca", "import_ca_key":
		chain, _, err := certificateChainPEM(req.CertificatePEM)
		if err != nil {
			return err
		}
		return describeCertificate(chain[0], record)
	case "import_offline_cross_sign":
		return describeCertificatePEM(req.CrossCertificatePEM, record)
	case "cross_sign_ca":
		return h.describeCrossSignature(ctx, tenantID, req.TargetCertificatePEM, authority, record)
	default:
		return fmt.Errorf("%w: ceremony operation %q cannot be shown to its custodians", api.ErrCAHierarchyInvalid, req.Operation)
	}
}

// inheritCASettings records what a new authority takes over from the one above it, so that a
// custodian does not read "no limit" where the parent's limit applies.
func inheritCASettings(parent *store.CAAuthority, record map[string]string) {
	if parent == nil {
		return
	}
	if record[reviewNames] == "" {
		record[reviewInheritedNames] = strings.Join(parent.PermittedDNSNames, ", ")
	}
	if record[reviewUsages] == "" {
		record[reviewInheritedUsages] = strings.Join(parent.EKUs, ", ")
	}
}

func describeCSRKey(csrPEM string, record map[string]string) error {
	der, err := csrDERFromPEM(csrPEM)
	if err != nil {
		return err
	}
	info, err := crypto.InspectCSR(der)
	if err != nil {
		return fmt.Errorf("%w: %v", api.ErrCAHierarchyInvalid, err)
	}
	record[reviewKeyAlgorithm], record[reviewKeySHA256] = strings.ToLower(info.KeyAlgorithm), info.SPKISHA256
	return nil
}

func describeCertificatePEM(certificatePEM string, record map[string]string) error {
	der, _, err := singleCertificatePEM(certificatePEM)
	if err != nil {
		return err
	}
	return describeCertificate(der, record)
}

func describeCertificate(der []byte, record map[string]string) error {
	terms, err := crypto.DescribeCA(der)
	if err != nil {
		return fmt.Errorf("%w: %v", api.ErrCAHierarchyInvalid, err)
	}
	return recordCertificateTerms(der, terms, record)
}

// describeCrossSignature records the certificate that will be signed: the subject and key of the
// one given, with the limits and the end that the signing authority leaves it.
func (h *caHierarchyService) describeCrossSignature(ctx context.Context, tenantID, targetPEM string, signer *store.CAAuthority, record map[string]string) error {
	target, _, err := singleCertificatePEM(targetPEM)
	if err != nil {
		return err
	}
	signerDER, err := firstCertDER(signer.CertificatePEM)
	if err != nil {
		return err
	}
	terms, err := crypto.DescribeCrossSignature(signerDER, target)
	if err != nil {
		return fmt.Errorf("%w: %v", api.ErrCAHierarchyInvalid, err)
	}
	if err := recordCertificateTerms(target, terms, record); err != nil {
		return err
	}
	held, err := h.holdsCAKey(ctx, tenantID, record[reviewKeySHA256])
	if err == nil && !held {
		record[reviewOutside] = "true"
	}
	return err
}

// holdsCAKey says whether one of the organization's authorities signs with the key.
func (h *caHierarchyService) holdsCAKey(ctx context.Context, tenantID, keySHA256 string) (bool, error) {
	authorities, err := h.store.ListCAAuthorities(ctx, tenantID)
	if err != nil {
		return false, err
	}
	for _, authority := range authorities {
		der, err := firstCertDER(authority.CertificatePEM)
		if err != nil || authority.SignerHandle == "" {
			continue
		}
		info, err := certinfo.Inspect(der)
		if err != nil {
			return false, err
		}
		if info.SPKISHA256 == keySHA256 {
			return true, nil
		}
	}
	return false, nil
}

func recordCertificateTerms(der []byte, terms crypto.CATerms, record map[string]string) error {
	info, err := certinfo.Inspect(der)
	if err != nil {
		return fmt.Errorf("%w: %v", api.ErrCAHierarchyInvalid, err)
	}
	name := info.CommonName
	if name == "" {
		name = info.Subject
	}
	delete(record, reviewLifetime)
	record[reviewCommonName] = name
	record[reviewKeyAlgorithm] = strings.ToLower(info.KeyAlgorithm)
	record[reviewSHA256], record[reviewKeySHA256] = info.SHA256Fingerprint, info.SPKISHA256
	record[reviewNames] = strings.Join(terms.PermittedDNS, ", ")
	record[reviewOtherNames] = strings.Join(terms.OtherPermitted, ", ")
	record[reviewExcluded] = strings.Join(terms.Excluded, ", ")
	record[reviewPathLength] = strconv.Itoa(terms.MaxPathLen)
	record[reviewUsages] = strings.Join(terms.Usages, ", ")
	record[reviewNotAfter] = terms.NotAfter.UTC().Format(time.RFC3339)
	return nil
}

// ceremonyReview reads the record back. It answers nil for a ceremony that kept none.
func ceremonyReview(text string) *api.CACeremonyReview {
	var record map[string]string
	if text == "" || json.Unmarshal([]byte(text), &record) != nil {
		return nil
	}
	list := func(value string) []string {
		if value == "" {
			return []string{}
		}
		return strings.Split(value, ", ")
	}
	ttl, _ := strconv.ParseInt(record[reviewLifetime], 10, 64)
	validFor, _ := strconv.ParseInt(record[reviewValidFor], 10, 64)
	limited := func(own, inherited string) []string {
		if record[own] != "" {
			return list(record[own])
		}
		return list(record[inherited])
	}
	out := &api.CACeremonyReview{
		Operation: record[reviewOperation], CommonName: record[reviewCommonName], Organization: record[reviewOrganization],
		Authority: record[reviewAuthority], Parent: record[reviewParent],
		KeyAlgorithm: record[reviewKeyAlgorithm], TTLSeconds: ttl,
		PermittedDNSDomains: limited(reviewNames, reviewInheritedNames), ExtendedKeyUsages: limited(reviewUsages, reviewInheritedUsages),
		OtherPermittedNames: list(record[reviewOtherNames]), ExcludedNames: list(record[reviewExcluded]),
		CertificateSHA256: record[reviewSHA256], PublicKeySHA256: record[reviewKeySHA256], NotAfter: record[reviewNotAfter],
		OutsideKey: record[reviewOutside] == "true", Principal: record[reviewPrincipal],
		TrustDomain: record[reviewTrustDomain], ValidForSeconds: validFor,
		Reason: record[reviewReason],
	}
	if depth, err := strconv.Atoi(record[reviewPathLength]); err == nil {
		out.MaxPathLen = &depth
	}
	var request api.CACeremonyStartRequest
	if json.Unmarshal([]byte(record[reviewRequest]), &request) == nil {
		out.ApprovedRequest = &request
	}
	return out
}

// requireSettingsAsReviewed refuses a request whose settings differ from those that the ceremony's
// custodians reviewed, and says which differ. A ceremony that did not keep the settings, or a
// request that matches, is left to the checks that follow.
func (h *caHierarchyService) requireSettingsAsReviewed(ctx context.Context, tenantID, ceremonyID, purpose string, spec api.CASpec) error {
	c, err := h.store.GetKeyCeremony(ctx, tenantID, ceremonyID)
	if err != nil || c.Status != "pending" || c.Purpose == purpose || c.Reviewed == "" {
		return nil
	}
	differs := changedCASettings(c.Reviewed, reviewedCASettings(spec))
	if len(differs) == 0 {
		return nil
	}
	return fmt.Errorf("%w: these settings are not the ones that the custodians approved for ceremony %s: %s. Put the approved settings back, or start a new ceremony for these and have it approved",
		api.ErrCAHierarchyConflict, ceremonyID, strings.Join(differs, "; "))
}

// changedCASettings names, one sentence each, the settings that differ between two texts made by
// reviewedCASettings. It names none when either text is not one.
func changedCASettings(approvedText, requestedText string) []string {
	var approved, requested map[string]string
	if json.Unmarshal([]byte(approvedText), &approved) != nil || json.Unmarshal([]byte(requestedText), &requested) != nil {
		return nil
	}
	var differs []string
	for _, name := range slices.Sorted(maps.Keys(requested)) {
		if value, reviewed := approved[name]; reviewed && value != requested[name] {
			differs = append(differs, fmt.Sprintf("the %s was %q when it was approved and is %q now", name, approved[name], requested[name]))
		}
	}
	return differs
}
