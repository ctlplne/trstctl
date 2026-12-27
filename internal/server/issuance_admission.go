// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// errServedDefaultProfileMissing: the configured default profile does not
// resolve for the tenant, which the mint refuses (fail closed).
var errServedDefaultProfileMissing = errors.New("server: served default profile not found")

// servedIssuanceProfile resolves the certificate profile the served mint
// applies: the issuance binding's pinned revision when one exists, else the
// configured default profile's active revision. found=false means the mint
// applies the built-in leaf profile and no certificate profile. The mint and
// the first-issuance admission check share it, so the two cannot disagree.
func servedIssuanceProfile(ctx context.Context, st *store.Store, defaultProfile, tenantID string, binding *store.OperationApprovalIssuanceBinding) (store.ProfileRecord, string, bool, error) {
	if binding != nil {
		name := strings.TrimSpace(binding.ProfileName)
		if name == "" {
			if defaultProfile == "" {
				return store.ProfileRecord{}, "", false, nil
			}
			return store.ProfileRecord{}, "", false, errors.New("server: approved issuance did not pin the configured profile revision")
		}
		if binding.ProfileID == "" || binding.ProfileVersion <= 0 || binding.ProfileSpecDigest == "" {
			return store.ProfileRecord{}, name, false, fmt.Errorf("server: approved profile %q has no immutable revision binding", name)
		}
		rec, err := st.GetProfileVersion(ctx, tenantID, name, binding.ProfileVersion)
		if err != nil {
			return store.ProfileRecord{}, name, false, fmt.Errorf("server: resolve approved profile %q version %d: %w", name, binding.ProfileVersion, err)
		}
		if rec.ID != binding.ProfileID || store.ProfileSpecDigest(rec.Spec) != binding.ProfileSpecDigest {
			return store.ProfileRecord{}, name, false, fmt.Errorf("server: approved profile %q revision evidence drifted", name)
		}
		return rec, name, true, nil
	}
	if defaultProfile == "" {
		return store.ProfileRecord{}, "", false, nil
	}
	rec, err := st.GetActiveProfile(ctx, tenantID, defaultProfile)
	if err != nil {
		if store.IsNotFound(err) {
			return store.ProfileRecord{}, defaultProfile, false, errServedDefaultProfileMissing
		}
		return store.ProfileRecord{}, defaultProfile, false, err
	}
	return rec, defaultProfile, true, nil
}

// issuanceAdmissionGuard runs, before a first issuance is recorded, the
// profile checks the mint would run. A profile that permits only ACME, say,
// refused every such issuance at the mint after the transition had been
// accepted; now the request is refused, naming the profile and its rule, before
// any event or outbox intent. When the request carries a CSR, or the identity
// stores one, key algorithm, key size, names and usages are checked as well, with
// the request the mint builds from the same CSR (profile.RequestFromCSR). A
// request with no CSR leaves those to the mint, where the generated key exists.
// It reads the served mint's own store and default profile when it runs, so the
// two cannot disagree; without a served mint there is nothing to check.
//
// It also refuses a name the built-in issuing CA must not sign for this tenant, which the
// mint would find only after the request had been accepted.
func (s *Server) issuanceAdmissionGuard(ctx context.Context, tenantID string, identity store.Identity, subjectCSRPEM string, binding *store.OperationApprovalIssuanceBinding) error {
	d, ok := s.obHandler.(*issuanceDispatcher)
	if !ok || d == nil {
		return nil
	}
	if err := s.builtInCANameAdmission(ctx, tenantID, identity, subjectCSRPEM); err != nil {
		return err
	}
	return issuanceAdmission(ctx, d.store, d.defaultProfile, tenantID, binding, s.admissionFor(identity, subjectCSRPEM))
}

// admissionRequest is what the admission check knows of an identity's issuance: the
// names the certificate will carry, and, when a CSR came with the request or is stored
// with the identity, what it asks for. Without a CSR the key is not known yet, and its
// checks wait for the mint.
type admissionRequest struct {
	info           *crypto.CSRInfo
	names          []string
	platformCA     bool
	deploymentEKUs []string
}

// admissionFor reads the request of an identity's first issuance: the CSR of the
// transition, or the one stored with the identity. A CSR that does not parse leaves
// the request without one, which the request's own validation reports. Nil means the
// identity is not an X.509 certificate.
func (s *Server) admissionFor(identity store.Identity, csrPEM string) *admissionRequest {
	if identity.Kind != store.KindX509Certificate && identity.Kind != "x509" {
		return nil
	}
	out := &admissionRequest{names: []string{identity.Name}, deploymentEKUs: s.leafProfile.AllowedExtKeyUsage}
	if selection, err := endpointIssuingAuthority(identity.Attributes); err == nil {
		out.platformCA = selection.Source == "platform"
	}
	if csrPEM = strings.TrimSpace(csrPEM); csrPEM == "" {
		csrPEM = subjectCSRFromIdentity(identity)
	}
	if csrPEM == "" {
		return out
	}
	_, info, err := crypto.ParsePublicCSRPEMWithInspector([]byte(csrPEM), func(der []byte) (crypto.CSRInfo, error) {
		info, _, err := inspectSubjectCSR(der, s.licensedCSRParser, s.licensedCSRInspector)
		return info, err
	})
	if err != nil {
		return out
	}
	out.info = &info
	if len(info.DNSNames) == 0 && strings.TrimSpace(info.CommonName) != "" {
		out.names = []string{info.CommonName}
	}
	return out
}

func (s *Server) builtInCANameAdmission(ctx context.Context, tenantID string, identity store.Identity, csrPEM string) error {
	if s.store == nil || (identity.Kind != store.KindX509Certificate && identity.Kind != "x509") {
		return nil
	}
	selection, err := endpointIssuingAuthority(identity.Attributes)
	if err != nil || selection.Source != "platform" {
		return err
	}
	shared, err := s.builtInCAShared(ctx)
	if err != nil || !shared {
		return err
	}
	names := []string{identity.Name}
	if csrPEM = strings.TrimSpace(csrPEM); csrPEM == "" {
		csrPEM = subjectCSRFromIdentity(identity)
	}
	if csrPEM != "" {
		// The certificate carries the names of the request, whatever the identity is called.
		_, names, err = decodeSubjectCSRWithInspector([]byte(csrPEM), func(der []byte) (crypto.CSRInfo, error) {
			info, _, err := inspectSubjectCSR(der, s.licensedCSRParser, s.licensedCSRInspector)
			return info, err
		})
		if err != nil {
			return err
		}
	}
	return s.builtInCANames(ctx, tenantID, names)
}

func issuanceAdmission(ctx context.Context, st *store.Store, defaultProfile, tenantID string, binding *store.OperationApprovalIssuanceBinding, csr *admissionRequest) error {
	if st == nil {
		return nil
	}
	rec, name, found, err := servedIssuanceProfile(ctx, st, defaultProfile, tenantID, binding)
	if errors.Is(err, errServedDefaultProfileMissing) {
		return orchestrator.IssuanceProfileRefused(fmt.Errorf("served default profile %q not found", name))
	}
	if err != nil || !found {
		return err
	}
	var prof profile.CertificateProfile
	if err := json.Unmarshal(rec.Spec, &prof); err != nil {
		return fmt.Errorf("server: decode profile %q: %w", name, err)
	}
	prof.Name, prof.Version = rec.Name, rec.Version
	var bindings []*store.OperationApprovalIssuanceBinding
	if binding != nil {
		bindings = append(bindings, binding)
	}
	ttl, bound, err := approvedIssuanceTTL(bindings)
	if err != nil {
		return err
	}
	if bound == nil {
		ttl = prof.LifetimeFor(0).Effective
	}
	request := profile.Request{Protocol: "api", TTL: ttl}
	validate := prof.ValidateRequestMetadata
	switch {
	case csr != nil && csr.info != nil:
		request = prof.RequestFromCSR(*csr.info, csr.names, profile.RequestContext{
			Protocol: "api", TTL: ttl, DeploymentEKUs: csr.deploymentEKUs, PlatformCA: csr.platformCA,
		})
		validate = prof.Validate
	case csr != nil:
		request.DNSNames = csr.names
	}
	if verr := validate(request); verr != nil {
		return orchestrator.IssuanceProfileRefused(verr)
	}
	return nil
}
