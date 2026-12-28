// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/switchkit"
)

// protectNames applies the rules that protect names to what the chosen rule asks. It makes
// the requirement ask for a second person for a protected name, and waives the chosen rule's
// own approval for a renewal or an exception.
func (a *API) protectNames(ctx context.Context, tenantID string, requirement *orchestrator.ProfileApprovalRequirement, names profile.AskedNames, renewal bool) error {
	if a.store == nil {
		return nil
	}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	verdict, err := orchestrator.JudgeCertificateNames(ctx, a.store, tenantID,
		profile.NameAsk{Names: names, Rule: requirement.ProfileName, By: principal.Subject, Renewal: renewal})
	if err != nil {
		return err
	}
	requirement.RequiresApproval = verdict.RequiresApproval(requirement.RequiresApproval)
	requirement.ProtectedBy = verdict.Reason()
	return nil
}

// askedCSRNames are the names of a certificate request: its alternative names, or its common
// name when it has none. ok is false for a request that does not parse.
func askedCSRNames(csr []byte) (names profile.AskedNames, ok bool) {
	if block, _ := pem.Decode(csr); block != nil {
		csr = block.Bytes
	}
	info, err := crypto.InspectCSR(csr)
	if err != nil {
		return profile.AskedNames{}, false
	}
	return askedInfoNames(info), true
}

func askedInfoNames(info crypto.CSRInfo) profile.AskedNames {
	names := profile.AskedFromNames(slices.Concat(info.DNSNames, info.IPAddresses, info.EmailAddresses, info.URIs)...)
	if len(names.All()) == 0 {
		names.Add(info.CommonName)
	}
	return names
}

// identityAskedNames are the names the next certificate of an identity carries: those of the
// request that comes with the command or is stored with the identity, else its name and the
// subject names that a certificate without a request gets.
func identityAskedNames(identity store.Identity, csrPEM string, subject []string) profile.AskedNames {
	var attrs struct {
		CSR string `json:"subject_csr_pem"`
	}
	_ = json.Unmarshal(identity.Attributes, &attrs)
	if csrPEM = strings.TrimSpace(csrPEM); csrPEM == "" {
		csrPEM = strings.TrimSpace(attrs.CSR)
	}
	if names, ok := askedCSRNames([]byte(csrPEM)); csrPEM != "" && ok {
		return names
	}
	names := profile.AskedFromNames(identity.Name)
	names.Add(subject...)
	return names
}

// identitySubjectNames reads what orchestrator.IdentitySubjectNames needs for one identity.
func (a *API) identitySubjectNames(ctx context.Context, tenantID string, identity store.Identity) ([]string, error) {
	handoff, err := a.store.LiveSwitchingIssuanceSubject(ctx, tenantID, identity.ID)
	if err != nil {
		return nil, err
	}
	var reviewed []string
	if handoff != nil {
		// An imported certificate that cannot be read is refused where it would be signed.
		reviewed, _ = switchkit.RenewalDNSNames(handoff.CommonName, handoff.Fingerprint, handoff.SANs, handoff.DER)
	}
	targetType := ""
	if id := orchestrator.IdentityDeploymentTargetID(identity.Attributes); id != "" && len(orchestrator.KubernetesTLSHosts(identity.Attributes)) > 1 {
		target, err := a.store.GetDeploymentTarget(ctx, tenantID, id)
		if err != nil && !store.IsNotFound(err) {
			return nil, err
		}
		targetType = target.Type
	}
	return orchestrator.IdentitySubjectNames(identity, targetType, reviewed), nil
}

// nextCertificateNames are the names that the next certificate of an identity asks for. A
// renewal asks again for every name of the certificate that it replaces, also for those that
// the identity does not name; replaced holds the names of each of those certificates.
func (a *API) nextCertificateNames(ctx context.Context, tenantID string, identity store.Identity, csrPEM string, to orchestrator.State) (asked profile.AskedNames, replaced []profile.AskedNames, err error) {
	subject, err := a.identitySubjectNames(ctx, tenantID, identity)
	if err != nil {
		return asked, nil, err
	}
	asked = identityAskedNames(identity, csrPEM, subject)
	if to != orchestrator.StateRenewing {
		return asked, nil, nil
	}
	certificates, err := orchestrator.CertificatesToRenew(ctx, a.store, tenantID, identity)
	if err != nil && !store.IsNotFound(err) {
		return asked, nil, err
	}
	for _, certificate := range certificates {
		asked.Add(certificate.SANs...)
		replaced = append(replaced, profile.AskedFromNames(certificate.SANs...))
	}
	return asked, replaced, nil
}

// furtherNamesAsked is what the second person reads about a certificate for more names than
// the identity's own: the request itself names only the identity. A certificate request sent
// with the command is shown from the request. The list is cut only past the most names that a
// host's request can carry, and then says so. evidence binds the approval of a renewal to the
// names, which come from a certificate and not from the identity.
func (a *API) furtherNamesAsked(ctx context.Context, tenantID string, identity store.Identity, to orchestrator.State, why string) (lines, evidence []string, err error) {
	if identity.Kind != store.KindX509Certificate && identity.Kind != "x509" {
		return nil, nil, nil
	}
	asked, replaced, err := a.nextCertificateNames(ctx, tenantID, identity, "", to)
	if err != nil {
		return nil, nil, err
	}
	if asked.Within(profile.AskedFromNames(identity.Name)) {
		return nil, nil, nil
	}
	for _, certificate := range replaced {
		evidence = append(evidence, store.ApprovedNamesEvidence(certificate.All()))
	}
	names := asked.All()
	var facts approvalresource.Asked
	for i, name := range names[:min(len(names), custody.MaxAgentCSRNames)] {
		facts.Add(fmt.Sprintf("certificate name %d of %d", i+1, len(names)), name)
	}
	if more := len(names) - custody.MaxAgentCSRNames; more > 0 {
		facts.Add("certificate names not listed", fmt.Sprintf("and %d more", more))
	}
	facts.Add("why a second person", why)
	return facts, evidence, nil
}

// renewsSameNames reports whether the next certificate of an identity is one that it has:
// every name on a certificate in use that was issued here, under the rule its first
// certificate was issued under.
func (a *API) renewsSameNames(ctx context.Context, tenantID string, identity store.Identity, rule string, asked profile.AskedNames) (bool, error) {
	retained, err := a.orch.RetainedIdentityProfile(ctx, tenantID, identity.ID)
	if err != nil || retained == "" || retained != rule {
		return false, err
	}
	certificates, err := a.store.ListActiveIssuedCertificatesForIdentity(ctx, tenantID, identity.OwnerID, identity.Name)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(certificates, func(c store.Certificate) bool {
		return c.IssuedHere() && asked.Within(profile.AskedFromNames(c.SANs...))
	}), nil
}

// protectIdentityNames is protectNames for the next certificate of an identity.
func (a *API) protectIdentityNames(ctx context.Context, tenantID, identityID, csrPEM string, to orchestrator.State, requirement *orchestrator.ProfileApprovalRequirement) error {
	if a.store == nil {
		return nil
	}
	identity, err := a.store.GetIdentity(ctx, tenantID, identityID)
	if err != nil || (identity.Kind != store.KindX509Certificate && identity.Kind != "x509") {
		return err
	}
	asked, _, err := a.nextCertificateNames(ctx, tenantID, identity, csrPEM, to)
	if err != nil {
		return err
	}
	renewal := false
	if to == orchestrator.StateRenewing {
		if renewal, err = a.renewsSameNames(ctx, tenantID, identity, requirement.ProfileName, asked); err != nil {
			return err
		}
	}
	return a.protectNames(ctx, tenantID, requirement, asked, renewal)
}

// namesAtGate finds the certificate names behind the path of an approval, for the record of a
// refused one. A path that is about no certificate has none.
func (a *API) namesAtGate(ctx context.Context, tenantID, path string) []string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if a.store == nil || len(parts) < 4 {
		return nil
	}
	kind, id := parts[2], parts[3]
	if kind == "approval-requests" {
		request, err := a.store.GetOperationApproval(ctx, tenantID, id)
		if err != nil || request.ResourceKind != "identity" {
			return nil
		}
		kind, id = "identities", request.ResourceID
	}
	switch kind {
	case "identities":
		identity, err := a.store.GetIdentity(ctx, tenantID, id)
		if err != nil || (identity.Kind != store.KindX509Certificate && identity.Kind != "x509") {
			return nil
		}
		// The record of a refusal names what it can read.
		subject, _ := a.identitySubjectNames(ctx, tenantID, identity)
		return identityAskedNames(identity, "", subject).All()
	case "issuance-requests":
		request, err := a.store.GetIssuanceRequest(ctx, tenantID, id)
		if err != nil {
			return nil
		}
		if names, ok := askedCSRNames([]byte(request.CSRPEM)); ok {
			return names.All()
		}
		return []string{request.Subject}
	}
	return nil
}

// previewNameProtection says before anything is sent which rule protects the asked names.
func (a *API) previewNameProtection(ctx context.Context, tenantID string, preview *issuanceRequestPreviewResponse, csrPEM string) error {
	names, ok := askedCSRNames([]byte(csrPEM))
	if csrPEM == "" || !ok {
		names = profile.AskedFromNames(preview.Subject)
	}
	requirement := orchestrator.ProfileApprovalRequirement{ProfileName: preview.Profile}
	if err := a.protectNames(ctx, tenantID, &requirement, names, false); err != nil {
		return err
	}
	if requirement.ProtectedBy != "" {
		preview.ProtectedBy = requirement.ProtectedBy + " Somebody else with the certs:issue permission approves it; you cannot."
	}
	return nil
}

// withOpenWays adds to the listed rules who else gets their names alone. Where the whole
// installation asks for a second person, nobody does.
func (a *API) withOpenWays(ctx context.Context, tenantID string, items []profileResponse) error {
	if a.gate.RequireApproval {
		return nil
	}
	rules, err := orchestrator.ActiveRules(ctx, a.store, tenantID)
	if err != nil {
		return err
	}
	for i := range items {
		items[i].OpenWays = profile.OpenWays(rules, items[i].Name, time.Now())
	}
	return nil
}
