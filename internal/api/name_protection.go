// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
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
// request that comes with the command or is stored with the identity, else its name and,
// for a Kubernetes destination, the further hosts it lists.
func identityAskedNames(identity store.Identity, csrPEM string) profile.AskedNames {
	var attrs struct {
		CSR        string `json:"subject_csr_pem"`
		Kubernetes struct {
			Hosts []string `json:"hosts"`
		} `json:"kubernetes_tls"`
	}
	_ = json.Unmarshal(identity.Attributes, &attrs)
	if csrPEM = strings.TrimSpace(csrPEM); csrPEM == "" {
		csrPEM = strings.TrimSpace(attrs.CSR)
	}
	if names, ok := askedCSRNames([]byte(csrPEM)); csrPEM != "" && ok {
		return names
	}
	names := profile.AskedFromNames(identity.Name)
	if hosts := attrs.Kubernetes.Hosts; len(hosts) > 0 && strings.EqualFold(hosts[0], identity.Name) {
		names.Add(hosts...)
	}
	return names
}

// renewsSameNames reports whether the next certificate of an identity is one that it has:
// every name on a certificate in use, under the rule its first certificate was issued under.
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
		return asked.Within(profile.AskedFromNames(c.SANs...))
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
	asked, renewal := identityAskedNames(identity, csrPEM), false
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
		return identityAskedNames(identity, "").All()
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
