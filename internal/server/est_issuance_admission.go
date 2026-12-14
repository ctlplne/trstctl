// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/protocols/est"
)

// estEnrollmentAdmission binds the verified enrollment principal and CSR to
// the served issuance gate before local or upstream signing begins.
func (s *Server) estEnrollmentAdmission(tenantID string, issuer *protocolIssuer, auth servedEnrollAuth) func(context.Context, *http.Request, est.AuthenticationResult, []byte, string, string, []byte) error {
	return func(ctx context.Context, request *http.Request, authentication est.AuthenticationResult,
		csrDER []byte, profileName, _ string, clientLeafDER []byte,
	) error {
		if s.orch == nil || issuer == nil || tenantID == "" || !authentication.Allowed {
			return errors.New("server: EST issuance authority is unavailable")
		}
		selectedProfile := strings.TrimSpace(profileName)
		if selectedProfile == "" {
			selectedProfile = issuer.defaultProfile
		}
		if selectedProfile == "" {
			rec, err := unboundProtocolProfile(ctx, issuer.store, tenantID, "est")
			if err != nil {
				return err
			}
			selectedProfile = rec.Name
		}
		requirement, err := s.orch.ProfileApprovalRequirementByName(ctx, tenantID, selectedProfile)
		if err != nil {
			return err
		}
		upstream, err := issuer.profileUpstream(ctx, tenantID, selectedProfile)
		if err != nil {
			return err
		}
		issuerID := IssuingCAID()
		if upstream != "" {
			issuerID = upstream
		}
		csrInfo, err := issuer.inspectCSRInfo(csrDER)
		if err != nil {
			return err
		}
		subject := strings.TrimSpace(csrInfo.CommonName)
		if len(csrInfo.DNSNames) > 0 {
			subject = csrInfo.DNSNames[0]
		}
		if subject == "" {
			subject = "csr-sha256:" + crypto.SHA256Hex(csrDER)
		}
		var principal authz.Principal
		if len(clientLeafDER) > 0 {
			// The mTLS route already verified this active tenant certificate and
			// bound its identity to the CSR. Its renewal authority is scoped to
			// that verified leaf and cannot name a different identity.
			principal = authz.Principal{TenantID: tenantID,
				Subject: "est-client:sha256:" + crypto.SHA256Hex(clientLeafDER),
				Grants: []authz.Grant{{Role: authz.Role{Name: "est-renewal", Permissions: []authz.Permission{authz.CertsIssue}},
					Scope: authz.Scope{TenantID: tenantID}}},
			}
		} else {
			// Re-resolve the bearer at issuance admission. A revoked token or
			// grant change while the request waited must not use the old decision.
			if request == nil {
				return errors.New("server: EST issuance request is unavailable")
			}
			fresh := auth.Authenticate(request)
			if !fresh.Allowed {
				return errors.New("server: EST issuance authority is no longer active")
			}
			principal = fresh.Principal
		}
		return s.protocolGate.CheckProtocolIssue(ctx, principal, tenantID, subject, issuerID,
			selectedProfile, requirement.RequiresApproval)
	}
}
