// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/protocols/est"
	"trstctl.com/trstctl/internal/store"
)

// The HTTP response deliberately hides profile and issuer details. Use
// typed, server-side evidence for the tenant's diagnostic, never error prose.
func protocolRefusalCause(err error) enrollmentdiag.Cause {
	var refusal *profile.Refusal
	switch {
	case errors.Is(err, profile.ErrApprovalRequired):
		return enrollmentdiag.CauseApprovalRequired
	case errors.Is(err, errProtocolProfileBinding):
		return enrollmentdiag.CauseProfileBinding
	case errors.As(err, &refusal):
		if refusal.Identifier {
			return enrollmentdiag.CauseNameNotPermitted
		}
		return enrollmentdiag.CauseProfileRefused
	case crypto.IsLeafValidityViolation(err):
		return enrollmentdiag.CauseValidityNotPermitted
	default:
		return enrollmentdiag.CauseUnknown
	}
}

// estEnrollmentAdmission binds the verified enrollment principal and CSR to
// the served issuance gate before local or upstream signing begins.
func (s *Server) estEnrollmentAdmission(tenantID string, issuer *protocolIssuer, auth servedEnrollAuth) func(context.Context, *http.Request, est.AuthenticationResult, []byte, string, string, []byte) (context.Context, error) {
	return func(ctx context.Context, request *http.Request, authentication est.AuthenticationResult,
		csrDER []byte, profileName, _ string, clientLeafDER []byte,
	) (context.Context, error) {
		if s.orch == nil || issuer == nil || tenantID == "" || !authentication.Allowed {
			return nil, errors.New("server: EST issuance authority is unavailable")
		}
		selectedProfile := strings.TrimSpace(profileName)
		if selectedProfile == "" {
			selectedProfile = issuer.defaultProfile
		}
		if selectedProfile == "" {
			rec, err := unboundProtocolProfile(ctx, issuer.store, tenantID, "est")
			if err != nil {
				return nil, err
			}
			selectedProfile = rec.Name
		}
		requirement, err := s.orch.ProfileApprovalRequirementByName(ctx, tenantID, selectedProfile)
		if err != nil {
			return nil, err
		}
		route, err := issuer.profileRoute(ctx, tenantID, selectedProfile)
		if err != nil {
			return nil, err
		}
		issuerID := IssuingCAID()
		if route.external != "" {
			issuerID = route.external
		} else if route.managed != "" {
			issuerID = route.managed
		}
		csrInfo, err := issuer.inspectCSRInfo(csrDER)
		if err != nil {
			return nil, err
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
			// The active profile can change between the client standing check
			// and this admission. Bind the same issuer all the way to signing.
			if route.external != "" {
				return nil, errors.New("server: EST mutual-TLS renewal requires a local enrollment CA")
			}
			caDER := s.caCertDER
			if route.managed != "" {
				authority, err := issuer.enrollmentAuthority(ctx, tenantID, route.managed)
				if err != nil {
					return nil, err
				}
				caDER, err = firstCertDER(authority.CertificatePEM)
				if err != nil {
					return nil, err
				}
			}
			if err := crypto.VerifyLeafSignedByCA(clientLeafDER, caDER); err != nil {
				return nil, errors.New("server: the EST renewal issuer changed before admission")
			}
			principal = authz.Principal{TenantID: tenantID,
				Subject: "est-client:sha256:" + crypto.SHA256Hex(clientLeafDER),
				Grants: []authz.Grant{{Role: authz.Role{Name: "est-renewal", Permissions: []authz.Permission{authz.CertsIssue}},
					Scope: authz.Scope{TenantID: tenantID}}},
			}
		} else {
			// Re-resolve the bearer at issuance admission. A revoked token or
			// grant change while the request waited must not use the old decision.
			if request == nil {
				return nil, errors.New("server: EST issuance request is unavailable")
			}
			fresh := auth.Authenticate(request)
			if !fresh.Allowed {
				return nil, errors.New("server: EST issuance authority is no longer active")
			}
			principal = fresh.Principal
		}
		asked := policy.RequestFrom(ctx)
		asked.SetCSR(csrInfo)
		asked.Issuer = &policy.IssuerFacts{Source: store.PlatformIssuerSource, ID: issuerID}
		switch {
		case route.external != "":
			asked.Issuer.Source = "external"
		case route.managed != "":
			asked.Issuer.Source = "private"
		default:
			// The name an identity of the platform CA has in the lifecycle rule's input.
			asked.Issuer.ID = store.PlatformIssuerID
		}
		ctx = context.WithValue(ctx, protocolRequesterKey{}, principal.Subject)
		ctx = context.WithValue(ctx, previousLeafKey{}, clientLeafDER)
		judge := &protocolIssuer{store: s.store}
		verdict, err := judge.nameVerdict(ctx, tenantID, selectedProfile, protocolAskedNames(csrInfo))
		if err != nil {
			return nil, err
		}
		if verdict.Rule != "" {
			return nil, &profile.NameProtectedError{Verdict: verdict, By: principal.Subject}
		}
		if err := s.protocolGate.CheckProtocolIssue(policy.WithRequest(ctx, asked), principal, tenantID, subject, issuerID,
			selectedProfile, verdict.RequiresApproval(requirement.RequiresApproval)); err != nil {
			return nil, err
		}
		if len(clientLeafDER) > 0 {
			ctx = withRenewalSlot(ctx, "est-renewal:"+crypto.SHA256Hex(clientLeafDER), crypto.SHA256Hex(csrDER))
			ctx = withDeviceRenewal(ctx, tenantID, "est", issuerID, clientLeafDER, csrDER)
		}
		return context.WithValue(ctx, admittedEnrollmentRoute{}, route), nil
	}
}
