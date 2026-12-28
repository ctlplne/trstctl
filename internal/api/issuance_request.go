// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/ca/vaultpki"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/issuancerequest"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type issuanceRequestBody struct {
	Subject       string                `json:"subject"`
	OwnerID       string                `json:"owner_id"`
	Profile       string                `json:"profile"`
	CSRPEM        string                `json:"csr_pem"`
	Issuer        endpointIssuerRequest `json:"issuer"`
	Justification string                `json:"justification"`
	// Origin and TicketRef let a ticket-driven intake say where it came from.
	// An unrecorded origin stays empty rather than defaulting to "api": as with
	// owner provenance, absence must not be dressed up as an answer.
	Origin    string `json:"origin"`
	TicketRef string `json:"ticket_ref"`
}

type issuanceDecisionBody struct {
	Reason     string `json:"reason"`
	IdentityID string `json:"identity_id"`
	// SingleOperator is the requester approving their own request. It is
	// accepted only under the tenant's single-operator mode.
	SingleOperator bool `json:"single_operator,omitempty"`
}

type issuanceRequestIssuer struct {
	Source string `json:"source"`
	ID     string `json:"id"`
	Name   string `json:"name"`
}

type issuanceRequestCSRIdentifiers struct {
	CommonName     string   `json:"common_name"`
	DNSNames       []string `json:"dns_names"`
	IPAddresses    []string `json:"ip_addresses"`
	EmailAddresses []string `json:"email_addresses"`
	URIs           []string `json:"uris"`
	RequestedEKUs  []string `json:"requested_ekus"`
	KeyAlgorithm   string   `json:"key_algorithm"`
	KeyBits        int      `json:"key_bits,omitempty"`
	SPKISHA256     string   `json:"spki_sha256"`
	CSRSHA256      string   `json:"csr_sha256"`
}

type issuanceRequestResponse struct {
	IssuanceStatus           string                         `json:"issuance_status,omitempty"`
	IssuanceFailureCode      string                         `json:"issuance_failure_code,omitempty"`
	IssuanceFailureDetail    string                         `json:"issuance_failure_detail,omitempty"`
	VaultAuditReference      string                         `json:"vault_audit_reference,omitempty"`
	RequestedTTLSeconds      int64                          `json:"requested_ttl_seconds,omitempty"`
	ProfileLimitedTTLSeconds int64                          `json:"profile_limited_ttl_seconds,omitempty"`
	ProfileInactive          bool                           `json:"profile_inactive,omitempty"`
	CSRSupplied              bool                           `json:"csr_supplied"`
	ID                       string                         `json:"id"`
	TenantID                 string                         `json:"tenant_id"`
	Subject                  string                         `json:"subject"`
	OwnerID                  string                         `json:"owner_id,omitempty"`
	Profile                  string                         `json:"profile,omitempty"`
	Issuer                   *issuanceRequestIssuer         `json:"issuer,omitempty"`
	CSRIdentifiers           *issuanceRequestCSRIdentifiers `json:"csr_identifiers,omitempty"`
	Requester                string                         `json:"requester"`
	Justification            string                         `json:"justification,omitempty"`
	Origin                   string                         `json:"origin,omitempty"`
	TicketRef                string                         `json:"ticket_ref,omitempty"`
	Status                   string                         `json:"status"`
	// IssueApprovalsRequired is how many people besides the requester must approve the
	// signing of an approved request; absent when signing needs no decision of its own.
	// IssueApprovals is how many have.
	IssueApprovalsRequired int `json:"issue_approvals_required,omitempty"`
	IssueApprovals         int `json:"issue_approvals,omitempty"`
	// IssueCoveredBy is set where the approval of this request stands for the
	// signing approval, so no further approval is asked for.
	IssueCoveredBy *store.ApprovalCover `json:"issue_covered_by,omitempty"`
	DecidedBy      string               `json:"decided_by,omitempty"`
	SoleOperator   bool                 `json:"sole_operator,omitempty"`
	DecisionReason string               `json:"decision_reason,omitempty"`
	DecidedAt      string               `json:"decided_at,omitempty"`
	IdentityID     string               `json:"identity_id,omitempty"`
	CertificateID  string               `json:"certificate_id,omitempty"`
	IssuedBy       string               `json:"issued_by,omitempty"`
	IssuedAt       string               `json:"issued_at,omitempty"`
	ExpiresAt      string               `json:"expires_at"`
	CreatedAt      string               `json:"created_at"`
}

type issuanceRequestPreparationResponse struct {
	Request             issuanceRequestResponse `json:"request"`
	Identity            identityResponse        `json:"identity"`
	CSRPEM              string                  `json:"csr_pem,omitempty"`
	IssueIdempotencyKey string                  `json:"issue_idempotency_key"`
}

// issuanceRequestPreviewResponse is the effect-free answer to "can this exact
// request be opened safely?" It deliberately exposes only public/operational
// metadata. A CSR is public, but echoing it would add no decision value and would
// expand browser/evidence exposure, so only its presence and custody mode appear.
type issuanceRequestPreviewResponse struct {
	Ready                    bool                   `json:"ready"`
	Subject                  string                 `json:"subject"`
	OwnerID                  string                 `json:"owner_id"`
	OwnerName                string                 `json:"owner_name,omitempty"`
	OwnerKind                string                 `json:"owner_kind,omitempty"`
	Profile                  string                 `json:"profile,omitempty"`
	ProfileName              string                 `json:"profile_name,omitempty"`
	ProfileVersion           int                    `json:"profile_version,omitempty"`
	RequestedTTLSeconds      int64                  `json:"requested_ttl_seconds,omitempty"`
	ProfileLimitedTTLSeconds int64                  `json:"profile_limited_ttl_seconds,omitempty"`
	LifetimeReason           string                 `json:"lifetime_reason,omitempty"`
	Issuer                   *endpointIssuerSummary `json:"issuer,omitempty"`
	Requester                string                 `json:"requester"`
	CSRSupplied              bool                   `json:"csr_supplied"`
	KeyOrigin                string                 `json:"key_origin"`
	ApprovalRequired         bool                   `json:"approval_required"`
	ApprovalPermission       string                 `json:"approval_permission"`
	ProtectedBy              string                 `json:"protected_by,omitempty"`
	IssuancePermissions      []string               `json:"issuance_permissions"`
	PreviewWrites            []string               `json:"preview_writes"`
	PreviewExternalEffects   []string               `json:"preview_external_effects"`
	SubmissionEffects        []string               `json:"submission_effects"`
	Steps                    []string               `json:"steps"`
	Warnings                 []string               `json:"warnings"`
	Blockers                 []string               `json:"blockers"`
	Guidance                 string                 `json:"guidance"`
}

type issuanceRequestList struct {
	Items []issuanceRequestResponse `json:"items"`
	// Open is counted separately from the total. A single number cannot tell an
	// operator whether the queue needs attention or is just long with history.
	Open     int    `json:"open"`
	Total    int    `json:"total"`
	Guidance string `json:"guidance"`
}

type issuanceRequestIssuerList struct {
	Items []endpointIssuerSummary `json:"items"`
}

// hierarchyLinkWarning is shown wherever a managed (hierarchy) CA is about to
// issue without revocation links.
const hierarchyLinkWarning = "This CA will issue without CRL or OCSP links because ca.hierarchy_revocation_base_url is not set, so relying parties that check revocation cannot learn that a certificate was revoked. Set it to an address those clients can reach and restart before issuing certificates you may need to revoke."

// WithHierarchyRevocationLinks says whether managed (hierarchy) CAs put CRL and
// OCSP links in the certificates they issue, which needs
// ca.hierarchy_revocation_base_url.
func WithHierarchyRevocationLinks(configured bool) Option {
	return func(c *config) { c.hierarchyLinksMissing = !configured }
}

// WithPlatformPublication describes configured leaf extensions only. Do not
// disclose custom publisher URLs or infer reachability from configuration.
func WithPlatformPublication(issuer, status bool) Option {
	return func(c *config) {
		switch {
		case !issuer && !status:
			c.platformLinkWarning = "The built-in CA will omit issuer and revocation links. For online clients, set TRSTCTL_CA_PUBLICATION_BASE_URL to an address they can reach before issuing. For offline use, distribute the issuer and signed revocation list separately."
		case !issuer:
			c.platformLinkWarning = "The built-in CA has no issuer download link. Configure ca.issuer_urls or distribute the issuer separately."
		case !status:
			c.platformLinkWarning = "The built-in CA has no revocation link. Configure ca.crl_distribution_points or ca.ocsp_servers, or distribute a signed revocation list separately."
		default:
			c.platformLinkWarning = ""
		}
	}
}

// listIssuanceRequestIssuers exposes only choices needed to request a
// certificate. It does not disclose upstream configuration or signer handles.
// A certs:request principal need not have issuers:read to choose an authority.
func (a *API) listIssuanceRequestIssuers(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	allowed := func(id string) bool {
		target := authz.Scope{TenantID: tenantID, Issuer: id}
		return principal.Can(authz.CertsRequest, target) &&
			a.checkABAC(r.Context(), r, principal, authz.CertsRequest, target) == nil
	}
	out := issuanceRequestIssuerList{Items: []endpointIssuerSummary{}}
	if allowed(endpointPlatformCAID) {
		out.Items = append(out.Items, endpointIssuerSummary{
			Source: endpointIssuerPlatform, ID: endpointPlatformCAID,
			Name: "trstctl built-in issuing CA", Type: "x509", Availability: "available",
		})
	}
	if a.externalCAs != nil {
		items, err := a.externalCAs.ListExternalCAs(r.Context(), tenantID)
		if err != nil {
			a.writeError(w, err)
			return
		}
		for _, item := range items {
			if allowed(item.ID) {
				out.Items = append(out.Items, endpointIssuerSummary{
					Source: endpointIssuerExternal, ID: item.ID, Name: item.Name,
					Type: item.Type, Availability: item.Status,
				})
			}
		}
	}
	if a.caHierarchy != nil {
		items, err := a.caHierarchy.ListAuthorities(r.Context(), tenantID)
		if err != nil {
			a.writeError(w, err)
			return
		}
		for _, item := range items {
			if allowed(item.ID) {
				out.Items = append(out.Items, endpointIssuerSummary{
					Source: endpointIssuerPrivate, ID: item.ID, Name: item.CommonName,
					Type: item.Kind, Availability: item.Status,
				})
			}
		}
	}
	a.writeJSON(w, http.StatusOK, out)
}

const issuanceRequestGuidance = "The requester can withdraw a pending request. A reviewer can deny it with a reason. Expiry means nobody decided before the deadline. Approval permits issuance, which can still fail."

const soleOperatorIssuanceGuidance = "Single-operator mode is enabled. If you are the only operator and have certs:issue, you can explicitly confirm sole approval in Approvals. The audit records this exception. Otherwise a different approver must decide."

// The response gives reviewers the parsed public identifiers and CSR digest.
// It omits the full PEM so a list stays bounded and useful for decisions.
func (a *API) toIssuanceRequestResponse(r store.IssuanceRequest) issuanceRequestResponse {
	out := issuanceRequestResponse{
		ID: r.ID, TenantID: r.TenantID, Subject: r.Subject, OwnerID: r.OwnerID, Profile: r.Profile,
		Requester: r.Requester, Justification: r.Justification, Origin: r.Origin,
		TicketRef: r.TicketRef, Status: r.Status, DecidedBy: r.DecidedBy, SoleOperator: r.SoleOperator,
		DecisionReason: r.DecisionReason, IdentityID: r.IdentityID,
		IssuedBy:  r.IssuedBy,
		ExpiresAt: r.ExpiresAt.UTC().Format(time.RFC3339),
		CreatedAt: r.CreatedAt.UTC().Format(time.RFC3339),
	}
	if r.IssuerSource != "" && r.IssuerID != "" {
		out.Issuer = &issuanceRequestIssuer{Source: r.IssuerSource, ID: r.IssuerID, Name: r.IssuerName}
	}
	// Only pending work has a prospective default. Never infer the lifetime
	// of an already issued certificate from today's configuration.
	if r.Status == issuancerequest.StateRequested || r.Status == issuancerequest.StateApproved {
		out.RequestedTTLSeconds = int64(orchestrator.DefaultIdentityIssuanceTTL / time.Second)
		out.ProfileInactive = r.ProfileInactive
		// The prospective lifetime belongs to the request's exact rule. A legacy
		// unbound request cannot borrow a limit from today's active rule.
		maximum, maxErr := time.ParseDuration(r.ProfileMaxValidity)
		fallback, defErr := time.ParseDuration(r.ProfileDefaultValidity)
		if r.ProfileDefaultValidity == "" {
			fallback, defErr = 0, nil
		}
		if maxErr == nil && maximum >= 0 && defErr == nil {
			if lifetime, err := orchestrator.IdentityIssuanceLifetime(r.Profile, fallback, maximum); err == nil {
				out.RequestedTTLSeconds = int64(lifetime.Requested / time.Second)
				out.ProfileLimitedTTLSeconds = int64(lifetime.Effective / time.Second)
			}
		}
	}
	out.CSRSupplied = strings.TrimSpace(r.CSRPEM) != ""
	if out.CSRSupplied {
		out.CSRIdentifiers = a.reviewCSR(r.CSRPEM)
	}
	if r.DecidedAt != nil {
		out.DecidedAt = r.DecidedAt.UTC().Format(time.RFC3339)
	}
	if r.IssuedAt != nil {
		out.IssuedAt = r.IssuedAt.UTC().Format(time.RFC3339)
	}
	return out
}

func (a *API) reviewCSR(pem string) *issuanceRequestCSRIdentifiers {
	der, info, err := crypto.ParsePublicCSRPEMWithInspector([]byte(pem), a.inspectSubjectCSR())
	if err != nil {
		return nil
	}
	return &issuanceRequestCSRIdentifiers{
		CommonName: info.CommonName, DNSNames: append([]string{}, info.DNSNames...), IPAddresses: append([]string{}, info.IPAddresses...),
		EmailAddresses: append([]string{}, info.EmailAddresses...), URIs: append([]string{}, info.URIs...),
		RequestedEKUs: append([]string{}, info.RequestedEKUs...),
		KeyAlgorithm:  info.KeyAlgorithm, KeyBits: info.KeyBits, SPKISHA256: info.SPKISHA256, CSRSHA256: crypto.SHA256Hex(der),
	}
}

// principalSubject reads the authenticated caller. Empty means unauthenticated,
// and every caller here treats that as fatal rather than as an anonymous
// requester: a request with no requester makes the self-approval check compare
// an empty string to an empty string and pass.
func principalSubject(ctx context.Context) string {
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	if !ok {
		return ""
	}
	return principal.Subject
}

func (a *API) canSuggestSoleIssuance(ctx context.Context, tenantID string) bool {
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	return principal.Can(authz.CertsIssue, authz.Scope{TenantID: tenantID}) && a.hasSingleOperatorStanding(ctx, tenantID, authz.ApprovalCertificates)
}

func (a *API) issuanceRequestPreview(ctx context.Context, tenantID string, body issuanceRequestBody) (issuanceRequestPreviewResponse, error) {
	subject := strings.TrimSpace(body.Subject)
	if subject == "" {
		return issuanceRequestPreviewResponse{}, errStatus(http.StatusBadRequest, "subject is required")
	}
	ownerID, err := validateOwnerID(body.OwnerID)
	if err != nil {
		return issuanceRequestPreviewResponse{}, err
	}
	requester := principalSubject(ctx)
	if requester == "" {
		return issuanceRequestPreviewResponse{}, errStatus(http.StatusUnauthorized,
			"an issuance request must name its requester; without one the self-approval check has nothing to compare")
	}
	csrPEM := strings.TrimSpace(body.CSRPEM)
	if csrPEM != "" {
		if err := a.validateSubjectCSRPEM(ctx, tenantID, csrPEM); err != nil {
			return issuanceRequestPreviewResponse{}, errStatusFrom(http.StatusBadRequest, err)
		}
	}

	preview := issuanceRequestPreviewResponse{
		Subject: subject, OwnerID: ownerID, Requester: requester, CSRSupplied: csrPEM != "",
		KeyOrigin: "requester_csr", ApprovalRequired: true,
		ApprovalPermission:  string(authz.CertsIssue),
		IssuancePermissions: []string{string(authz.IdentitiesWrite), string(authz.CertsIssue)},
		PreviewWrites:       []string{}, PreviewExternalEffects: []string{},
		SubmissionEffects: []string{
			"Append one tenant-scoped issuance.request.opened event.",
			"Project one request in requested state for an independent approver.",
			"Mint no certificate; approval and signer-backed issuance remain later, separate steps.",
		},
		Steps: []string{
			"Submit this exact request.",
			"A different principal with certs:issue approves or denies it.",
			"An issuer prepares one deterministic identity and reuses one stable issuance key.",
			"The request becomes issued only after matching signer-backed certificate evidence exists.",
		},
		Warnings: []string{}, Blockers: []string{},
		Guidance: "This preview performed no write and contacted no certificate authority. Submitting opens a request only; it does not approve or mint a certificate.",
	}
	if a.canSuggestSoleIssuance(ctx, tenantID) {
		preview.SubmissionEffects[1] = soleOperatorIssuanceGuidance
		preview.Steps[1] = soleOperatorIssuanceGuidance
	}
	issuerRequest := body.Issuer
	if issuerRequest.Source == "" && issuerRequest.ID == "" {
		// Existing API and ticket clients predate explicit selection. Pin their
		// documented platform default in the immutable event and tell them what
		// it means; the console requires an operator to choose explicitly.
		issuerRequest = endpointIssuerRequest{Source: endpointIssuerPlatform, ID: endpointPlatformCAID}
		preview.Warnings = append(preview.Warnings,
			"No CA was selected. This compatibility request will pin the trstctl built-in issuing CA; set issuer.source and issuer.id to choose another CA.")
	}
	issuer, err := a.resolveEndpointIssuer(ctx, tenantID, issuerRequest)
	if err != nil {
		blocker, ok := issuerPreviewBlocker(err)
		if !ok {
			return issuanceRequestPreviewResponse{}, err // C0331: internal failures are not blockers
		}
		preview.Blockers = append(preview.Blockers, blocker)
	} else {
		preview.Issuer = &issuer
		if issuer.Source == endpointIssuerPlatform && a.platformLinkWarning != "" {
			preview.Warnings = append(preview.Warnings, a.platformLinkWarning)
		}
		if issuer.Source == endpointIssuerPrivate && a.hierarchyLinksMissing {
			preview.Warnings = append(preview.Warnings, hierarchyLinkWarning)
		}
	}
	if err := a.blockNeverIssuable(ctx, tenantID, csrPEM, strings.TrimSpace(body.Profile), &preview); err != nil {
		return issuanceRequestPreviewResponse{}, err
	}

	owner, err := a.store.GetOwner(ctx, tenantID, ownerID)
	if err != nil {
		if store.IsNotFound(err) {
			preview.Blockers = append(preview.Blockers,
				"owner_id does not reference an existing owner")
		} else {
			return issuanceRequestPreviewResponse{}, err
		}
	} else {
		preview.OwnerName = owner.Name
		preview.OwnerKind = string(owner.Kind)
	}

	binding := strings.TrimSpace(body.Profile)
	if binding != "" {
		profileName, profileVersion, resolveErr := a.orch.ResolveIssuanceRequestProfileBinding(ctx, tenantID, binding)
		if resolveErr != nil {
			if errors.Is(resolveErr, orchestrator.ErrIssuanceRequestNotReady) || store.IsNotFound(resolveErr) {
				preview.Blockers = append(preview.Blockers, issuanceRequestBlocker(resolveErr))
			} else {
				return issuanceRequestPreviewResponse{}, resolveErr
			}
		} else {
			preview.ProfileName, preview.ProfileVersion = profileName, profileVersion
			preview.Profile = profileName + ":" + strconv.Itoa(profileVersion)
			record, err := a.store.GetProfileVersion(ctx, tenantID, profileName, profileVersion)
			if err != nil {
				return issuanceRequestPreviewResponse{}, err
			}
			var policy profile.CertificateProfile
			if err := json.Unmarshal(record.Spec, &policy); err != nil {
				return issuanceRequestPreviewResponse{}, err
			}
			policy.Name, policy.Version = profileName, profileVersion
			// Intake has no user-specified lifetime. Validate the same capped
			// duration that the identity command binds for signing. A local
			// signer also needs room for its NotBefore clock-skew allowance.
			maximum := time.Duration(policy.MaxValidity)
			lifetime, ttlErr := orchestrator.IdentityIssuanceLifetime(profileName, time.Duration(policy.DefaultValidity), maximum)
			ttl := lifetime.Effective
			if ttlErr == nil {
				preview.RequestedTTLSeconds = int64(lifetime.Requested / time.Second)
				preview.ProfileLimitedTTLSeconds = int64(ttl / time.Second)
				preview.LifetimeReason = lifetime.Reason
			}
			if err := validateProfileSigningLifetime(profileName, ttl, issuerRequest.Source); err != nil {
				preview.Blockers = append(preview.Blockers, err.Error())
			} else if ttlErr != nil {
				preview.Blockers = append(preview.Blockers, ttlErr.Error())
			} else if lifetime.Reason != "" {
				preview.Warnings = append(preview.Warnings, "The selected rule limits the certificate lifetime to "+lifetimeText(ttl)+". Check the validity dates on the signed certificate.")
			} else if note := unnamedDefaultLifetimeNote(time.Duration(policy.DefaultValidity), maximum, ttl); note != "" {
				preview.Warnings = append(preview.Warnings, note)
			}
			if csrPEM != "" {
				_, info, err := crypto.ParsePublicCSRPEMWithInspector([]byte(csrPEM), a.inspectSubjectCSR())
				if err != nil {
					return issuanceRequestPreviewResponse{}, errStatusFrom(http.StatusBadRequest, err)
				}
				names := info.DNSNames
				if len(names) == 0 && info.CommonName != "" {
					names = []string{info.CommonName}
				}
				if err := policy.Validate(policy.RequestFromCSR(info, names, profile.RequestContext{
					Protocol: "api", TTL: ttl, PlatformCA: issuerRequest.Source == endpointIssuerPlatform,
				})); err != nil {
					preview.Blockers = append(preview.Blockers, err.Error())
				}
			} else if err := policy.ValidateRequestMetadata(profile.Request{Protocol: "api", TTL: ttl}); err != nil {
				preview.Blockers = append(preview.Blockers, err.Error())
			}
		}
	} else {
		preview.Warnings = append(preview.Warnings,
			"No certificate profile was pinned. This compatibility request has no versioned certificate rule; normal console requests should select one.")
	}
	if err := a.previewNameProtection(ctx, tenantID, &preview, csrPEM); err != nil {
		return issuanceRequestPreviewResponse{}, err
	}
	preview.Ready = len(preview.Blockers) == 0
	return preview, nil
}

// blockNeverIssuable refuses, before anybody is asked to approve, a request
// that could not be signed afterwards as it stands.
func (a *API) blockNeverIssuable(ctx context.Context, tenantID, csrPEM, profileName string, preview *issuanceRequestPreviewResponse) error {
	if profileName == "" && a.gate.Profile == "" {
		var several *apiError
		if _, err := a.ruleForUnnamedRequest(ctx, tenantID, ""); errors.As(err, &several) {
			preview.Blockers = append(preview.Blockers, "this organization has several certificate rules; name one in profile")
		} else if err != nil {
			return err
		}
	}
	if csrPEM != "" {
		return nil
	}
	preview.KeyOrigin = "deprecated_control_plane_generation"
	if err := a.refuseControlPlaneKeygen(ctx, tenantID, orchestrator.IdentityKeygenReplacement); errors.Is(err, orchestrator.ErrControlPlaneKeygenOff) {
		preview.Blockers = append(preview.Blockers, "no certificate request (csr_pem) was supplied, and control-plane key generation is off for this organization: "+
			"make the key and a certificate request on the machine that will hold the key (openssl req -new) and send it in csr_pem, "+
			"or enroll the destination on the Connectors page, where the host makes its own key")
	} else if err != nil {
		return err
	} else {
		preview.Warnings = append(preview.Warnings,
			"No CSR was supplied. A later compatibility path may generate a private key inside the control plane; use a requester-generated CSR to keep the private key on the machine.")
	}
	return nil
}

// issuerPreviewBlocker is the blocker text for an issuer resolution error that
// is the request's fault or a known unavailable authority, and false for any
// internal failure.
func issuerPreviewBlocker(err error) (string, bool) {
	var ae *apiError
	switch {
	case errors.As(err, &ae) && ae.status >= 400 && ae.status < 500:
		return ae.detail, true
	case errors.Is(err, ErrCAHierarchyUnavailable), errors.Is(err, ErrExternalCAUnavailable):
		return issuanceRequestBlocker(err), true
	}
	return "", false
}

func issuanceRequestBlocker(err error) string {
	const prefix = "orchestrator: issuance request is not ready: "
	message := strings.TrimSpace(err.Error())
	message = strings.TrimPrefix(message, prefix)
	return message
}

func (a *API) previewIssuanceRequest(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	var body issuanceRequestBody
	if err := decodeJSON(r, &body); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	preview, err := a.issuanceRequestPreview(r.Context(), tenantID, body)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, preview)
}

func (a *API) createIssuanceRequest(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var body issuanceRequestBody
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		preview, err := a.issuanceRequestPreview(ctx, tenantID, body)
		if err != nil {
			return 0, nil, err
		}
		if !preview.Ready {
			return 0, nil, errStatus(http.StatusUnprocessableEntity, strings.Join(preview.Blockers, "; "))
		}
		out, err := a.orch.OpenIssuanceRequest(ctx, tenantID, projections.IssuanceRequestOpened{
			Subject: preview.Subject, OwnerID: preview.OwnerID, Profile: preview.Profile,
			IssuerSource: preview.Issuer.Source, IssuerID: preview.Issuer.ID, IssuerName: preview.Issuer.Name,
			CSRPEM: strings.TrimSpace(body.CSRPEM), Requester: preview.Requester,
			Justification: strings.TrimSpace(body.Justification),
			Origin:        strings.TrimSpace(body.Origin), TicketRef: strings.TrimSpace(body.TicketRef),
		})
		if err != nil {
			return 0, nil, err
		}
		response := a.toIssuanceRequestResponse(out)
		if preview.RequestedTTLSeconds > 0 {
			response.RequestedTTLSeconds = preview.RequestedTTLSeconds
		}
		response.ProfileLimitedTTLSeconds = preview.ProfileLimitedTTLSeconds
		return http.StatusCreated, response, nil
	})
}

const issuanceRequestListLimit = 200

func (a *API) listIssuanceRequests(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" && !validIssuanceState(status) {
		a.writeError(w, errStatus(http.StatusBadRequest,
			"status must be one of: "+strings.Join(issuancerequest.States, ", ")))
		return
	}
	rows, err := a.store.ListIssuanceRequests(r.Context(), tenantID, status, issuanceRequestListLimit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	out := issuanceRequestList{Items: []issuanceRequestResponse{}, Guidance: issuanceRequestGuidance}
	if a.canSuggestSoleIssuance(r.Context(), tenantID) {
		out.Guidance += " " + soleOperatorIssuanceGuidance
	} else {
		out.Guidance += " A different principal with certs:issue must decide the request."
	}
	for _, row := range rows {
		out.Items = append(out.Items, a.toIssuanceRequestResponse(row))
	}
	// The list holds the newest requests; the counts cover every request.
	var countErr error
	out.Total, out.Open, countErr = a.store.CountIssuanceRequests(r.Context(), tenantID)
	if countErr != nil {
		a.writeError(w, countErr)
		return
	}
	if err := a.observeApprovedIssuance(r.Context(), tenantID, out.Items); err != nil {
		a.writeError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	a.writeJSON(w, http.StatusOK, out)
}

// Approval belongs to the reviewer. Fulfillment belongs to the worker. Read
// both without mutating, preparing a request or disclosing a signing key.
func (a *API) observeApprovedIssuance(ctx context.Context, tenantID string, items []issuanceRequestResponse) error {
	if err := a.observeIssueApprovals(ctx, tenantID, items); err != nil {
		return err
	}
	keys := make(map[string]string)
	for _, row := range items {
		if row.Status != issuancerequest.StateApproved || row.IdentityID == "" {
			continue
		}
		key := orchestrator.IssuanceRequestIssueIdempotencyKey(row.ID)
		if prior, ok := keys[row.IdentityID]; ok && prior != key {
			// Conflicting associations are not evidence for either request.
			key = ""
		}
		keys[row.IdentityID] = key
	}
	if len(keys) == 0 {
		return nil
	}
	states, err := a.store.ApprovedRequestIssuanceStates(ctx, tenantID, keys)
	if err != nil {
		return err
	}
	candidates := make(map[int]string)
	var slots []string
	for i, row := range items {
		if row.Status == issuancerequest.StateApproved && keys[row.IdentityID] == orchestrator.IssuanceRequestIssueIdempotencyKey(row.ID) {
			items[i].IssuanceStatus = states[row.IdentityID].Status
			items[i].IssuanceFailureCode = states[row.IdentityID].FailureCode
			items[i].IssuanceFailureDetail = states[row.IdentityID].FailureDetail
			// Only an observed Vault response class on this approval permits
			// an audit lookup hint. Do not infer delivery from the issuer name.
			if enrollmentdiag.VaultSigningClass(items[i].IssuanceFailureCode) != "" &&
				row.Issuer != nil && row.Issuer.Source == endpointIssuerExternal && row.Issuer.ID != "" {
				cmd := ca.ExternalIssueKey(ca.EndpointIssueKey(keys[row.IdentityID]), row.Issuer.ID)
				candidates[i] = cmd
				slots = append(slots, ca.VaultResubmissionKey(cmd))
			}
		}
	}
	// Read the entire page in one query. As soon as the retry has a
	// durable claim, its own reference is the only useful lookup hint.
	used, err := a.store.ClaimedVaultAttempts(ctx, tenantID, slots)
	if err != nil {
		return err
	}
	for index, original := range candidates {
		if second := ca.VaultResubmissionKey(original); used[second] {
			original = second
		}
		items[index].VaultAuditReference = vaultpki.SigningAuditReference(tenantID, ca.ProviderIdempotencyKey(original))
	}
	return nil
}

func (a *API) getIssuanceRequest(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	row, err := a.store.GetIssuanceRequest(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	items := []issuanceRequestResponse{a.toIssuanceRequestResponse(row)}
	if err := a.observeApprovedIssuance(r.Context(), tenantID, items); err != nil {
		a.writeError(w, err)
		return
	}
	if row.Status == issuancerequest.StateIssued && row.IdentityID != "" {
		// An issued request names its certificate, so that whoever asked can fetch it.
		result, err := a.store.GetIdentityIssuanceResult(r.Context(), tenantID, row.IdentityID, orchestrator.IssuanceRequestIssueIdempotencyKey(row.ID))
		if err != nil && !store.IsNotFound(err) && !errors.Is(err, store.ErrIdempotencyConflict) {
			a.writeError(w, err)
			return
		}
		if err == nil && result.Certificate != nil {
			items[0].CertificateID = result.Certificate.ID
		}
	}
	a.writeJSON(w, http.StatusOK, items[0])
}

func validIssuanceState(s string) bool {
	for _, v := range issuancerequest.States {
		if v == s {
			return true
		}
	}
	return false
}

// decideIssuanceRequest handles approve / deny / cancel through one path, so the
// transition rules cannot be enforced in one handler and forgotten in another.
func (a *API) decideIssuanceRequest(to string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idempotencyKey := r.Header.Get("Idempotency-Key")
		a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
			var body issuanceDecisionBody
			if r.ContentLength > 0 {
				if err := decodeJSON(r, &body); err != nil {
					return 0, nil, errWithStatus(http.StatusBadRequest, err)
				}
			}
			body.Reason = cleanDecisionReason(body.Reason)
			if body.SingleOperator && a.regulatedGovernance {
				return 0, nil, errStatus(http.StatusForbidden, "single-operator approval is not available under regulated governance")
			}
			if to == issuancerequest.StateDenied && strings.TrimSpace(body.Reason) == "" {
				// A denial with no reason is the thing that makes people stop
				// using a request queue: the requester learns only that somebody
				// said no, and re-asks.
				return 0, nil, errStatus(http.StatusBadRequest,
					"a denial needs a reason; without one the requester learns only that somebody said no and will simply ask again")
			}
			if to == issuancerequest.StateApproved {
				if err := a.refuseExpiredIssuanceRequest(ctx, tenantID, r.PathValue("id"), issuancerequest.StateRequested); err != nil {
					return 0, nil, err
				}
			}
			out, err := a.orch.DecideIssuanceRequestAs(ctx, tenantID, r.PathValue("id"), to,
				principalSubject(ctx), strings.TrimSpace(body.Reason), strings.TrimSpace(body.IdentityID), body.SingleOperator)
			if err != nil {
				if errors.Is(err, orchestrator.ErrIssuanceRequestNotReady) {
					return 0, nil, errStatusFrom(http.StatusConflict, err)
				}
				if errors.Is(err, orchestrator.ErrIssuanceDecisionIdentityInvalid) {
					return 0, nil, errStatusFrom(http.StatusBadRequest, err)
				}
				if errors.Is(err, orchestrator.ErrIssuanceRequestWrongRequester) {
					return 0, nil, errStatus(http.StatusForbidden,
						"only the requester can withdraw this request; an independent reviewer can deny it with a reason")
				}
				if errors.Is(err, issuancerequest.ErrRequesterCannotDecide) {
					if to == issuancerequest.StateApproved {
						return 0, nil, a.selfApprovalRefusal(ctx, tenantID, authz.ApprovalCertificates, err.Error())
					}
					return 0, nil, errStatusFrom(http.StatusForbidden, err)
				}
				if errors.Is(err, store.ErrApprovalSoleOperatorUnavailable) {
					return 0, nil, a.soleOperatorUnavailable(ctx, tenantID, authz.ApprovalCertificates)
				}
				if errors.Is(err, store.ErrApprovalSoleOperatorNotRequester) {
					return 0, nil, errStatus(http.StatusForbidden, "single_operator is for the requester approving their own request; approve without it")
				}
				return 0, nil, err
			}
			return http.StatusOK, a.toIssuanceRequestResponse(out), nil
		})
	}
}

// refuseExpiredIssuanceRequest (C0437) refuses to approve, or to prepare after
// approval, a request whose expires_at has passed: the five-minute sweep only
// marks requests still in the requested state, so the decision paths check the
// deadline themselves. A request in any other state, or one that is not found,
// is left to the orchestrator's own answer.
func (a *API) refuseExpiredIssuanceRequest(ctx context.Context, tenantID, id, inState string) error {
	if a.store == nil {
		return nil
	}
	row, err := a.store.GetIssuanceRequest(ctx, tenantID, id)
	if err != nil {
		if store.IsNotFound(err) {
			return nil
		}
		return err
	}
	if row.Status == inState && !row.ExpiresAt.IsZero() && !time.Now().Before(row.ExpiresAt) {
		return errStatus(http.StatusConflict, "this issuance request passed its expires_at; open a new request")
	}
	return nil
}

func (a *API) prepareIssuanceRequest(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if err := a.refuseExpiredIssuanceRequest(ctx, tenantID, r.PathValue("id"), issuancerequest.StateApproved); err != nil {
			return 0, nil, err
		}
		request, identity, err := a.orch.PrepareIssuanceRequest(ctx, tenantID, r.PathValue("id"), principalSubject(ctx))
		if err != nil {
			if errors.Is(err, orchestrator.ErrIssuanceRequestNotReady) {
				return 0, nil, errStatusFrom(http.StatusConflict, err)
			}
			return 0, nil, err
		}
		observed, err := a.observedIdentity(ctx, tenantID, identity)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, issuanceRequestPreparationResponse{
			Request: a.toIssuanceRequestResponse(request), Identity: observed,
			CSRPEM:              request.CSRPEM,
			IssueIdempotencyKey: orchestrator.IssuanceRequestIssueIdempotencyKey(request.ID),
		}, nil
	})
}

func (a *API) completeIssuanceRequest(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		request, err := a.orch.CompleteIssuanceRequest(ctx, tenantID, r.PathValue("id"))
		if err != nil {
			if errors.Is(err, orchestrator.ErrIssuanceRequestNotReady) {
				return 0, nil, errStatusFrom(http.StatusConflict, err)
			}
			return 0, nil, err
		}
		return http.StatusOK, a.toIssuanceRequestResponse(request), nil
	})
}

// cleanDecisionReason makes a decision reason safe to carry into the external
// ticket's work note (M0025): control characters other than a newline become
// spaces, so one stray tab cannot make the note fail validation and vanish, and
// the "[trstctl note" marker the relay uses to find its own notes cannot be
// planted by a decider.
func cleanDecisionReason(reason string) string {
	reason = strings.Map(func(r rune) rune {
		if r != '\n' && unicode.IsControl(r) {
			return ' '
		}
		return r
	}, reason)
	for strings.Contains(strings.ToLower(reason), "[trstctl note") {
		i := strings.Index(strings.ToLower(reason), "[trstctl note")
		reason = reason[:i] + "(trstctl note" + reason[i+len("[trstctl note"):]
	}
	return strings.TrimSpace(reason)
}

// certificateSigningReview is a display projection of the exact signing
// decision. The approval ID and intent digest remain the decision authority.
type certificateSigningReview struct {
	RequestedTTLSeconds int64                          `json:"requested_ttl_seconds"`
	EffectiveTTLSeconds int64                          `json:"effective_ttl_seconds"`
	Profile             string                         `json:"profile,omitempty"`
	ProfileVersion      int                            `json:"profile_version,omitempty"`
	IssuerSource        string                         `json:"issuer_source,omitempty"`
	IssuerID            string                         `json:"issuer_id,omitempty"`
	CSRSupplied         bool                           `json:"csr_supplied"`
	IssuanceRequestID   string                         `json:"issuance_request_id,omitempty"`
	CSRIdentifiers      *issuanceRequestCSRIdentifiers `json:"csr_identifiers,omitempty"`
}

func (a *API) describeSigningReviews(r *http.Request, principal authz.Principal, tenantID string, items []ApprovalRequestRecord) error {
	var ids []string
	for i := range items {
		item := &items[i]
		if item.ResourceKind != "identity" || item.Action != "issue" || item.Status != store.ApprovalStatusPending {
			continue
		}
		use, err := store.OperationApprovalUseFromRequest(store.OperationApprovalRequest{EvidenceRefs: item.EvidenceRefs})
		if err != nil || use.Issuance == nil {
			continue
		} // Historical or incomplete evidence stays unknown.
		b := use.Issuance
		view := &certificateSigningReview{
			RequestedTTLSeconds: b.RequestedTTLSeconds, EffectiveTTLSeconds: b.EffectiveTTLSeconds,
			Profile: b.ProfileName, ProfileVersion: b.ProfileVersion, IssuerSource: b.IssuerSource, IssuerID: b.IssuerID,
		}
		item.CertificateReview = view
		for _, ref := range item.EvidenceRefs {
			if strings.HasPrefix(ref, "csr-sha256:") {
				view.CSRSupplied = true
				break
			}
		}
		if view.CSRSupplied && item.FromState == "requested" && validUUIDText(item.ResourceID) {
			ids = append(ids, item.ResourceID)
		}
	}
	// CertsIssue alone permits seeing the signing policy, not the parsed intake.
	if len(ids) == 0 || !a.approvalPermissionAuthorized(r, principal, tenantID, authz.CertsRead) {
		return nil
	}
	byIdentity, err := a.store.PreparedSigningCSRs(r.Context(), tenantID, ids)
	if err != nil {
		return err
	}
	var unprepared []string
	for _, item := range items {
		view := item.CertificateReview
		if view == nil || !view.CSRSupplied || item.FromState != "requested" {
			continue
		}
		req, found := byIdentity[item.ResourceID]
		if !found || !matchesSigningCSR(req, item.EvidenceRefs) {
			unprepared = append(unprepared, item.ID)
			continue
		}
		view.IssuanceRequestID = req.ID
		view.CSRIdentifiers = a.reviewCSR(req.CSRPEM)
	}
	return a.describeAttachedCSRs(r.Context(), tenantID, unprepared, items)
}

// describeAttachedCSRs reads the certificate request of a request made without a console
// request behind it, such as one over the API.
func (a *API) describeAttachedCSRs(ctx context.Context, tenantID string, ids []string, items []ApprovalRequestRecord) error {
	if len(ids) == 0 {
		return nil
	}
	attached, err := a.store.OperationApprovalCSRs(ctx, tenantID, ids)
	if err != nil {
		return err
	}
	for _, item := range items {
		if csr := attached[item.ID]; csr != "" && item.CertificateReview != nil {
			item.CertificateReview.CSRIdentifiers = a.reviewCSR(csr)
		}
	}
	return nil
}

// The approval hashes trimmed PEM, whereas the reviewer compares a DER
// fingerprint. Match the stored PEM and the exact attempt before parsing it.
func matchesSigningCSR(req store.IssuanceRequest, refs []string) bool {
	key, digest := identityTransitionAttemptDigests(orchestrator.IssuanceRequestIssueIdempotencyKey(req.ID), strings.TrimSpace(req.CSRPEM))
	if digest == "" {
		return false
	}
	var attempt, csr bool
	for _, ref := range refs {
		if v, ok := strings.CutPrefix(ref, "idempotency-key-sha256:"); ok {
			if attempt || v != key {
				return false
			}
			attempt = true
		}
		if v, ok := strings.CutPrefix(ref, "csr-sha256:"); ok {
			if csr || v != digest {
				return false
			}
			csr = true
		}
	}
	return attempt && csr
}

// lifetimeText writes a lifetime the way an operator reads it: whole days when
// it is a whole number of days, else hours or the exact duration.
// unnamedDefaultLifetimeNote says which lifetime a request without one gets when its
// rule names no default and allows more than the installation's default: the rule's
// maximum does not lengthen it.
func unnamedDefaultLifetimeNote(defaultValidity, maximum, ttl time.Duration) string {
	if defaultValidity != 0 || maximum <= profile.DefaultLifetime {
		return ""
	}
	return "The selected rule names no default lifetime, so this certificate gets " + lifetimeText(ttl) +
		", although the rule allows up to " + lifetimeText(maximum) + ". Set a default lifetime on the rule to change that."
}

func lifetimeText(ttl time.Duration) string {
	switch {
	case ttl >= 24*time.Hour && ttl%(24*time.Hour) == 0:
		return strconv.Itoa(int(ttl/(24*time.Hour))) + " days"
	case ttl%time.Hour == 0:
		return strconv.Itoa(int(ttl/time.Hour)) + "h"
	}
	return ttl.String()
}

// observeIssueApprovals says, for each open request, how many approvals its signing
// needs and has, so that nobody is offered a certificate that cannot be issued yet.
func (a *API) observeIssueApprovals(ctx context.Context, tenantID string, items []issuanceRequestResponse) error {
	for i, row := range items {
		if row.Status != issuancerequest.StateApproved && row.Status != issuancerequest.StateRequested &&
			row.Status != issuancerequest.StateIssued {
			continue
		}
		governed := a.gate.RequireApproval
		if !governed && row.Profile != "" && a.orch != nil {
			requirement, err := a.orch.ProfileApprovalRequirementByName(ctx, tenantID, row.Profile)
			var inactive *orchestrator.ProfileNotActiveError
			if err != nil && !errors.As(err, &inactive) {
				return err
			}
			asked := profile.AskedFromNames(row.Subject)
			if csr := row.CSRIdentifiers; csr != nil && len(csr.DNSNames)+len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) > 0 {
				asked = profile.AskedFromNames(slices.Concat(csr.DNSNames, csr.IPAddresses, csr.EmailAddresses, csr.URIs)...)
			}
			requirement.ProfileName = row.Profile
			if err := a.protectNames(ctx, tenantID, &requirement, asked, false); err != nil {
				return err
			}
			governed = requirement.RequiresApproval
		}
		if !governed {
			continue
		}
		items[i].IssueApprovalsRequired = a.requiredApprovals()
		if err := a.observeSigningApproval(ctx, tenantID, row, &items[i]); err != nil {
			return err
		}
	}
	return nil
}

// observeSigningApproval fills in how far the signing of one request is
// approved. Where one approval is asked for, the person who approved the request
// is that approver; a signing request in the queue says what really applies.
func (a *API) observeSigningApproval(ctx context.Context, tenantID string, row issuanceRequestResponse, out *issuanceRequestResponse) error {
	if out.IssueApprovalsRequired == 1 && row.Status == issuancerequest.StateApproved && humanDecider(row.DecidedBy) {
		at, _ := time.Parse(time.RFC3339, row.DecidedAt)
		out.IssueApprovals = 1
		out.IssueCoveredBy = &store.ApprovalCover{IssuanceRequestID: row.ID, DecidedBy: row.DecidedBy, DecidedAt: at, SingleOperator: row.SoleOperator}
	}
	if row.IdentityID == "" || a.store == nil {
		return nil
	}
	approval, err := a.store.LatestOperationApprovalForResource(ctx, tenantID, "identity", row.IdentityID, "issue")
	if errors.Is(err, store.ErrApprovalRequestNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	switch approval.Status {
	case store.ApprovalStatusPending, store.ApprovalStatusApproved, store.ApprovalStatusConsumed:
	default:
		return nil
	}
	cover, err := a.store.SigningCover(ctx, tenantID, approval.ID)
	if err != nil {
		return err
	}
	out.IssueApprovalsRequired, out.IssueApprovals, out.IssueCoveredBy = approval.RequiredApprovals, approval.ApprovalCount, cover
	if cover != nil {
		out.IssueApprovals = approval.RequiredApprovals
	}
	return nil
}

// humanDecider reports whether a person, not a rule or the server, decided.
func humanDecider(decidedBy string) bool {
	return decidedBy != "" && !strings.HasPrefix(decidedBy, "auto-approval:") && !strings.HasPrefix(decidedBy, "trstctl:")
}
