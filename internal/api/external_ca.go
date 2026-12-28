// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

var (
	ErrExternalCAUnavailable = errors.New("api: external CA registry is not enabled")
	ErrExternalCANotFound    = errors.New("api: external CA not found")
	ErrExternalCAInvalid     = errors.New("api: invalid external CA request")
	ErrExternalCAUpstream    = errors.New("api: external CA upstream failed")
)

// ExternalCAService is the served registry for upstream certificate authorities
// (F4/CLM-03). The server implementation owns the configured CA plugin instances
// and their credentials; the API owns only the tenant-scoped HTTP contract.
type ExternalCAService interface {
	ListExternalCAs(ctx context.Context, tenantID string) ([]ExternalCA, error)
	IssueExternalCA(ctx context.Context, tenantID, id, idempotencyKey, requestBinding string, req ExternalCAIssueRequest) (ExternalCAIssuedCertificate, error)
}

// WithExternalCAs wires the served external-CA registry. When unset, routes fail
// closed with 503 so an upgrade does not silently expose issuance.
func WithExternalCAs(svc ExternalCAService) Option {
	return func(c *config) { c.externalCAs = svc }
}

type ExternalCA struct {
	ID     string `json:"id"`
	Type   string `json:"type"`
	Name   string `json:"name"`
	Status string `json:"status"`
	// RevokesManagedCertificates describes this configured account, including
	// its protocol and revocation relay, for certificates in its custody.
	RevokesManagedCertificates bool `json:"revokes_managed_certificates"`
	// RevokesBySerial and RevokesByCertificate say how this authority can
	// revoke a certificate trstctl found but did not issue (A163-L3): by its
	// serial alone, or from the certificate's bytes (an ACME authority, N10).
	// The console offers an authority for a rogue certificate from these, so
	// it never keeps a second list of kinds that can drift from the server's.
	// Both are false for an authority that is not available.
	RevokesBySerial      bool `json:"revokes_by_serial"`
	RevokesByCertificate bool `json:"revokes_by_certificate"`
	// RevokeBy is how a Venafi authority's revocations address the
	// certificate (OD-7): by its SHA-1 thumbprint, or by the DN of the
	// certificate object that holds it; empty for other authorities.
	RevokeBy string `json:"revoke_by,omitempty"`
	// What trstctl can do with this CA.
	Issues      bool `json:"issues"`
	Renews      bool `json:"renews"`
	Revokes     bool `json:"revokes"`
	ReadsStatus bool `json:"reads_status"`
	// LastAnswer is when the CA last answered, to a check or an order; absent
	// until it has.
	LastAnswer *ExternalCALastAnswer `json:"last_answer,omitempty"`
	// UpstreamDNS01 is in-process metadata (never serialized): the authority
	// validates names through tenant DNS-01 provider configs, so the endpoint
	// preview must confirm one can publish for the requested name.
	UpstreamDNS01 bool `json:"-"`
	// RevocationRelay and RevocationCAConfig are in-process metadata too: the
	// enrolled name of the relay that revokes an adcs authority's certificates
	// and the certsrv CA it revokes at (A162). A revocation waiting on that
	// relay is pinned to its agent id, so the wait names the relay even when
	// no agent has ever reported under that name (A162-L5).
	RevocationRelay    string `json:"-"`
	RevocationCAConfig string `json:"-"`
}

type ExternalCAIssueRequest struct {
	// ProfileRevision is supplied by a reviewed internal command.
	ProfileRevision *ca.ExternalProfileRevision
	CSRDER          []byte
	DNSNames        []string
	TTLSeconds      int64
	ProfileName     string
	RequestedEKUs   []string
	// KeyOrigin is the custody origin of the CSR's key, stated by the caller
	// that built this request: the served route sets requester (it takes only
	// the caller's CSR); a control-plane caller records its own custody and
	// leaves it empty. It is never decoded from a client (A121).
	KeyOrigin string
	// OwnerID is the team that answers for the certificate. Empty takes the owner of the
	// certificate that this one replaces, and then the profile's default_owner_id.
	OwnerID string
	// IdentityID is the identity an internal caller issues for, so that the CA's
	// answer can be shown on it. It is never decoded from a client.
	IdentityID string
	// RenewsLeafDER is the certificate that an enrollment protocol proved this one replaces.
	// It is never decoded from a client.
	RenewsLeafDER []byte
	// Protocol is the enrollment protocol a served path brokers for (A159:
	// ACME or EST through a profile's upstream_external_ca). Empty means the
	// external CA issue route. It is never decoded from a client.
	Protocol string
}

type externalCAIssueJSON struct {
	CSRPem        string   `json:"csr_pem"`
	DNSNames      []string `json:"dns_names"`
	TTLSeconds    int64    `json:"ttl_seconds"`
	ProfileName   string   `json:"profile_name"`
	RequestedEKUs []string `json:"requested_ekus"`
	OwnerID       string   `json:"owner_id"`
}

type ExternalCAIssuedCertificate struct {
	CertificatePEM string    `json:"certificate_pem"`
	Serial         string    `json:"serial"`
	NotAfter       time.Time `json:"not_after"`
	Issuer         string    `json:"issuer"`
}

func (a *API) listExternalCAs(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.externalCAs == nil {
		a.writeError(w, ErrExternalCAUnavailable)
		return
	}
	items, err := a.externalCAs.ListExternalCAs(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	// Only this list, the one a person reads, asks when each CA last answered.
	if a.store != nil {
		ids := make([]string, len(items))
		for i := range items {
			ids[i] = items[i].ID
		}
		answers, err := a.store.ExternalCALastAnswers(r.Context(), tenantID, ids)
		if err != nil {
			a.writeError(w, err)
			return
		}
		for i := range items {
			if last, ok := answers[items[i].ID]; ok {
				items[i].LastAnswer = &ExternalCALastAnswer{To: last.To, OK: last.OK, Reason: last.Reason, At: last.At}
			}
		}
	}
	for i := range items {
		items[i].RevokesBySerial, items[i].RevokesByCertificate = externalCARevocation(items[i])
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items})
}

// externalCARevocation says how an available external authority can revoke
// a certificate: by its serial, or from the certificate's bytes. An AD CS
// authority with a revocation relay revokes by serial too: the relay runs
// certutil -revoke with it (A163-L1).
func externalCARevocation(item ExternalCA) (bySerial, byCertificate bool) {
	available := item.Status == "available"
	bySerial = available && (ca.RevokesBySerial(item.Type) || strings.EqualFold(item.Type, "adcs") && item.RevocationRelay != "")
	return bySerial, available && ca.RevokesByCertificate(item.Type)
}

//trstctl:mutation
func (a *API) issueExternalCA(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	var wire externalCAIssueJSON
	if err := decodeJSON(r, &wire); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	block, rest := pem.Decode([]byte(wire.CSRPem))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		a.writeError(w, errStatus(http.StatusBadRequest, "csr_pem must contain exactly one CERTIFICATE REQUEST PEM block"))
		return
	}
	dnsNames, err := canonicalExternalCAStrings(wire.DNSNames, true)
	if err != nil || len(dnsNames) == 0 {
		a.writeError(w, fmt.Errorf("%w: dns_names must contain at least one non-empty name", ErrExternalCAInvalid))
		return
	}
	requestedEKUs, err := canonicalExternalCAStrings(wire.RequestedEKUs, false)
	if err != nil {
		a.writeError(w, fmt.Errorf("%w: requested_ekus must not contain empty values", ErrExternalCAInvalid))
		return
	}
	if wire.TTLSeconds < 0 {
		a.writeError(w, fmt.Errorf("%w: ttl_seconds cannot be negative", ErrExternalCAInvalid))
		return
	}
	request := ExternalCAIssueRequest{
		CSRDER: append([]byte(nil), block.Bytes...), DNSNames: dnsNames,
		TTLSeconds: wire.TTLSeconds, ProfileName: strings.TrimSpace(wire.ProfileName), RequestedEKUs: requestedEKUs,
		KeyOrigin: string(custody.OriginRequester), OwnerID: strings.TrimSpace(wire.OwnerID),
	}
	if request.ProfileName == "" {
		request.ProfileName = strings.TrimSpace(a.gate.Profile)
	}
	defer secret.Wipe(request.CSRDER)
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	binding, err := externalCAIssueBinding(principal, id, request)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateDurableBound(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		// Keep feature availability behind tenant/authentication validation. A
		// direct handler call must not let an unauthenticated caller enumerate
		// whether the external-CA registry is installed.
		if a.externalCAs == nil {
			return 0, nil, ErrExternalCAUnavailable
		}
		principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
		if !ok || principal.Subject == "" {
			return 0, nil, errStatus(http.StatusUnauthorized, "an authenticated issuer is required")
		}
		rule, err := a.ruleForUnnamedRequest(ctx, tenantID, request.ProfileName)
		if err != nil {
			return 0, nil, err
		}
		request.ProfileName = rule
		if err := a.checkExternalCAOwner(ctx, tenantID, request.OwnerID); err != nil {
			return 0, nil, err
		}
		if err := a.admitExternalCAIssue(ctx, tenantID, principal, id, request); err != nil {
			return 0, nil, err
		}
		issued, err := a.externalCAs.IssueExternalCA(ctx, tenantID, id, idempotencyKey, binding, request)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, issued, nil
	})
}

// checkExternalCAOwner refuses an owner that is not an owner of this tenant.
func (a *API) checkExternalCAOwner(ctx context.Context, tenantID, ownerID string) error {
	if ownerID == "" || a.store == nil {
		return nil
	}
	if _, err := a.store.GetOwner(ctx, tenantID, ownerID); err != nil {
		if store.IsNotFound(err) {
			return errStatus(http.StatusUnprocessableEntity, "owner_id must name an owner that exists in this tenant. Create the owner under Owners first.")
		}
		return err
	}
	return nil
}

func (a *API) admitExternalCAIssue(ctx context.Context, tenantID string, principal authz.Principal, id string, request ExternalCAIssueRequest) error {
	gate := a.gate
	requirement := orchestrator.ProfileApprovalRequirement{ProfileName: request.ProfileName}
	if request.ProfileName != "" && a.orch != nil {
		var err error
		if requirement, err = a.orch.ProfileApprovalRequirementByName(ctx, tenantID, request.ProfileName); err != nil {
			return err
		}
	}
	asks := profile.AskedFromNames(request.DNSNames...)
	if names, ok := askedCSRNames(request.CSRDER); ok {
		asks.Add(names.All()...)
	}
	if err := a.protectNames(ctx, tenantID, &requirement, asks, false); err != nil {
		return err
	}
	gate = gateWithProfileApproval(gate, requirement)
	gate.Profile = request.ProfileName
	if gate.Policy != nil && gate.Profile == "" {
		return errStatus(http.StatusBadRequest, "external CA issuance requires an active certificate profile")
	}
	asked := policy.RequestFrom(ctx)
	asked.Issuer = &policy.IssuerFacts{Source: "external", ID: id, Name: id}
	asked.LifetimeHours = int((request.TTLSeconds + 3599) / 3600)
	asked.DNSNames = request.DNSNames
	_, err := gate.checkWithApprovalScope(contextWithCSR(policy.WithRequest(ctx, asked), request.CSRDER), principal, tenantID, id, orchestrator.StateIssued,
		map[string]string{"issuer": id, "profile": request.ProfileName}, nil,
		authz.Scope{TenantID: tenantID, Issuer: id, Profile: request.ProfileName})
	if err == nil {
		return nil
	}
	var denial *gateError
	if errors.As(err, &denial) {
		if requirement.ProtectedBy != "" {
			denial.detail += ". " + requirement.ProtectedBy
		}
		return errStatus(denial.status, denial.detail)
	}
	return err
}

func canonicalExternalCAStrings(values []string, lower bool) ([]string, error) {
	out := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			return nil, errors.New("empty value")
		}
		if lower {
			value = strings.ToLower(value)
		}
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out, nil
}

func externalCAIssueBinding(principal, id string, request ExternalCAIssueRequest) (string, error) {
	canonical := struct {
		Operation     string   `json:"operation"`
		Principal     string   `json:"principal"`
		CAID          string   `json:"ca_id"`
		CSRDER        []byte   `json:"csr_der"`
		DNSNames      []string `json:"dns_names"`
		TTLSeconds    int64    `json:"ttl_seconds"`
		ProfileName   string   `json:"profile_name"`
		RequestedEKUs []string `json:"requested_ekus"`
		OwnerID       string   `json:"owner_id,omitempty"`
	}{
		Operation: "external-ca.issue", Principal: principal, CAID: id,
		CSRDER: request.CSRDER, DNSNames: request.DNSNames, TTLSeconds: request.TTLSeconds,
		ProfileName: request.ProfileName, RequestedEKUs: request.RequestedEKUs, OwnerID: request.OwnerID,
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", err
	}
	defer secret.Wipe(encoded)
	return crypto.SHA256Hex(encoded), nil
}

func (a *API) writeExternalCAError(w http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, ErrExternalCAUnavailable):
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "external CA registry is not enabled"))
	case errors.Is(err, ErrExternalCANotFound):
		a.writeProblem(w, problem.New(http.StatusNotFound, strings.TrimPrefix(err.Error(), ErrExternalCANotFound.Error()+": ")))
	case errors.Is(err, ErrExternalCAInvalid):
		a.writeProblem(w, problem.New(http.StatusUnprocessableEntity, strings.TrimPrefix(err.Error(), ErrExternalCAInvalid.Error()+": ")))
	case errors.Is(err, ErrExternalCAUpstream):
		a.writeProblem(w, problem.New(http.StatusBadGateway, strings.TrimPrefix(err.Error(), ErrExternalCAUpstream.Error()+": ")))
	default:
		return false
	}
	return true
}
