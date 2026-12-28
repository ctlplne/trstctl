// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/inputtext"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// ---- DTOs -----------------------------------------------------------------

type ownerRequest struct {
	Kind            string   `json:"kind"`
	Name            string   `json:"name"`
	Email           string   `json:"email"`
	ApplicationID   string   `json:"application_id"`
	Service         string   `json:"service"`
	BusinessUnit    string   `json:"business_unit"`
	Environment     string   `json:"environment"`
	EscalationChain []string `json:"escalation_chain"`
}

type ownerResponse struct {
	ID                        string     `json:"id"`
	TenantID                  string     `json:"tenant_id"`
	Kind                      string     `json:"kind"`
	Name                      string     `json:"name"`
	Email                     string     `json:"email"`
	CreatedAt                 time.Time  `json:"created_at"`
	ApplicationID             string     `json:"application_id,omitempty"`
	Service                   string     `json:"service,omitempty"`
	BusinessUnit              string     `json:"business_unit,omitempty"`
	Environment               string     `json:"environment,omitempty"`
	EscalationChain           []string   `json:"escalation_chain"`
	OwnershipVerifiedAt       *time.Time `json:"ownership_verified_at,omitempty"`
	OwnershipVerifiedBy       string     `json:"ownership_verified_by,omitempty"`
	OwnershipComplete         bool       `json:"ownership_complete"`
	OwnershipAttested         bool       `json:"ownership_attested"`
	OwnershipCurrent          bool       `json:"ownership_current"`
	OwnershipAttestationDueAt *time.Time `json:"ownership_attestation_due_at,omitempty"`

	// Where this ownership claim came from (I2). Empty means UNKNOWN — the row
	// predates provenance — and is deliberately not rendered as "manual": an
	// unrecorded origin is not evidence that a human said so. Omitted rather
	// than sent empty so a client cannot mistake absence for an answer.
	OwnershipSource           string `json:"ownership_source,omitempty"`
	OwnershipSourceRef        string `json:"ownership_source_ref,omitempty"`
	OwnershipSourceObservedAt string `json:"ownership_source_observed_at,omitempty"`

	// Acceptance is whether the responsible person accepted: accepted, not_answered, declined,
	// offboarded or not_asked. The owner page reads the live record for the reason behind it.
	Acceptance string `json:"acceptance,omitempty"`

	// Present only on a single authorized read. No recipient identifiers are returned.
	ExpiryReadiness      *notify.ExpiryReadiness    `json:"expiry_readiness,omitempty"`
	ExpiryResponseAccess *ownerExpiryResponseAccess `json:"expiry_response_access,omitempty"`
}

func (a *API) toOwnerResponse(o store.Owner) ownerResponse {
	chain, _ := store.OwnerEscalationChain(o.EscalationChain)
	cadence := a.ownerAttestationCadence()
	out := ownerResponse{
		ID: o.ID, TenantID: o.TenantID, Kind: string(o.Kind), Name: o.Name, Email: o.Email, CreatedAt: o.CreatedAt,
		ApplicationID: o.ApplicationID, Service: o.Service, BusinessUnit: o.BusinessUnit,
		Environment: o.Environment, EscalationChain: chain,
		OwnershipVerifiedAt: o.OwnershipVerifiedAt, OwnershipVerifiedBy: o.OwnershipVerifiedBy,
		OwnershipComplete: o.OwnershipComplete(), OwnershipAttested: o.OwnershipAttested(),
		OwnershipCurrent:          o.OwnershipCurrent(time.Now().UTC(), cadence),
		OwnershipAttestationDueAt: o.OwnershipAttestationDueAt(cadence),
	}
	out.OwnershipSource = o.OwnershipSource
	out.OwnershipSourceRef = o.OwnershipSourceRef
	if o.OwnershipSourceObservedAt != nil {
		out.OwnershipSourceObservedAt = o.OwnershipSourceObservedAt.UTC().Format(time.RFC3339)
	}
	return out
}

func (a *API) ownerAttestationCadence() time.Duration {
	if a.ownershipAttestationCadence > 0 {
		return a.ownershipAttestationCadence
	}
	return store.DefaultOwnershipAttestationCadence
}

type issuerRequest struct {
	Kind      string   `json:"kind"`
	Name      string   `json:"name"`
	Chain     []string `json:"chain"`
	PublicKey string   `json:"public_key"`
	Internal  bool     `json:"internal"`
}

type issuerResponse struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Chain     []string  `json:"chain"`
	PublicKey string    `json:"public_key"`
	Internal  bool      `json:"internal"`
	Chainless bool      `json:"chainless"`
	CreatedAt time.Time `json:"created_at"`
}

func toIssuerResponse(i store.Issuer) issuerResponse {
	return issuerResponse{
		ID: i.ID, TenantID: i.TenantID, Kind: string(i.Kind), Name: i.Name,
		Chain: i.Chain, PublicKey: i.PublicKey, Internal: i.Internal,
		Chainless: i.Chainless(), CreatedAt: i.CreatedAt,
	}
}

type identityRequest struct {
	Kind       string          `json:"kind"`
	Name       string          `json:"name"`
	OwnerID    string          `json:"owner_id"`
	IssuerID   string          `json:"issuer_id"`
	Attributes json.RawMessage `json:"attributes"`
}

type identityResponse struct {
	ID                  string          `json:"id"`
	TenantID            string          `json:"tenant_id"`
	Kind                string          `json:"kind"`
	Name                string          `json:"name"`
	OwnerID             string          `json:"owner_id"`
	IssuerID            *string         `json:"issuer_id,omitempty"`
	Status              string          `json:"status"`
	TerminalPending     bool            `json:"terminal_pending"`
	TerminalTargetState string          `json:"terminal_target_state,omitempty"`
	NotBefore           *time.Time      `json:"not_before,omitempty"`
	NotAfter            *time.Time      `json:"not_after,omitempty"`
	Attributes          json.RawMessage `json:"attributes"`
	CreatedAt           time.Time       `json:"created_at"`
	// RenewalPaused lists the targets on which an operator rollback holds this
	// identity's automatic renewal (B4-8); empty means it renews everywhere.
	RenewalPaused []identityRenewalPauseResponse `json:"renewal_paused"`
	// InventoryState is what the inventory says the certificate is (A244):
	// requested, issued, delivered, served, revoked or retired. Set on lists
	// and the application view.
	InventoryState      string `json:"inventory_state,omitempty"`
	IssuanceFailureCode string `json:"issuance_failure_code,omitempty"`
	// IssuanceFailureDetail is the profile rule that refused the certificate, when
	// the failure is certificate_profile_refused.
	IssuanceFailureDetail string `json:"issuance_failure_detail,omitempty"`
	// RenewalFailure says why the last host renewal did not complete (A36),
	// on the identity read while it is renewal_failed.
	RenewalFailure *identityRenewalFailureResponse `json:"renewal_failure,omitempty"`
	// RenewalBlocked says why nothing can carry out a renewal now, and what to do.
	RenewalBlocked string `json:"renewal_blocked,omitempty"`
	// InstallationCheck is set while the installed certificate has not been found at
	// its listener, on lists and on the identity read.
	InstallationCheck *identityInstallationCheckResponse `json:"installation_check,omitempty"`
	// InstalledOn tells apart identities that share a name: the server and the
	// destination that hold this certificate. Set on lists, for a caller with connectors:read.
	InstalledOn *identityInstallPlaceResponse `json:"installed_on,omitempty"`
	// InstallRefusal is set while the certificate could not be installed there.
	InstallRefusal *identityInstallRefusal `json:"install_refusal,omitempty"`
	// ReplacedByIdentityID is the identity whose certificate the site serves now,
	// after a move or another reviewed replacement. Set on lists.
	ReplacedByIdentityID string `json:"replaced_by_identity_id,omitempty"`
}

type identityInstallPlaceResponse struct {
	Server      string `json:"server,omitempty"`
	Destination string `json:"destination"`
	Address     string `json:"address,omitempty"`
}

// identityInstallationCheckResponse says where trstctl looked for an installed certificate
// and what it found there.
type identityInstallationCheckResponse struct {
	// Destination and Address are said to a reader who may read destinations.
	Destination string     `json:"destination,omitempty"`
	Address     string     `json:"address,omitempty"`
	Found       string     `json:"found"`
	Since       time.Time  `json:"since"`
	CheckedAt   *time.Time `json:"checked_at,omitempty"`
}

// installationChecks reads the unconfirmed installations among ids, by identity.
func (a *API) installationChecks(ctx context.Context, tenantID string, ids []string) (map[string]*identityInstallationCheckResponse, error) {
	out := map[string]*identityInstallationCheckResponse{}
	if len(ids) == 0 {
		return out, nil
	}
	sites, err := a.store.ListUnconfirmedInstallations(ctx, tenantID, ids, len(ids))
	if err != nil {
		return nil, err
	}
	namesDestinations := applicationSectionAllowed(ctx, tenantID, authz.ConnectorsRead)
	for _, site := range sites {
		if site.Seen {
			continue
		}
		check := &identityInstallationCheckResponse{Destination: site.TargetName, Address: site.Address,
			Found: "not_checked", Since: site.Since.UTC(), CheckedAt: site.CheckedAt}
		switch {
		case site.Address == "":
		case !site.Reached:
			check.Found = "unreachable"
		default:
			check.Found = "another_certificate"
		}
		if !namesDestinations {
			check.Destination, check.Address = "", ""
		}
		out[site.IdentityID] = check
	}
	return out, nil
}

// identityRenewalFailureResponse is the plain cause of a failed host renewal
// and the job it names.
type identityRenewalFailureResponse struct {
	Cause string `json:"cause"`
	// UnavailableCA names the CA whose outage is the cause.
	UnavailableCA string `json:"unavailable_ca,omitempty"`
	JobID         int64  `json:"job_id"`
	Attempt       int    `json:"attempt"`
}

// identityRenewalPauseResponse is one held target: where, since when, and why.
type identityRenewalPauseResponse struct {
	TargetID string    `json:"target_id"`
	PausedAt time.Time `json:"paused_at"`
	Reason   string    `json:"reason"`
}

func identityRenewalPauses(it store.Identity) []identityRenewalPauseResponse {
	pauses := store.IdentityRenewalPauses(it.Attributes)
	out := make([]identityRenewalPauseResponse, 0, len(pauses))
	for targetID, pause := range pauses {
		out = append(out, identityRenewalPauseResponse{TargetID: targetID, PausedAt: pause.PausedAt, Reason: pause.Reason})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TargetID < out[j].TargetID })
	return out
}

// An issuance command acknowledges queued work. Reads resolve the outcome
// from the signed result, even if a later worker acknowledgement failed.
func (a *API) observedIdentity(ctx context.Context, tenantID string, it store.Identity) (identityResponse, error) {
	response := toIdentityResponse(it)
	if it.NeedsIssuanceEvidence() {
		checks, err := a.installationChecks(ctx, tenantID, []string{it.ID})
		if err != nil {
			return identityResponse{}, err
		}
		if check := checks[it.ID]; check != nil {
			// A certificate that is on its host is proof that it was issued.
			response.Status, response.InstallationCheck = it.Status, check
			return response, nil
		}
		states, err := a.store.IdentityIssuanceStates(ctx, tenantID, []string{it.ID})
		if err != nil {
			return identityResponse{}, err
		}
		response.Status = states[it.ID].Status
		response.IssuanceFailureCode = states[it.ID].FailureCode
		response.IssuanceFailureDetail = states[it.ID].FailureDetail
		response.InventoryState = response.Status
	}
	return response, nil
}

func toIdentityResponse(it store.Identity) identityResponse {
	// A bare record carries an accepted command, not a public receipt.
	// The read paths fill in its checked result with observedIdentity.
	if it.NeedsIssuanceEvidence() {
		it.Status = store.IdentityIssuanceUnconfirmed
	}
	attrs := it.Attributes
	if len(attrs) == 0 {
		attrs = json.RawMessage("{}")
	}
	return identityResponse{
		ID: it.ID, TenantID: it.TenantID, Kind: string(it.Kind), Name: it.Name,
		OwnerID: it.OwnerID, IssuerID: it.IssuerID, Status: it.Status,
		NotBefore: it.NotBefore, NotAfter: it.NotAfter, Attributes: attrs, CreatedAt: it.CreatedAt,
		RenewalPaused: identityRenewalPauses(it),
	}
}

type transitionRequest struct {
	SelectedCertificateID string `json:"selected_certificate_id,omitempty"`
	PreviewFingerprint    string `json:"preview_fingerprint,omitempty"`
	reviewedIdentity      *store.Identity
	compromise            *orchestrator.EndpointContainmentRequest
	To                    string  `json:"to"`
	Reason                string  `json:"reason"`
	ExpectedVersion       *uint64 `json:"expected_version,omitempty"`
	// SubjectCSRPEM lets the caller supply their own PKCS#10 request on a
	// transition to issued (epic B1). When present the control plane signs that
	// request and generates no key, so the subject private key stays wherever the
	// caller made it and never reaches this process.
	//
	// Absent keeps the legacy behavior — the control plane generates the subject
	// key — which is deprecated, records an `issuance.server_side_keygen` event
	// each time it runs, and is retained for one release train.
	SubjectCSRPEM string `json:"subject_csr_pem,omitempty"`
}

func validateTransitionRequest(req transitionRequest) error {
	return canonicalizeTransitionRequest(&req)
}

func canonicalizeTransitionRequest(req *transitionRequest) error {
	if req.SelectedCertificateID != "" && req.To != string(orchestrator.StateRenewing) {
		message := `selected_certificate_id renews that certificate where it is deployed and takes no certificate request; set "to" to "renewing"`
		if strings.TrimSpace(req.SubjectCSRPEM) != "" {
			message += ". If the requester holds the private key, " + lowerFirst(orchestrator.RequesterKeyRenewal)
		}
		return errStatus(http.StatusBadRequest, message)
	}
	if req.SelectedCertificateID != "" && !validUUIDText(req.SelectedCertificateID) {
		return errStatus(http.StatusBadRequest, "selected_certificate_id must be one certificate's UUID")
	}
	if orchestrator.State(req.To) != orchestrator.StateRevoked {
		return nil
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		req.Reason = string(crypto.RevocationReasonUnspecified)
		return nil
	}
	if !crypto.IsRevocationActionReason(reason) {
		return errStatus(http.StatusBadRequest, "invalid revocation reason: use one of "+strings.Join(crypto.RevocationActionReasons(), ", "))
	}
	req.Reason = reason
	return nil
}

type listResponse struct {
	Items      any    `json:"items"`
	NextCursor string `json:"next_cursor"`
}

type identityStatusSummaryResponse struct {
	Total    int64            `json:"total"`
	ByStatus map[string]int64 `json:"by_status"`
}

type identityListResponse struct {
	Items      any                            `json:"items"`
	NextCursor string                         `json:"next_cursor"`
	Summary    *identityStatusSummaryResponse `json:"summary,omitempty"`
}

// ---- owners ---------------------------------------------------------------

//trstctl:mutation
func (a *API) createOwner(w http.ResponseWriter, r *http.Request) {
	if err := a.checkReviewedAccount(r); err != nil {
		a.writeError(w, err)
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req ownerRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		chain, err := json.Marshal(req.EscalationChain)
		if err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		o, err := a.orch.CreateOwnerRecord(ctx, store.Owner{
			TenantID: tenantID, Kind: store.OwnerKind(req.Kind), Name: req.Name, Email: req.Email,
			ApplicationID: req.ApplicationID, Service: req.Service, BusinessUnit: req.BusinessUnit,
			Environment: req.Environment, EscalationChain: chain,
		})
		if err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		a.askPeopleOf(ctx, tenantID, o)
		return http.StatusCreated, a.toOwnerResponse(o), nil
	})
}

func (a *API) getOwner(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	o, err := a.store.GetOwner(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	out := a.toOwnerResponse(o)
	if acceptance, err := a.ownerAcceptance(r.Context(), tenantID, []string{o.ID}); err == nil {
		out.Acceptance = acceptance[o.ID]
	}
	// Only an owner editor with notification visibility may check the
	// configured routes. A directory listing must never probe membership.
	p, err := a.principal(r)
	scope := authz.Scope{TenantID: tenantID}
	if err == nil && p.Can(authz.OwnersWrite, scope) && p.Can(authz.NotificationsRead, scope) {
		var resolver *notify.ExpiryOwners
		if a.expiryOwners != nil {
			resolver = a.expiryOwners()
		}
		check, contacts := resolver.Readiness(r.Context(), tenantID, o, time.Now().UTC())
		out.ExpiryReadiness = &check
		if check.Status == "checked" && p.Can(authz.AccessRead, scope) {
			out.ExpiryResponseAccess = a.ownerExpiryResponseAccess(r.Context(), tenantID, check, contacts)
		}
	}
	a.writeJSON(w, http.StatusOK, out)
}

// These are directory grants only. The actual read and decision still
// enforce session scope and the recipient and deadline on the current notice.
type ownerExpiryResponseAccess struct {
	Primary    string `json:"primary"`
	NextBackup string `json:"next_backup"`
}

func (a *API) ownerExpiryResponseAccess(ctx context.Context, tenantID string, check notify.ExpiryReadiness, contacts notify.ExpiryContactRoles) *ownerExpiryResponseAccess {
	// Resolve built-in and tenant-specific roles in one batch, after the
	// eligibility transaction releases its connection.
	names := append(append([]string{}, contacts.Primary...), contacts.NextBackup...)
	resolved, err := a.resolveRoles(ctx, tenantID, names)
	access := func(eligible bool, roles []string) string {
		if !eligible {
			return "unavailable"
		}
		// With no directory roles a federated member may rely on sign-in claims.
		if err != nil || !namesRole(roles) {
			return "unknown"
		}
		var read, write bool
		for _, name := range roles {
			role := resolved[strings.TrimSpace(name)]
			read = read || role.Allows(authz.NotificationsRead)
			write = write || role.Allows(authz.NotificationsWrite)
		}
		if read && write {
			return "granted"
		}
		return "missing"
	}
	return &ownerExpiryResponseAccess{Primary: access(check.PrimaryEligible, contacts.Primary), NextBackup: access(check.BackupEligible, contacts.NextBackup)}
}

func (a *API) listOwners(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, after, err := a.pageParamsUpTo(r, wholeListPage)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	var owners []store.Owner
	switch r.URL.Query().Get("acceptance") {
	case "":
		owners, err = a.store.ListOwnersPage(r.Context(), tenantID, after, limit)
	case "not_accepted":
		owners, err = a.store.ListOwnersNotAcceptedPage(r.Context(), tenantID, after, limit)
	default:
		err = errStatus(http.StatusBadRequest, "acceptance is not_accepted")
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	ids := make([]string, 0, len(owners))
	for _, o := range owners {
		ids = append(ids, o.ID)
	}
	acceptance, err := a.ownerAcceptance(r.Context(), tenantID, ids)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]ownerResponse, 0, len(owners))
	for _, o := range owners {
		item := a.toOwnerResponse(o)
		item.Acceptance = acceptance[o.ID]
		items = append(items, item)
	}
	next := ""
	if len(owners) == limit {
		next = encodeCursor(owners[len(owners)-1].ID)
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

//trstctl:mutation
func (a *API) updateOwner(w http.ResponseWriter, r *http.Request) {
	if err := a.checkReviewedAccount(r); err != nil {
		a.writeError(w, err)
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req ownerRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		chain, err := json.Marshal(req.EscalationChain)
		if err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		updated, err := a.orch.UpdateOwnerRecord(ctx, store.Owner{
			ID: id, TenantID: tenantID, Kind: store.OwnerKind(req.Kind), Name: req.Name, Email: req.Email,
			ApplicationID: req.ApplicationID, Service: req.Service, BusinessUnit: req.BusinessUnit,
			Environment: req.Environment, EscalationChain: chain,
		})
		if err != nil {
			if store.IsNotFound(err) {
				return 0, nil, err
			}
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		a.askPeopleOf(ctx, tenantID, updated)
		return http.StatusOK, a.toOwnerResponse(updated), nil
	})
}

//trstctl:mutation
func (a *API) deleteOwner(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if err := a.orch.DeleteOwner(ctx, tenantID, id); err != nil {
			return 0, nil, deleteOwnerError(err)
		}
		return http.StatusNoContent, nil, nil
	})
}

// deleteOwnerError answers a refused owner deletion: an owner that still owns
// identities is a 409 that says how many, not a datastore constraint's 500.
func deleteOwnerError(err error) error {
	if errors.Is(err, store.ErrOwnerInUse) {
		conflict := errStatus(http.StatusConflict, "This owner is still in use. Transfer credentials and expiry coverage. Keep this owner while a project, request or recoverable secret still refers to it.")
		conflict.ext = map[string]any{"code": "owner_in_use"}
		return conflict
	}
	var owns *orchestrator.OwnerHasIdentitiesError
	if !errors.As(err, &owns) {
		return err
	}
	detail := fmt.Sprintf("This owner still owns %d %s that nobody closed. Give them to another owner before you delete this one.",
		owns.Open, plural(owns.Open, "identity", "identities"))
	if owns.Open == 0 {
		detail = fmt.Sprintf("The history of %d closed %s names this owner, so trstctl keeps it. Give them to another owner if you must delete this one.",
			owns.Identities, plural(owns.Identities, "identity", "identities"))
	}
	conflict := errStatus(http.StatusConflict, detail)
	conflict.ext = map[string]any{"code": "owner_has_identities", "identities": owns.Identities, "open_identities": owns.Open}
	return conflict
}

// ---- issuers --------------------------------------------------------------

//trstctl:mutation
func (a *API) createIssuer(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req issuerRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		iss := store.Issuer{TenantID: tenantID, Kind: store.IssuerKind(req.Kind), Name: req.Name, Chain: req.Chain, PublicKey: req.PublicKey, Internal: req.Internal}
		if err := iss.Validate(); err != nil {
			return 0, nil, errStatusFrom(http.StatusUnprocessableEntity, err)
		}
		created, err := a.orch.CreateIssuer(ctx, tenantID, iss)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, toIssuerResponse(created), nil
	})
}

func (a *API) getIssuer(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	i, err := a.store.GetIssuer(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, toIssuerResponse(i))
}

func (a *API) listIssuers(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, after, err := a.pageParamsUpTo(r, wholeListPage)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	issuers, err := a.store.ListIssuersPage(r.Context(), tenantID, after, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]issuerResponse, 0, len(issuers))
	for _, i := range issuers {
		items = append(items, toIssuerResponse(i))
	}
	next := ""
	if len(issuers) == limit {
		next = encodeCursor(issuers[len(issuers)-1].ID)
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

// ---- identities -----------------------------------------------------------

//trstctl:mutation
func (a *API) createIdentity(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	// One event is all it does before its result is recorded.
	r = r.WithContext(store.LeaveFlushToCompletion(r.Context()))
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req identityRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if strings.TrimSpace(req.OwnerID) == "" {
			req.OwnerID = a.orch.IdentityProfileDefaultOwner(ctx, tenantID, req.Attributes)
		}
		ownerID, err := validateOwnerID(req.OwnerID)
		if err != nil {
			return 0, nil, err
		}
		req.OwnerID = ownerID
		if err := validateIdentityRequest(req); err != nil {
			return 0, nil, err
		}
		routing, err := identityCreateRequiresRoutingAuthority(req.Attributes)
		if err != nil {
			return 0, nil, err
		}
		if routing {
			principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
			scope := authz.Scope{TenantID: tenantID}
			if !principal.Can(authz.ConnectorsWrite, scope) ||
				a.checkABAC(ctx, r, principal, authz.ConnectorsWrite, scope) != nil {
				return 0, nil, errStatus(http.StatusForbidden, "identity routing requires connectors:write authority")
			}
		}
		if req.IssuerID != "" {
			ctx = a.store.WithUpcomingReads(ctx, tenantID, store.OwnerRead(tenantID, req.OwnerID), store.IssuerRead(tenantID, req.IssuerID))
		}
		owner, err := a.store.GetOwner(ctx, tenantID, req.OwnerID)
		if err != nil {
			if store.IsNotFound(err) {
				return 0, nil, errStatus(http.StatusUnprocessableEntity, "owner_id does not reference an existing owner")
			}
			return 0, nil, err
		}
		var issuerID *string
		if req.IssuerID != "" {
			if _, err := a.store.GetIssuer(ctx, tenantID, req.IssuerID); err != nil {
				if store.IsNotFound(err) {
					return 0, nil, errStatus(http.StatusUnprocessableEntity, "issuer_id does not reference an existing issuer")
				}
				return 0, nil, err
			}
			issuerID = &req.IssuerID
		}
		if err := a.orch.ValidateIdentityProfile(ctx, tenantID, req.Attributes); err != nil {
			return 0, nil, err
		}
		created, err := a.orch.CreateIdentity(ctx, tenantID, store.Identity{
			Kind: store.IdentityKind(req.Kind), Name: req.Name,
			OwnerID: req.OwnerID, IssuerID: issuerID, Attributes: req.Attributes,
		})
		if err != nil {
			return 0, nil, err
		}
		a.askPeopleOf(ctx, tenantID, owner)
		return http.StatusCreated, toIdentityResponse(created), nil
	})
}

// maxIdentityAttributesBytes keeps one identity event far below the 512 KiB
// audit archive-signing limit.
const maxIdentityAttributesBytes = 64 << 10

func validateIdentityRequest(req identityRequest) error {
	if raw := bytes.TrimSpace(req.Attributes); len(raw) != 0 && !bytes.Equal(raw, []byte("null")) {
		// C0305: one identity event carries these attributes, and an event
		// larger than the audit archive's signing limit would stall retention.
		if len(raw) > maxIdentityAttributesBytes {
			return errStatus(http.StatusRequestEntityTooLarge, "identity attributes are limited to 64 KiB")
		}
		// The attributes are stored, and later readers match a field in any letter case.
		if err := inputtext.OneSpelling(raw); err != nil {
			return errStatusFrom(http.StatusBadRequest, err)
		}
		var sent map[string]json.RawMessage
		if err := json.Unmarshal(raw, &sent); err != nil || sent == nil {
			return errStatus(http.StatusBadRequest, "identity attributes must be an object")
		}
		attributes := make(map[string]json.RawMessage, len(sent))
		for key, value := range sent {
			attributes[inputtext.FoldKey(key)] = value
		}
		// C0368: replacement lineage is written only by the reviewed endpoint
		// replacement flow, never by a caller-supplied attribute.
		for _, reserved := range []string{"endpoint_replaces_identity_id", "endpoint_original_version", "endpoint_original_sha256", "endpoint_preview_sha256", "endpoint_pool_identity_id", "endpoint_pool_sha256", "endpoint_pool_target_revision"} {
			if _, supplied := attributes[reserved]; supplied {
				return errStatus(http.StatusUnprocessableEntity, reserved+" is reserved for the reviewed endpoint replacement flow")
			}
		}
		if _, supplied := attributes["observed_state_inputs"]; supplied {
			return errStatus(http.StatusBadRequest, "observed_state_inputs is reserved for server-established authority")
		}
	}
	if store.IdentityKind(req.Kind) != store.KindX509Certificate {
		return nil
	}
	return validateWildcardIdentityPolicy(req.Name, req.Attributes)
}

func identityCreateRequiresRoutingAuthority(raw json.RawMessage) (bool, error) {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return false, nil
	}
	var attributes map[string]json.RawMessage
	if err := json.Unmarshal(raw, &attributes); err != nil || attributes == nil {
		return false, errStatus(http.StatusBadRequest, "attributes must be an object")
	}
	for sent := range attributes {
		key := inputtext.FoldKey(sent)
		if strings.HasPrefix(key, "deployment_") || strings.HasPrefix(key, "issuing_authority_") ||
			strings.HasPrefix(key, "endpoint_") || key == "connector" || key == "connector_name" ||
			key == "target" || key == "renewal_paused" {
			return true, nil
		}
	}
	return false, nil
}

func validateWildcardIdentityPolicy(name string, attrs json.RawMessage) error {
	if !strings.HasPrefix(strings.TrimSpace(name), "*.") {
		return nil
	}
	raw := bytes.TrimSpace(attrs)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		raw = []byte("{}")
	}
	var values map[string]any
	if err := json.Unmarshal(raw, &values); err != nil {
		return errWithStatus(http.StatusBadRequest, err)
	}
	ack, _ := values["wildcard_blast_radius_acknowledged"].(bool)
	if !ack {
		return errStatus(http.StatusBadRequest, "wildcard X.509 identities require wildcard_blast_radius_acknowledged=true")
	}
	method, _ := values["validation_method"].(string)
	if strings.ToLower(strings.TrimSpace(method)) != "dns-01" {
		return errStatus(http.StatusBadRequest, "wildcard X.509 identities require validation_method=dns-01")
	}
	return nil
}

func (a *API) getIdentity(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	it, err := a.store.GetIdentity(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	pending, err := a.store.PendingIdentityTerminalTargets(r.Context(), tenantID, []string{it.ID})
	if err != nil {
		a.writeError(w, err)
		return
	}
	response, err := a.observedIdentity(r.Context(), tenantID, it)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if it.Kind == store.KindX509Certificate || string(it.Kind) == "x509" {
		evidence, err := a.identityInventoryEvidence(r.Context(), tenantID, []string{it.ID})
		if err != nil {
			a.writeError(w, err)
			return
		}
		open, err := a.store.IdentityOpenDeliveries(r.Context(), tenantID, undelivered([]string{it.ID}, evidence))
		if err != nil {
			a.writeError(w, err)
			return
		}
		refused, err := a.installRefusals(r.Context(), tenantID, []string{it.ID})
		if err != nil {
			a.writeError(w, err)
			return
		}
		response.InstallRefusal = refused[it.ID]
		if refused[it.ID] != nil {
			open[it.ID] = store.DeliveryFailed
		}
		e, found := evidence[it.ID]
		response.InventoryState = inventoryState(response.Status, e, found, open[it.ID])
	}
	response.TerminalTargetState = pending[it.ID]
	response.TerminalPending = response.TerminalTargetState != ""
	checks, err := a.installationChecks(r.Context(), tenantID, []string{it.ID})
	if err != nil {
		a.writeError(w, err)
		return
	}
	response.InstallationCheck = checks[it.ID]
	if it.Status == "deployed" || it.Status == "renewal_failed" || it.Status == "renewing" {
		block, err := a.renewalBlock(r.Context(), tenantID, it)
		if err != nil {
			a.writeError(w, errStatusFrom(http.StatusInternalServerError, err))
			return
		}
		response.RenewalBlocked = block.Reason
	}
	if it.Status == "renewal_failed" || it.Status == "renewing" {
		failure, found, err := a.store.LatestRenewalFailure(r.Context(), tenantID, it.ID, it.Status == "renewing")
		if err != nil {
			a.writeError(w, errStatusFrom(http.StatusInternalServerError, err))
			return
		}
		if found {
			response.RenewalFailure = &identityRenewalFailureResponse{Cause: failure.Cause, UnavailableCA: failure.UnavailableCA, JobID: tenantview.MaskID(tenantID, tenantview.OutboxID, failure.JobID), Attempt: failure.Attempt}
		}
	}
	a.writeJSON(w, http.StatusOK, response)
}

func (a *API) listIdentities(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	includeSummary := r.URL.Query().Get("include_summary")
	if includeSummary != "" && includeSummary != "true" && includeSummary != "false" {
		a.writeError(w, errStatus(http.StatusBadRequest, "include_summary must be true or false"))
		return
	}
	limit, after, err := a.pageParamsUpTo(r, wholeListPage)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	query, err := searchText(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	kind := store.IdentityKind(r.URL.Query().Get("kind"))
	switch kind {
	case "", store.KindX509Certificate, store.KindSSHCertificate, store.KindSSHKey,
		store.KindSecret, store.KindAPIKey, store.KindWorkloadIdentity:
	default:
		a.writeError(w, errStatus(http.StatusBadRequest, "kind must name a supported identity kind"))
		return
	}
	var idents []store.Identity
	if line := strings.TrimSpace(r.URL.Query().Get("attention")); line != "" {
		if !store.HomeAttentionKnown(line) || query != "" || kind != "" {
			a.writeError(w, errStatus(http.StatusBadRequest, "attention must name a line of Home and cannot be combined with q or kind"))
			return
		}
		if line == store.HomeLapsed && !applicationSectionAllowed(r.Context(), tenantID, authz.OwnersRead) {
			a.writeError(w, errStatus(http.StatusForbidden, "listing the sites of lapsed owner records requires "+string(authz.OwnersRead)))
			return
		}
		idents, err = a.store.ListIdentitiesPageForAttention(r.Context(), tenantID, line, time.Now().UTC(), a.ownerAttestationCadence(), after, limit+1)
	} else if agent := strings.TrimSpace(r.URL.Query().Get("agent")); agent != "" {
		if query != "" || kind != "" {
			a.writeError(w, errStatus(http.StatusBadRequest, "agent cannot be combined with q or kind"))
			return
		}
		if !applicationSectionAllowed(r.Context(), tenantID, authz.AgentsRead) {
			a.writeError(w, errStatus(http.StatusForbidden, "listing identities by agent requires "+string(authz.AgentsRead)))
			return
		}
		idents, err = a.store.ListIdentitiesPageForAgent(r.Context(), tenantID, agent, after, limit+1)
	} else {
		places := store.IdentityPlaceSearch{
			Destinations: applicationSectionAllowed(r.Context(), tenantID, authz.ConnectorsRead),
			Agents:       applicationSectionAllowed(r.Context(), tenantID, authz.ConnectorsRead) && applicationSectionAllowed(r.Context(), tenantID, authz.AgentsRead),
		}
		idents, err = a.store.SearchIdentitiesPage(r.Context(), tenantID, after, limit+1, query, kind, places)
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	hasMore := len(idents) > limit
	if hasMore {
		idents = idents[:limit]
	}
	items := make([]identityResponse, 0, len(idents))
	ids := make([]string, 0, len(idents))
	for _, it := range idents {
		ids = append(ids, it.ID)
	}
	pending, err := a.store.PendingIdentityTerminalTargets(r.Context(), tenantID, ids)
	if err != nil {
		a.writeError(w, err)
		return
	}
	evidence, err := a.identityInventoryEvidence(r.Context(), tenantID, ids)
	if err != nil {
		a.writeError(w, err)
		return
	}
	open, err := a.store.IdentityOpenDeliveries(r.Context(), tenantID, undelivered(ids, evidence))
	if err != nil {
		a.writeError(w, err)
		return
	}
	var places map[string]store.IdentityInstallPlace
	// The place is named for the agent that installs there.
	namesAgents := applicationSectionAllowed(r.Context(), tenantID, authz.AgentsRead)
	if applicationSectionAllowed(r.Context(), tenantID, authz.ConnectorsRead) {
		if places, err = a.store.IdentityInstallPlaces(r.Context(), tenantID, ids); err != nil {
			a.writeError(w, err)
			return
		}
	}
	var issuingIDs []string
	for _, it := range idents {
		if it.NeedsIssuanceEvidence() {
			issuingIDs = append(issuingIDs, it.ID)
		}
	}
	states, err := a.store.IdentityIssuanceStates(r.Context(), tenantID, issuingIDs)
	if err != nil {
		a.writeError(w, err)
		return
	}
	checks, err := a.installationChecks(r.Context(), tenantID, ids)
	if err != nil {
		a.writeError(w, err)
		return
	}
	replacedBy, err := a.store.ReplacingIdentities(r.Context(), tenantID, ids)
	if err != nil {
		a.writeError(w, err)
		return
	}
	refused, err := a.installRefusals(r.Context(), tenantID, ids)
	if err != nil {
		a.writeError(w, err)
		return
	}
	for _, it := range idents {
		response := toIdentityResponse(it)
		if it.NeedsIssuanceEvidence() && checks[it.ID] != nil {
			response.Status = it.Status
		} else if it.NeedsIssuanceEvidence() {
			response.Status = states[it.ID].Status
			response.IssuanceFailureCode = states[it.ID].FailureCode
			response.IssuanceFailureDetail = states[it.ID].FailureDetail
		}
		response.TerminalTargetState = pending[it.ID]
		response.TerminalPending = response.TerminalTargetState != ""
		response.InstallationCheck = checks[it.ID]
		response.InstallRefusal = refused[it.ID]
		if refused[it.ID] != nil {
			open[it.ID] = store.DeliveryFailed
		}
		e, found := evidence[it.ID]
		response.InventoryState = inventoryState(response.Status, e, found, open[it.ID])
		response.ReplacedByIdentityID = replacedBy[it.ID]
		if place, ok := places[it.ID]; ok {
			if !namesAgents {
				place.Server = ""
			}
			installed := identityInstallPlaceResponse(place)
			response.InstalledOn = &installed
		}
		items = append(items, response)
	}
	next := ""
	if hasMore {
		next = encodeCursor(idents[len(idents)-1].ID)
	}
	response := identityListResponse{Items: items, NextCursor: next}
	if includeSummary == "true" {
		counts, err := a.store.IdentityStatusCounts(r.Context(), tenantID)
		if err != nil {
			a.writeError(w, err)
			return
		}
		summary := &identityStatusSummaryResponse{ByStatus: counts}
		for _, count := range counts {
			summary.Total += count
		}
		response.Summary = summary
	}
	a.writeJSON(w, http.StatusOK, response)
}

//trstctl:mutation
func (a *API) transitionIdentity(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	var req transitionRequest
	// Strict: a misspelled field (csr_pem for subject_csr_pem) is refused here,
	// before the Idempotency-Key is recorded, instead of being ignored.
	if err := decodeJSONWithLimitOptions(r, &req, defaultRESTJSONBodyLimit, true); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	if req.SelectedCertificateID != "" {
		if err := a.checkReviewedAccount(r); err != nil {
			a.writeError(w, err)
			return
		}
		tenantID, ok := a.tenant(r)
		if !ok {
			a.writeProblem(w, problemUnauthorized())
			return
		}
		if err := selectedRenewalReadPermissions(r.Context(), tenantID); err != nil {
			a.writeError(w, err)
			return
		}
	}
	if err := canonicalizeTransitionRequest(&req); err != nil {
		a.writeError(w, err)
		return
	}
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	binding, err := identityTransitionRequestBinding(principal.Subject, id, req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	// It writes events and outbox rows, which a delivery acts on after this result is
	// recorded.
	r = r.WithContext(store.LeaveFlushToCompletion(r.Context()))
	a.mutateDurableBound(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		return a.executeIdentityTransition(ctx, tenantID, principal, id, req, idempotencyKey)
	})
}

func identityTransitionAttemptDigests(idempotencyKey, csrPEM string) (idempotencyKeyDigest, subjectCSRDigest string) {
	idempotencyKeyDigest = crypto.SHA256Hex([]byte(idempotencyKey))
	if csrPEM != "" {
		subjectCSRDigest = crypto.SHA256Hex([]byte(csrPEM))
	}
	return idempotencyKeyDigest, subjectCSRDigest
}

func identityTransitionApprovalEvidence(idempotencyKeyDigest, subjectCSRDigest, profile string, issuance *store.OperationApprovalIssuanceBinding) ([]string, error) {
	// The approval is one attempt, not a standing permission for every later
	// identical-looking transition. A retry with the same raw AN-5 key maps to the
	// same immutable request; a fresh key has different evidence. Only non-secret
	// digests and the public profile label are durable.
	evidenceRefs := []string{"idempotency-key-sha256:" + idempotencyKeyDigest}
	if issuance != nil {
		bound, err := issuance.EvidenceRefs()
		if err != nil {
			return nil, err
		}
		evidenceRefs = append(evidenceRefs, bound...)
	} else if profile != "" {
		evidenceRefs = append(evidenceRefs, "profile:"+profile)
	}
	if subjectCSRDigest != "" {
		evidenceRefs = append(evidenceRefs, "csr-sha256:"+subjectCSRDigest)
	}
	return evidenceRefs, nil
}

func selectedRenewalRequestEvidence(req transitionRequest) string {
	if req.SelectedCertificateID == "" || req.ExpectedVersion == nil || req.PreviewFingerprint == "" {
		return ""
	}
	return "selected-renewal-request:" + crypto.SHA256Hex([]byte(fmt.Sprintf("%s/%d/%s", req.SelectedCertificateID, *req.ExpectedVersion, req.PreviewFingerprint)))
}

// replayConsumedIdentityTransition closes the receiver-commit/HTTP-result crash
// gap. It finds only an already-consumed approval whose immutable requester/body/
// evidence matches this exact attempt, then asks the orchestrator to validate the
// deterministic consumed event ID. It never turns pending or generic consumed
// authority into a fresh lifecycle mutation.
func (a *API) replayConsumedIdentityTransition(
	ctx context.Context,
	tenantID, identityID, requester string,
	to orchestrator.State,
	reason, idempotencyKey, csrPEM string,
	idempotencyKeyDigest, subjectCSRDigest string, req transitionRequest,
) (bool, error) {
	if a.orch == nil {
		return false, nil
	}
	action, privileged, ok := privilegedActionFor(to)
	if !ok || !privileged {
		return false, nil
	}
	request, found, err := a.store.ConsumedOperationApprovalForAttempt(ctx, tenantID, store.OperationApprovalAttempt{
		ResourceKind: "identity", ResourceID: identityID,
		Action: string(action), Requester: requester, ToState: string(to),
		Reason: reason, IdempotencyKeyDigest: idempotencyKeyDigest,
		SubjectCSRDigest: subjectCSRDigest,
	})
	if err != nil || !found {
		return false, err
	}
	matched := false
	for _, ref := range request.EvidenceRefs {
		if strings.HasPrefix(ref, "selected-renewal-request:") {
			if matched || ref != selectedRenewalRequestEvidence(req) {
				return false, store.ErrApprovalDrifted
			}
			matched = true
		}
	}
	if (req.SelectedCertificateID != "") != matched {
		return false, store.ErrApprovalDrifted
	}
	approval, err := store.OperationApprovalUseFromRequest(request)
	if err != nil {
		return false, err
	}
	if err := a.orch.TransitionWithSubjectCSRAndApproval(ctx, tenantID, identityID, to,
		reason, idempotencyKey, csrPEM, approval); err != nil {
		return false, err
	}
	return true, nil
}

func identityTransitionRequestBinding(principal, identityID string, request transitionRequest) (string, error) {
	raw, err := json.Marshal(struct {
		Domain     string            `json:"domain"`
		Principal  string            `json:"principal"`
		IdentityID string            `json:"identity_id"`
		Request    transitionRequest `json:"request"`
	}{Domain: "trstctl.api.identity-transition.v2", Principal: principal, IdentityID: identityID, Request: request})
	if err != nil {
		return "", err
	}
	return crypto.SHA256Hex(raw), nil
}

func (a *API) identityABACResourceAttrs(ctx context.Context, tenantID, id string) (map[string]string, error) {
	it, err := a.store.GetIdentity(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	return identityABACResource(it), nil
}

// identityABACResource builds the ABAC resource map for a stored identity.
func identityABACResource(it store.Identity) map[string]string {
	out := map[string]string{}
	if len(it.Attributes) > 0 {
		var attrs map[string]any
		if err := json.Unmarshal(it.Attributes, &attrs); err == nil {
			flattenABACResource("", attrs, out)
		}
	}
	// Row-derived keys are written last so a caller-supplied identity
	// attribute can never shadow them in a deny rule (C0090).
	out["identity.id"] = it.ID
	out["identity.kind"] = string(it.Kind)
	out["identity.name"] = it.Name
	out["identity.status"] = it.Status
	out["owner_id"] = it.OwnerID
	return out
}

func flattenABACResource(prefix string, attrs map[string]any, out map[string]string) {
	for k, v := range attrs {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		switch x := v.(type) {
		case map[string]any:
			flattenABACResource(key, x, out)
		case string:
			out[key] = x
		case bool, float64, json.Number:
			out[key] = fmt.Sprint(x)
		}
	}
}

// lowerFirst continues a sentence with a text that starts one.
func lowerFirst(text string) string {
	if text == "" {
		return text
	}
	return strings.ToLower(text[:1]) + text[1:]
}
