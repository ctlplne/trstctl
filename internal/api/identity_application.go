// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/usage"
)

// A244: one certificate's application view. Everything that decides what
// happens to it, read in one place: its owner and application, the profile
// and the exact issuer, where it is delivered and whether anything saw it
// served (and from which vantage), its approvals and what superseded them, the
// next automated action and any failed prerequisite, its alerts, the actions
// that apply (recover, revoke, retire), and the settings a new certificate can
// reuse. It is a read: every action names the route that performs it.

// Inventory states (A244).
const (
	inventoryRequested      = "requested"
	inventoryIssued         = "issued"
	inventoryDelivering     = store.DeliveryPending
	inventoryDeliveryFailed = store.DeliveryFailed
	inventoryDelivered      = "delivered"
	inventoryVerifyFailed   = "verify_failed"
	inventoryServed         = "served"
	inventoryRevoked        = "revoked"
	inventoryRetired        = "retired"
)

func inventoryStates() []string {
	return []string{inventoryRequested, store.IdentityIssuing, store.IdentityIssuanceFailed, store.IdentityIssuanceUnconfirmed, inventoryIssued, inventoryDelivering, inventoryDeliveryFailed, inventoryDelivered, inventoryVerifyFailed, inventoryServed, inventoryRevoked, inventoryRetired, "handed_over"}
}

// inventoryState is what the inventory says an identity's certificate is:
// requested; issued (its active certificate has not been delivered);
// delivering (a delivery waits for its receipt); delivery_failed (the last attempt to deliver it failed); delivered (a target
// took the active certificate); served (it was seen served — read back by the
// delivering connector, or observed by an endpoint verification); revoked;
// retired.
func inventoryState(status string, e store.InventoryEvidence, found bool, openDelivery string) string {
	switch status {
	case store.IdentityIssuing, store.IdentityIssuanceFailed, store.IdentityIssuanceUnconfirmed:
		return status
	case "revoked":
		return inventoryRevoked
	case "retired":
		return inventoryRetired
	case "handed_over":
		return status
	}
	switch {
	case found && e.VerificationFailed():
		return inventoryVerifyFailed
	case status == "requested":
		return inventoryRequested
	case !found || !e.Active:
		if openDelivery != "" {
			return openDelivery
		}
		return inventoryIssued
	case e.ConnectorVerified() || e.ObservedVantage != "":
		return inventoryServed
	default:
		return inventoryDelivered
	}
}

// undelivered is the ids whose active certificate no completed delivery covers,
// the only ones a failed attempt says anything new about.
func undelivered(ids []string, evidence map[string]store.InventoryEvidence) []string {
	var out []string
	for _, id := range ids {
		if e, found := evidence[id]; !found || !e.Active {
			out = append(out, id)
		}
	}
	return out
}

type applicationOwner struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Application string `json:"application,omitempty"`
	Service     string `json:"service,omitempty"`
	Environment string `json:"environment,omitempty"`
}

type applicationIssuer struct {
	// Source is platform, private or external; ID and Name name the
	// authority the identity is bound to.
	Source string `json:"source"`
	ID     string `json:"id,omitempty"`
	Name   string `json:"name,omitempty"`
	// CertificateIssuer is the exact issuer name of the active certificate.
	CertificateIssuer string `json:"certificate_issuer,omitempty"`
}

// applicationEnrollment is how the identity's certificates were enrolled
// (A244-L4): the path that issued its first certificate and the one that
// issued the active certificate, as each issuing front end named it (api,
// agent, acme, est, scep, cmp, broker, attested, ephemeral). Empty is
// unrecorded: issued before paths were kept.
type applicationEnrollment struct {
	FirstMethod        string `json:"first_method,omitempty"`
	FirstCertificateID string `json:"first_certificate_id,omitempty"`
	CurrentMethod      string `json:"current_method,omitempty"`
}

type applicationProfile struct {
	Name             string `json:"name"`
	Version          int    `json:"version"`
	SpecDigest       string `json:"spec_digest"`
	RequiresApproval bool   `json:"requires_approval"`
	// EnrollmentMethods are the enrollment protocols the profile permits;
	// empty permits any.
	EnrollmentMethods []string `json:"enrollment_methods"`
}

// applicationPlanStep is one step of the value-free review plan: what the
// next issuance or renewal does, and exactly what each step acts on.
type applicationPlanStep struct {
	// Action is approve, issue, deploy or verify.
	Action string `json:"action"`
	// Subject is the profile (approve), the issuer (issue), the destination
	// (deploy) or the vantage that saw the destination last (verify); empty
	// for verify when nothing has observed the destination yet.
	Subject string `json:"subject"`
	// Preview is what the effect-free transition preview says about the step
	// (A244-L2): the plan was derived from the bound configuration alone, so
	// it said nothing of a refusal execution would meet.
	Preview applicationStepPreview `json:"preview"`
}

// applicationStepPreview is the effect-free transition preview's result for
// one review plan step. Reading it writes nothing, enqueues nothing and
// contacts no signer or external system.
type applicationStepPreview struct {
	// State is previewed (the step's transition starts at the identity's
	// state, and the transition preview ran it now), accepted (the identity
	// is in the step's transition: its effect is queued or done) or later
	// (the step runs after an earlier one; its transition is read from the
	// lifecycle registry and previewed once the identity reaches it).
	State string `json:"state"`
	// From, To and EventType are the lifecycle transition the step runs in;
	// empty for verify, a reading rather than a transition.
	From      string `json:"from,omitempty"`
	To        string `json:"to,omitempty"`
	EventType string `json:"event_type,omitempty"`
	// Ready is false when execution would refuse the step now: Refusals say
	// why, or WaitsOn names the earlier step whose refusal stops it.
	Ready    bool     `json:"ready"`
	WaitsOn  string   `json:"waits_on,omitempty"`
	Refusals []string `json:"refusals"`
	// Warnings are the preview's other warnings for the step.
	Warnings []string `json:"warnings"`
	// Policy is what execution checks again before the step acts.
	Policy []string `json:"policy"`
	// Readback is how to confirm the step acted.
	Readback []string `json:"readback"`
}

type applicationCertificate struct {
	ID          string     `json:"id"`
	Fingerprint string     `json:"fingerprint"`
	Serial      string     `json:"serial"`
	Status      string     `json:"status"`
	NotAfter    *time.Time `json:"not_after,omitempty"`
	// Placement says whether this certificate is the one the server presents or
	// waits to replace the one it presents; WaitingReason says why it waits.
	Placement     string `json:"placement,omitempty"`
	WaitingReason string `json:"waiting_reason,omitempty"`
}

// The placements of an identity's newest certificate.
const (
	placementOnServer = "on_server"
	placementWaiting  = "waiting"
)

// placeCertificate says which certificate the server presents. A newer
// certificate that was issued but not installed is active in the inventory and
// waits, and the answer must not let a reader take it for the one in use.
func (v *identityApplicationView) placeCertificate(deliveryFailed bool) {
	if v.Certificate == nil || v.Served == nil {
		return
	}
	if v.Served.MatchesCurrent {
		v.Certificate.Placement = placementOnServer
		return
	}
	v.Certificate.Placement = placementWaiting
	v.Certificate.WaitingReason = "The server still presents the certificate with fingerprint " + v.Served.Fingerprint + ". This one is issued but not installed yet."
	if deliveryFailed {
		v.Certificate.WaitingReason = "The server still presents the certificate with fingerprint " + v.Served.Fingerprint +
			". The last attempt to install this one failed; the delivery receipt says why, and the install retries on its own."
	}
}

type applicationDestination struct {
	TargetID  string `json:"target_id"`
	Name      string `json:"name"`
	Connector string `json:"connector"`
	Revision  string `json:"revision"`
	Enabled   bool   `json:"enabled"`
	// VerifyAddress is the endpoint the destination serves, as its target
	// names it (verify_address). The scheduler verifies it every interval,
	// first against the certificate delivered there (A244-L1). Empty, nothing
	// observes the destination: its inventory stays delivered until the
	// target names one or something else sees the certificate served.
	VerifyAddress string `json:"verify_address,omitempty"`
	// LastDelivery is the latest completed delivery to it.
	LastDeliveryStatus      string     `json:"last_delivery_status,omitempty"`
	LastDeliveryFingerprint string     `json:"last_delivery_fingerprint,omitempty"`
	LastDeliveryAt          *time.Time `json:"last_delivery_at,omitempty"`
}

type applicationServed struct {
	Fingerprint string `json:"fingerprint"`
	// Vantage is connector (the delivering connector read it back), local (the
	// serving host's agent) or relay (a network agent, as a client sees it).
	Vantage        string     `json:"vantage"`
	At             *time.Time `json:"at,omitempty"`
	MatchesCurrent bool       `json:"matches_current"`
}

type applicationApproval struct {
	ID        string    `json:"id"`
	Status    string    `json:"status"`
	Action    string    `json:"action"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// Changed names what moved since the approval was asked for: profile,
	// destination, issuer or identity (what the identity itself puts into
	// the certificate, A245-L5); empty when none did.
	Changed []string `json:"changed"`
}

type applicationRenewal struct {
	Due             bool       `json:"due"`
	NotAfter        *time.Time `json:"not_after,omitempty"`
	Source          string     `json:"source,omitempty"`
	NextAction      string     `json:"next_action"`
	LatestRunStatus string     `json:"latest_run_status,omitempty"`
	// Blockers are the failed prerequisites of the next automated action.
	Blockers []string `json:"blockers"`
}

type applicationAlert struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind,omitempty"`
	Destination string    `json:"destination"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
}

type applicationAction struct {
	Action    string `json:"action"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	Method    string `json:"method"`
	Path      string `json:"path"`
}

type applicationDefaults struct {
	OwnerID      string `json:"owner_id,omitempty"`
	ProfileName  string `json:"profile_name,omitempty"`
	IssuerSource string `json:"issuer_source,omitempty"`
	IssuerID     string `json:"issuer_id,omitempty"`
	Connector    string `json:"connector,omitempty"`
}

type identityApplicationView struct {
	HostPool            *applicationHostPool          `json:"host_pool,omitempty"`
	CanReviewBackends   bool                          `json:"can_review_backends,omitempty"`
	CanExportCBOM       bool                          `json:"can_export_cbom,omitempty"`
	BackendVerification *cbom.ApplicationVerification `json:"backend_verification,omitempty"`
	Identity            identityResponse              `json:"identity"`
	InventoryState      string                        `json:"inventory_state"`
	Owner               *applicationOwner             `json:"owner,omitempty"`
	Issuer              applicationIssuer             `json:"issuer"`
	Profile             *applicationProfile           `json:"profile,omitempty"`
	Certificate         *applicationCertificate       `json:"certificate,omitempty"`
	Enrollment          *applicationEnrollment        `json:"enrollment,omitempty"`
	Destination         *applicationDestination       `json:"destination,omitempty"`
	Served              *applicationServed            `json:"served,omitempty"`
	Approvals           []applicationApproval         `json:"approvals"`
	// ApprovalsNextCursor continues the approvals past the newest ten
	// (GET .../application/approvals?cursor=, A244-L3); empty when none are
	// older.
	ApprovalsNextCursor string             `json:"approvals_next_cursor,omitempty"`
	Renewal             applicationRenewal `json:"renewal"`
	Alerts              []applicationAlert `json:"alerts"`
	// AlertsNextCursor continues the identity's alerts from where this read
	// stopped (GET .../application/alerts?cursor=, A244-L3): after the
	// newest ten, or where a bounded scan of the tenant's notifications
	// ended; empty when it reached the oldest.
	AlertsNextCursor string                `json:"alerts_next_cursor,omitempty"`
	Actions          []applicationAction   `json:"actions"`
	Defaults         applicationDefaults   `json:"defaults"`
	ReviewPlan       []applicationPlanStep `json:"review_plan"`
}

type identityApplicationAttributes struct {
	Profile    string `json:"profile_name"`
	Target     string `json:"deployment_target_id"`
	Source     string `json:"issuing_authority_source"`
	IssuerID   string `json:"issuing_authority_id"`
	IssuerName string `json:"issuing_authority_name"`
}

func (a *API) getIdentityApplicationView(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	view, err := a.identityApplicationView(r, tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	view.HostPool, err = a.applicationHostPool(r, tenantID, view.Identity)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, view)
}

// applicationSectionAllowed (C0328) says whether the caller holds the
// permission of the dedicated route a view section repeats, so a caller with
// identities:read alone does not read owner, profile, destination, approval,
// renewal or notification data. It fails closed when the context carries no
// principal.
func applicationSectionAllowed(ctx context.Context, tenantID string, perm authz.Permission) bool {
	p, ok := ctx.Value(principalCtxKey).(authz.Principal)
	return ok && p.Can(perm, authz.Scope{TenantID: tenantID})
}

// An application repeats records from separate domains. A reviewer of
// privileged sessions, secrets or keys cannot read certificate decisions
// on the strength of the general approval queue permission.
func (a *API) applicationHistoryAccess(r *http.Request, tenantID string, perm authz.Permission) error {
	p, ok := a.principalFor(r)
	scope := authz.Scope{TenantID: tenantID}
	if !ok || !p.Can(perm, scope) {
		return errStatus(http.StatusForbidden, "reading this application history requires "+string(perm))
	}
	return a.checkABAC(r.Context(), r, p, perm, scope)
}

// identityApplicationView is the whole view: its core, then the newest
// approvals and alerts, the renewal, the actions and the review plan.
func (a *API) identityApplicationView(r *http.Request, tenantID, id string) (identityApplicationView, error) {
	ctx := r.Context()
	view, identity, err := a.identityApplicationCore(ctx, tenantID, id)
	if err != nil {
		return identityApplicationView{}, err
	}
	view.Approvals = []applicationApproval{}
	if a.applicationHistoryAccess(r, tenantID, authz.CertsIssue) == nil {
		view.Approvals, view.ApprovalsNextCursor, err = a.applicationApprovals(ctx, tenantID, view, identity, nil)
		if err != nil {
			return identityApplicationView{}, err
		}
	}
	return a.identityApplicationRest(r, tenantID, view, identity)
}

// identityApplicationCore is what the view and its approvals page share:
// the identity, owner, issuer, profile, certificate, enrollment,
// destination and what was seen.
func (a *API) identityApplicationCore(ctx context.Context, tenantID, id string) (identityApplicationView, store.Identity, error) {
	identity, err := a.store.GetIdentity(ctx, tenantID, id)
	if err != nil {
		return identityApplicationView{}, store.Identity{}, err
	}
	var attrs identityApplicationAttributes
	if len(identity.Attributes) > 0 {
		_ = json.Unmarshal(identity.Attributes, &attrs)
	}
	observed, err := a.observedIdentity(ctx, tenantID, identity)
	if err != nil {
		return identityApplicationView{}, store.Identity{}, err
	}
	view := identityApplicationView{
		Identity: observed, Approvals: []applicationApproval{}, Alerts: []applicationAlert{},
		Actions: []applicationAction{}, Renewal: applicationRenewal{Blockers: []string{}}, ReviewPlan: []applicationPlanStep{},
		Issuer: applicationIssuer{Source: attrs.Source, ID: attrs.IssuerID, Name: attrs.IssuerName},
		Defaults: applicationDefaults{OwnerID: identity.OwnerID, ProfileName: attrs.Profile,
			IssuerSource: attrs.Source, IssuerID: attrs.IssuerID},
	}
	if view.Issuer.Source == "" {
		view.Issuer.Source, view.Issuer.ID = store.PlatformIssuerSource, store.PlatformIssuerID
	}
	if identity.OwnerID != "" && applicationSectionAllowed(ctx, tenantID, authz.OwnersRead) {
		if owner, err := a.store.GetOwner(ctx, tenantID, identity.OwnerID); err == nil {
			view.Owner = &applicationOwner{ID: owner.ID, Name: owner.Name, Kind: string(owner.Kind),
				Application: owner.ApplicationID, Service: owner.Service, Environment: owner.Environment}
		} else if !store.IsNotFound(err) {
			return identityApplicationView{}, store.Identity{}, err
		}
	}
	profileName := attrs.Profile
	// A rule that protects one of the names asks for a second person, whichever rule is chosen.
	protected := false
	if a.orch != nil {
		// The profile the next issuance applies, resolved as issuance resolves
		// it: the identity's own, the one retained from its first issuance,
		// else the served default. An issuance approval binds that profile, so
		// it is what "changed" compares with; reading the identity's attribute
		// alone said every approval under the served default had a changed
		// profile (found with A245-L5).
		requirement, err := a.issuanceProfileRequirement(ctx, tenantID, id, a.gate.Profile, "", "")
		var notActive *orchestrator.ProfileNotActiveError
		switch {
		case err == nil:
			profileName, protected = requirement.ProfileName, requirement.ProtectedBy != ""
		case errors.As(err, &notActive), errors.Is(err, errRuleNotChosen):
			profileName = ""
		default:
			return identityApplicationView{}, store.Identity{}, err
		}
	}
	if profileName != "" && applicationSectionAllowed(ctx, tenantID, authz.ProfilesRead) {
		if rec, err := a.store.GetActiveProfile(ctx, tenantID, profileName); err == nil {
			var spec struct {
				RequiresApproval bool     `json:"requires_approval"`
				AllowedProtocols []string `json:"allowed_protocols"`
			}
			_ = json.Unmarshal(rec.Spec, &spec)
			view.Profile = &applicationProfile{Name: profileName, Version: rec.Version,
				SpecDigest: store.ProfileSpecDigest(rec.Spec), RequiresApproval: spec.RequiresApproval || protected,
				EnrollmentMethods: append([]string{}, spec.AllowedProtocols...)}
		} else if !store.IsNotFound(err) {
			return identityApplicationView{}, store.Identity{}, err
		}
	}
	c, hasActive, err := a.store.LatestActiveIdentityCertificate(ctx, tenantID, id)
	if err != nil {
		return identityApplicationView{}, store.Identity{}, err
	}
	if hasActive {
		view.Certificate = &applicationCertificate{ID: c.ID, Fingerprint: c.Fingerprint, Serial: store.DisplaySerial(c.Serial), Status: c.Status, NotAfter: c.NotAfter}
		view.Issuer.CertificateIssuer = c.Issuer
		view.Enrollment = &applicationEnrollment{CurrentMethod: c.EnrollmentProtocol}
	}
	// A244-L4: the method that first enrolled the identity's certificate, which
	// the profile's permitted protocols can't tell.
	if firstID, firstMethod, err := a.store.IdentityFirstEnrollment(ctx, tenantID, id); err != nil {
		return identityApplicationView{}, store.Identity{}, err
	} else if firstID != "" {
		if view.Enrollment == nil {
			view.Enrollment = &applicationEnrollment{}
		}
		view.Enrollment.FirstMethod, view.Enrollment.FirstCertificateID = firstMethod, firstID
	}
	if attrs.Target != "" && applicationSectionAllowed(ctx, tenantID, authz.ConnectorsRead) {
		if target, err := a.store.GetDeploymentTarget(ctx, tenantID, attrs.Target); err == nil {
			view.Destination = &applicationDestination{TargetID: target.ID, Name: target.Name, Connector: target.Type,
				Revision: target.RevisionID, Enabled: target.Enabled, VerifyAddress: targetVerifyAddress(target.Config)}
			view.Defaults.Connector = target.Type
		} else if !store.IsNotFound(err) {
			return identityApplicationView{}, store.Identity{}, err
		}
	}
	view.CanReviewBackends = (identity.Kind == store.KindX509Certificate || string(identity.Kind) == "x509") &&
		applicationSectionAllowed(ctx, tenantID, authz.ConnectorsRead) && applicationSectionAllowed(ctx, tenantID, authz.CertsRead) &&
		applicationSectionAllowed(ctx, tenantID, authz.ConnectorsWrite) && applicationSectionAllowed(ctx, tenantID, authz.IdentitiesWrite)
	view.CanExportCBOM = (identity.Kind == store.KindX509Certificate || string(identity.Kind) == "x509") &&
		a.pqcCampaignSigner != nil && applicationSectionAllowed(ctx, tenantID, authz.RiskRead) &&
		applicationSectionAllowed(ctx, tenantID, authz.ConnectorsRead) && applicationSectionAllowed(ctx, tenantID, authz.CertsRead)
	evidence, err := a.store.IdentityInventoryEvidence(ctx, tenantID, []string{id})
	if err != nil {
		return identityApplicationView{}, store.Identity{}, err
	}
	e, found := evidence[id]
	view.BackendVerification, err = a.applicationVerification(ctx, tenantID, id, attrs.Target, c, hasActive, e)
	if err != nil {
		return identityApplicationView{}, store.Identity{}, err
	}
	// A requester-installed certificate has no connector receipt. Its
	// answered installation check is display evidence for the inventory
	// state only; backend verification above keeps using receipts.
	shown, shownFound := e, found
	if !found {
		installed, err := a.store.InstallationInventoryEvidence(ctx, tenantID, []string{id})
		if err != nil {
			return identityApplicationView{}, store.Identity{}, err
		}
		shown, shownFound = installed[id]
	}
	open, err := a.store.IdentityOpenDeliveries(ctx, tenantID, undelivered([]string{id}, evidence))
	if err != nil {
		return identityApplicationView{}, store.Identity{}, err
	}
	refused, err := a.installRefusals(ctx, tenantID, []string{id})
	if err != nil {
		return identityApplicationView{}, store.Identity{}, err
	}
	view.Identity.InstallRefusal = refused[id]
	if refused[id] != nil {
		open[id] = store.DeliveryFailed
	}
	view.InventoryState = inventoryState(view.Identity.Status, shown, shownFound, open[id])
	view.Identity.InventoryState = view.InventoryState
	if !found && shownFound && !shown.VerificationFailed() && shown.ObservedVantage != "" {
		current := view.Certificate != nil && strings.EqualFold(view.Certificate.Fingerprint, shown.Fingerprint)
		view.Served = &applicationServed{Fingerprint: shown.Fingerprint, Vantage: shown.ObservedVantage, At: shown.ObservedAt, MatchesCurrent: current}
	}
	if found {
		if view.Destination != nil {
			at := e.DeliveredAt
			view.Destination.LastDeliveryStatus, view.Destination.LastDeliveryFingerprint, view.Destination.LastDeliveryAt = e.DeliveryStatus(), e.Fingerprint, &at
		}
		current := view.Certificate != nil && view.Certificate.Fingerprint == e.Fingerprint
		switch {
		case e.VerificationFailed():
			// Earlier successes remain in receipt history only.
		case e.ObservedVantage != "":
			view.Served = &applicationServed{Fingerprint: e.Fingerprint, Vantage: e.ObservedVantage, At: e.ObservedAt, MatchesCurrent: current}
		case e.ConnectorVerified():
			at := e.DeliveredAt
			view.Served = &applicationServed{Fingerprint: e.Fingerprint, Vantage: "connector", At: &at, MatchesCurrent: current}
		}
	}
	// A rollback can leave the active inventory leaf off the server. It
	// was already installed, so a mismatch alone cannot show it is waiting.
	if found && view.Certificate != nil && view.Served != nil && !view.Served.MatchesCurrent {
		installed, err := a.store.IdentityCertificatePreviouslyServed(ctx, tenantID, id, view.Certificate.Fingerprint)
		if err != nil {
			return identityApplicationView{}, store.Identity{}, err
		}
		if installed {
			return view, identity, nil
		}
	}
	view.placeCertificate(open[id] == store.DeliveryFailed)
	return view, identity, nil
}

// applicationListPage is how many approvals or alerts one read returns.
const applicationListPage = 10

// identityAlertScanBatch and identityAlertScanBudget bound one read of an
// identity's alerts (AN-7): the tenant's notifications are read newest first
// in batches, at most the budget per call, and the cursor says where the
// scan stopped, so no alert is out of reach however many notifications
// arrive after it (A244-L3).
const (
	identityAlertScanBatch  = 500
	identityAlertScanBudget = 5000
)

// applicationApprovals is a newest-first page of the identity's approval
// requests after cursor, each naming what changed since it was asked, and
// the cursor that continues it (empty when none are older).
func (a *API) applicationApprovals(ctx context.Context, tenantID string, view identityApplicationView, identity store.Identity, after *store.IdentityApprovalCursor) ([]applicationApproval, string, error) {
	if !applicationSectionAllowed(ctx, tenantID, authz.CertsIssue) {
		return []applicationApproval{}, "", nil // C0328: certificate approval records
	}
	requests, err := a.store.IdentityApprovalsPage(ctx, tenantID, identity.ID, after, applicationListPage+1)
	if err != nil {
		return nil, "", err
	}
	identityDigest, err := store.IdentityIssuanceDigest(identity)
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(requests) > applicationListPage {
		requests = requests[:applicationListPage]
		last := requests[len(requests)-1]
		next = encodeApprovalCursor(store.IdentityApprovalCursor{CreatedAt: last.CreatedAt, ID: last.ID})
	}
	out := []applicationApproval{}
	for _, request := range requests {
		out = append(out, applicationApproval{ID: request.ID, Status: request.Status, Action: request.Action,
			CreatedAt: request.CreatedAt, ExpiresAt: request.ExpiresAt, Changed: approvalChanges(request, view, identityDigest)})
	}
	return out, next, nil
}

func encodeApprovalCursor(c store.IdentityApprovalCursor) string {
	return base64.RawURLEncoding.EncodeToString([]byte(c.CreatedAt.UTC().Format(time.RFC3339Nano) + "|" + c.ID))
}

func decodeApprovalCursor(raw string) (*store.IdentityApprovalCursor, error) {
	if raw == "" {
		return nil, nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, errStatus(http.StatusBadRequest, "invalid approvals cursor")
	}
	at, id, ok := strings.Cut(string(decoded), "|")
	created, perr := time.Parse(time.RFC3339Nano, at)
	if _, uerr := googleuuid.Parse(id); !ok || perr != nil || uerr != nil {
		return nil, errStatus(http.StatusBadRequest, "invalid approvals cursor")
	}
	return &store.IdentityApprovalCursor{CreatedAt: created, ID: id}, nil
}

// identityAlertsPage is a newest-first page of the identity's alerts from
// before (a notification id; 0 is the newest), and the cursor that continues
// it: after the page's last alert, or where the bounded scan stopped; empty
// when the scan reached the tenant's oldest notification.
func (a *API) identityAlertsPage(ctx context.Context, tenantID, id string, before int64) ([]applicationAlert, string, error) {
	out := []applicationAlert{}
	cursor := before
	for scanned := 0; scanned < identityAlertScanBudget; {
		rows, err := a.store.ListNotificationOutboxPageWithOrder(ctx, tenantID, cursor, identityAlertScanBatch, "", true)
		if err != nil {
			return nil, "", err
		}
		for _, row := range rows {
			cursor = row.ID
			scanned++
			n := toNotificationResponse(row)
			if n.IdentityID != id {
				continue
			}
			// This compact history has no separate site_closed flag. Show closure
			// before and after the worker cancels, preserving delivered history.
			if n.SiteClosed && n.DeliveredAt == nil {
				n.Status = "closed"
			}
			out = append(out, applicationAlert{ID: n.ID, Kind: n.Kind, Destination: n.Destination, Status: n.Status, CreatedAt: n.CreatedAt})
			if len(out) == applicationListPage {
				return out, encodeNotificationCursor(tenantID, cursor), nil
			}
		}
		if len(rows) < identityAlertScanBatch {
			return out, "", nil
		}
	}
	return out, encodeNotificationCursor(tenantID, cursor), nil
}

// identityApplicationRest completes the view: the renewal, the newest
// alerts, the actions and the review plan with its preview.
func (a *API) identityApplicationRest(r *http.Request, tenantID string, view identityApplicationView, identity store.Identity) (identityApplicationView, error) {
	ctx := r.Context()
	id := identity.ID
	if a.lifecycleAutomationPlan != nil && applicationSectionAllowed(ctx, tenantID, authz.LifecycleRead) {
		item, err := a.lifecycleAutomationPlan.LifecycleAutomationItem(ctx, tenantID, id, time.Now().UTC())
		if err != nil {
			return identityApplicationView{}, err
		}
		if item != nil {
			view.Renewal = applicationRenewal{Due: item.Due, NotAfter: item.NotAfter, Source: item.RenewalSource,
				LatestRunStatus: item.LatestRunStatus, Blockers: append([]string{}, item.Blockers...)}
		}
	}
	waits, err := a.renewalWaits(ctx, tenantID, []string{id}, time.Now().UTC())
	if err != nil {
		return identityApplicationView{}, err
	}
	view.Renewal.NextAction = applicationNextAction(view.Identity.Status, view.Renewal, view.Identity.InstallRefusal)
	for _, wait := range waits {
		view.Renewal.Blockers, view.Renewal.NextAction = append(view.Renewal.Blockers, wait.Detail), "blocked"
	}
	if view.Identity.InstallRefusal != nil {
		sayInstallRefused(&view.Renewal, view.Identity.InstallRefusal)
	}
	if a.applicationHistoryAccess(r, tenantID, authz.NotificationsRead) == nil {
		alerts, next, err := a.identityAlertsPage(ctx, tenantID, id, 0)
		if err != nil {
			return identityApplicationView{}, err
		}
		view.Alerts, view.AlertsNextCursor = alerts, next
	}
	view.Actions = applicationActions(identity)
	if view.Renewal.Source == "delivery_waiting" {
		sayDeliveryWaits(view.Actions)
	}
	view.ReviewPlan = applicationReviewPlan(identity.Status, view)
	if err := a.previewApplicationPlan(ctx, tenantID, identity.ID, identity.Status, view, view.ReviewPlan); err != nil {
		return identityApplicationView{}, err
	}
	return view, nil
}

// applicationStepTransition is the lifecycle transition a review plan step
// runs in for an identity in status: approve and issue in the next issuance
// or renewal, deploy in the delivery after it. Verify is a reading.
func applicationStepTransition(action, status string) (from, to string) {
	switch action {
	case "approve", "issue":
		switch status {
		case "requested", "issued":
			return "requested", "issued"
		case "renewal_failed":
			return "renewal_failed", "renewing"
		default:
			return "deployed", "renewing"
		}
	case "deploy":
		if status == "requested" || status == "issued" {
			return "issued", "deployed"
		}
		return "renewing", "deployed"
	}
	return "", ""
}

// previewApplicationPlan gives each review plan step the transition
// preview's result (A244-L2). The step whose transition starts at the
// identity's state is previewed exactly as POST
// /identities/{id}/transitions/preview would preview it; a step the
// identity is already in reads accepted; a later step reads its transition
// from the lifecycle registry and waits on any earlier refusal.
func (a *API) previewApplicationPlan(ctx context.Context, tenantID, id, status string, view identityApplicationView, plan []applicationPlanStep) error {
	previews := map[string]applicationTransitionPreview{}
	waitsOn := ""
	for i := range plan {
		step := &plan[i]
		from, to := applicationStepTransition(step.Action, status)
		p := applicationStepPreview{From: from, To: to, Ready: true,
			Refusals: []string{}, Warnings: []string{}, Policy: []string{}, Readback: []string{}}
		if from != "" {
			p.EventType, _ = orchestrator.EventTypeFor(orchestrator.State(from), orchestrator.State(to))
		}
		switch {
		case from == "":
			p.State = "later"
			p.Readback = applicationVerifyReadback(view)
		case from == status:
			p.State = "previewed"
			key := from + ">" + to
			previewed, ok := previews[key]
			if !ok {
				var err error
				if previewed, err = a.previewApplicationTransition(ctx, tenantID, id, to); err != nil {
					return err
				}
				previews[key] = previewed
			}
			p.Ready, p.Refusals, p.Warnings = previewed.Ready, previewed.Refusals, previewed.Warnings
			p.Policy, p.Readback = previewed.Policy, previewed.Readback
		case to == status:
			p.State = "accepted"
			destination, sideEffect := orchestrator.SideEffectFor(orchestrator.State(from), orchestrator.State(to))
			p.Readback = transitionReadback(id, to, p.EventType, sideEffect)
			if to == "issued" && view.Identity.Status != "issued" {
				p.Policy = append(p.Policy, "The issuance request was accepted. Its current status is "+view.Identity.Status+". Check the original request before deploying or retrying.")
			} else if sideEffect {
				p.Policy = append(p.Policy, "The identity is "+to+". Its "+destination+" operation is queued or complete.")
			}
		default:
			p.State = "later"
			destination, sideEffect := orchestrator.SideEffectFor(orchestrator.State(from), orchestrator.State(to))
			p.Policy = append(p.Policy, "Runs once the identity is "+from+"; it is previewed then.")
			if sideEffect {
				p.Policy = append(p.Policy, "Execution enqueues one "+destination+" intent with the state change; a bounded outbox worker performs it after the commit.")
			}
			p.Readback = transitionReadback(id, to, p.EventType, sideEffect)
		}
		if step.Action == "approve" {
			// The approval belongs to the issuance's transition; what it
			// checks and how to read it back are the approval's own.
			p.Policy = []string{"Profile " + step.Subject + " requires an approved request before the " + p.EventType + " transition runs."}
			p.Readback = []string{"This view's approvals list the request as approved, naming no change since it was asked."}
		}
		if p.State == "later" && waitsOn != "" {
			p.Ready, p.WaitsOn = false, waitsOn
		}
		if !p.Ready && waitsOn == "" && step.Action != "approve" {
			waitsOn = step.Action
		}
		step.Preview = p
	}
	return nil
}

// applicationTransitionPreview is the transition preview's result as a
// review plan step reads it.
type applicationTransitionPreview struct {
	Ready              bool
	Refusals, Warnings []string
	Policy, Readback   []string
}

// previewApplicationTransition runs the transition preview for the
// identity's next transition. A refusal the preview reports as an error
// (another renewal running, an active replacement, a refused key or quota)
// reads as the step's refusal; any other error fails the view as a read.
func (a *API) previewApplicationTransition(ctx context.Context, tenantID, id, to string) (applicationTransitionPreview, error) {
	plan, err := a.identityTransitionPlan(ctx, tenantID, id, transitionRequest{To: to, Reason: "application view review plan"})
	if err != nil {
		reason, refused := applicationPreviewRefusal(lifecyclePreviewAPIError(err))
		if !refused {
			return applicationTransitionPreview{}, err
		}
		return applicationTransitionPreview{Refusals: []string{reason}, Warnings: []string{},
			Policy: []string{}, Readback: []string{}}, nil
	}
	out := applicationTransitionPreview{Ready: plan.Ready, Refusals: append([]string{}, plan.refusals...),
		Warnings: []string{}, Policy: append([]string{}, plan.Prerequisites...), Readback: append([]string{}, plan.VerificationSteps...)}
	refused := map[string]bool{}
	for _, r := range plan.refusals {
		refused[r] = true
	}
	for _, w := range plan.Warnings {
		if !refused[w] {
			out.Warnings = append(out.Warnings, w)
		}
	}
	return out, nil
}

// applicationPreviewRefusal says whether a transition preview error is a
// refusal execution would answer with (a 4xx naming the request's fault or
// the identity's state), and its reason.
func applicationPreviewRefusal(err error) (string, bool) {
	var ae *apiError
	var notActive *orchestrator.ProfileNotActiveError
	switch {
	case errors.As(err, &ae):
		return ae.detail, ae.status >= 400 && ae.status < 500
	case errors.As(err, &notActive):
		return notActive.Error(), true
	case store.IsNotFound(err):
		return "A record this transition reads (the identity or its owner) is not found; execution refuses it the same way.", true
	case errors.Is(err, orchestrator.ErrRenewalWorkPending), errors.Is(err, orchestrator.ErrInvalidTransition),
		errors.Is(err, orchestrator.ErrControlPlaneKeygenOff), errors.Is(err, orchestrator.ErrIssuanceProfileRefused),
		errors.Is(err, orchestrator.ErrBuiltInCANamesRefused),
		errors.Is(err, usage.ErrQuotaExhausted):
		return err.Error(), true
	case crypto.RefusedSubjectKey(err):
		return crypto.SubjectKeyRefusalDetail(err), true
	}
	return "", false
}

// applicationVerifyReadback is how to confirm the new certificate in use.
func applicationVerifyReadback(view identityApplicationView) []string {
	if view.Destination != nil && view.Destination.VerifyAddress != "" {
		return []string{"Open a fresh connection to " + view.Destination.VerifyAddress + " and confirm it presents the new certificate."}
	}
	if view.Served != nil {
		return []string{"The last " + view.Served.Vantage + " check saw the destination present " + view.Served.Fingerprint +
			". After renewal, check the destination again and compare its fingerprint with the renewed certificate."}
	}
	return []string{"Nothing observes this destination: set verify_address on its deployment target to have the new certificate checked."}
}

// applicationReviewPlan is what the next issuance or renewal does, step by
// step, naming exactly what each step acts on and never a value. A revoked or
// retired certificate has no next issuance.
func applicationReviewPlan(status string, view identityApplicationView) []applicationPlanStep {
	plan := []applicationPlanStep{}
	if status == "revoked" || status == "retired" || status == "handed_over" {
		return plan
	}
	if view.Profile != nil && view.Profile.RequiresApproval {
		plan = append(plan, applicationPlanStep{Action: "approve", Subject: view.Profile.Name})
	}
	issuer := view.Issuer.Source
	if id := view.Issuer.ID; id != "" {
		issuer += ":" + id
	}
	plan = append(plan, applicationPlanStep{Action: "issue", Subject: issuer})
	if view.Destination != nil {
		plan = append(plan, applicationPlanStep{Action: "deploy", Subject: view.Destination.Name + " (" + view.Destination.Connector + ")"})
		verify := applicationPlanStep{Action: "verify"}
		if view.Served != nil {
			verify.Subject = view.Served.Vantage
		}
		plan = append(plan, verify)
	}
	return plan
}

// approvalChanges names what moved since an approval was asked for, read
// from its evidence: the profile revision, the destination (target or its
// revision), the issuer, and what the identity itself puts into the
// certificate (identityDigest is its IdentityIssuanceDigest now).
func approvalChanges(request store.OperationApprovalRequest, view identityApplicationView, identityDigest string) []string {
	changed := []string{}
	use, err := store.OperationApprovalUseFromRequest(request)
	if err != nil || use.Issuance == nil {
		return changed
	}
	b := use.Issuance
	if b.ProfileID != "" && (view.Profile == nil || view.Profile.Version != b.ProfileVersion || view.Profile.SpecDigest != b.ProfileSpecDigest) {
		changed = append(changed, "profile")
	}
	if b.DestinationTargetID != "" && (view.Destination == nil || view.Destination.TargetID != b.DestinationTargetID ||
		view.Destination.Revision != b.DestinationRevision) {
		changed = append(changed, "destination")
	}
	if b.IssuerSource != "" && (view.Issuer.Source != b.IssuerSource || view.Issuer.ID != b.IssuerID) {
		changed = append(changed, "issuer")
	}
	if b.IdentityDigest != "" && b.IdentityDigest != identityDigest {
		changed = append(changed, "identity")
	}
	return changed
}

// applicationNextActions are all the words that can stand for what happens next. The
// assistant repeats no others.
var applicationNextActions = []string{"none", "none scheduled", "blocked", "issue on request", "renew now",
	"renew before expiry", "renewal retry", "delivery retry"}

// applicationNextAction is what trstctl does next for the certificate: an installation
// that a host refused is tried again by itself, whatever else would be due, until its job
// has ended and waits for a person.
func applicationNextAction(status string, renewal applicationRenewal, refused *identityInstallRefusal) string {
	switch {
	case refused == nil:
		return nextAutomatedAction(status, renewal)
	case refused.Ended:
		return "blocked"
	}
	return "delivery retry"
}

// nextAutomatedAction says what the scheduler does next for the identity.
func nextAutomatedAction(status string, renewal applicationRenewal) string {
	switch {
	case status == "requested":
		return "issue on request"
	case status == store.IdentityIssuing:
		return "none scheduled"
	case status == store.IdentityIssuanceFailed || status == store.IdentityIssuanceUnconfirmed:
		return "blocked"
	case status == "revoked" || status == "retired" || status == "handed_over":
		return "none"
	case status == "renewal_failed" && renewal.Source != "unconfirmed_installation" && renewal.Source != "delivery_waiting":
		return "renewal retry"
	case renewal.Source == "delivery_waiting":
		return "delivery retry"
	case len(renewal.Blockers) > 0:
		return "blocked"
	case renewal.Due:
		return "renew now"
	case renewal.Source != "":
		return "renew before expiry"
	default:
		return "none scheduled"
	}
}

// sayDeliveryWaits replaces "nothing to recover" while a delivery is still owed.
func sayDeliveryWaits(actions []applicationAction) {
	for i := range actions {
		if actions[i].Action == "recover" && !actions[i].Available {
			actions[i].Reason = "the new certificate waits to be delivered; it is tried again by itself, and Retry delivery on its receipt tries now"
		}
	}
}

// applicationActions are the recover, revoke and retire actions with whether
// they apply now and the route that performs each.
func applicationActions(identity store.Identity) []applicationAction {
	base := "/api/v1/identities/" + identity.ID
	active := slices.Contains([]string{"issued", "deployed", "renewing", "renewal_failed"}, identity.Status)
	recover := applicationAction{Action: "recover", Method: http.MethodPost, Path: base + "/transitions"}
	switch {
	case identity.Status == "renewal_failed":
		recover.Available = true
	case len(store.IdentityRenewalPauses(identity.Attributes)) > 0:
		recover.Available, recover.Path = true, base+"/renewal/resume"
	default:
		recover.Reason = "nothing to recover: renewal has not failed and no rollback holds it"
	}
	revoke := applicationAction{Action: "revoke", Available: active, Method: http.MethodPost, Path: base + "/transitions"}
	if !active {
		revoke.Reason = "only an issued or deployed certificate can be revoked"
	}
	retire := applicationAction{Action: "retire", Available: identity.Status == "revoked", Method: http.MethodPost, Path: base + "/transitions"}
	if !retire.Available {
		retire.Reason = "a certificate is retired after it is revoked"
	}
	if strings.TrimSpace(identity.Status) == "retired" {
		revoke.Reason, retire.Reason = "retired", "retired"
	}
	return []applicationAction{recover, revoke, retire}
}

// applicationApprovalPage and applicationAlertPage continue the view's
// approvals and alerts (A244-L3).
type applicationApprovalPage struct {
	Items      []applicationApproval `json:"items"`
	NextCursor string                `json:"next_cursor,omitempty"`
}

type applicationAlertPage struct {
	Items      []applicationAlert `json:"items"`
	NextCursor string             `json:"next_cursor,omitempty"`
}

func (a *API) listIdentityApplicationApprovals(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	after, err := decodeApprovalCursor(r.URL.Query().Get("cursor"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	view, identity, err := a.identityApplicationCore(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.applicationHistoryAccess(r, tenantID, authz.CertsIssue); err != nil {
		a.writeError(w, err)
		return
	}
	items, next, err := a.applicationApprovals(r.Context(), tenantID, view, identity, after)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, applicationApprovalPage{Items: items, NextCursor: next})
}

func (a *API) listIdentityApplicationAlerts(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	var before int64
	if raw := r.URL.Query().Get("cursor"); raw != "" {
		decoded, err := decodeNotificationCursor(tenantID, raw)
		if err != nil || decoded == 0 {
			a.writeError(w, errStatus(http.StatusBadRequest, "invalid alerts cursor"))
			return
		}
		before = decoded
	}
	id := r.PathValue("id")
	if _, err := a.store.GetIdentity(r.Context(), tenantID, id); err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.applicationHistoryAccess(r, tenantID, authz.NotificationsRead); err != nil {
		a.writeError(w, err)
		return
	}
	items, next, err := a.identityAlertsPage(r.Context(), tenantID, id, before)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, applicationAlertPage{Items: items, NextCursor: next})
}

func identityApplicationRoutes(a *API) []route {
	return []route{
		{method: "POST", path: "/api/v1/identities/{id}/application/backends/verify", opID: "verifyApplicationBackends",
			summary: "Queue fresh network observations for all reviewed servers of the last completed delivery. A receipt records the request only. Read the application for results.",
			handler: a.verifyApplicationBackends, pathParams: []param{pathString("id", "identity ID")}, reqSchema: "ApplicationRecheckRequest",
			resSchema: "ApplicationRecheckReceipt", successCode: "202", mutation: true, perm: authz.ConnectorsWrite},
		{method: "POST", path: "/api/v1/identities/{id}/application/backends", opID: "reviewApplicationBackends",
			summary: "Record the exact backend revisions a certificate rollout must reach. This leaves deployment routes unchanged.",
			handler: a.reviewApplicationBackends, pathParams: []param{pathString("id", "identity ID")}, reqSchema: "ApplicationBackendReviewRequest",
			resSchema: "ApplicationBackendReview", successCode: "200", mutation: true, perm: authz.ConnectorsWrite},
		{method: "GET", path: "/api/v1/identities/{id}/application", opID: "getIdentityApplicationView",
			summary: "Show one certificate's application view: owner, profile, exact issuer, destination, served evidence and vantage, approvals, next automated action, alerts and actions",
			handler: a.getIdentityApplicationView, pathParams: []param{pathString("id", "identity ID")},
			resSchema: "IdentityApplicationView", successCode: "200", perm: authz.IdentitiesRead},
		{method: "GET", path: "/api/v1/identities/{id}/application/approvals", opID: "listIdentityApplicationApprovals",
			summary: "List one certificate's approval requests past the application view's newest ten, newest first, each naming what changed since it was asked",
			handler: a.listIdentityApplicationApprovals, pathParams: []param{pathString("id", "identity ID")},
			query:     []param{{name: "cursor", typ: "string", desc: "approvals_next_cursor from the view, or next_cursor from a page"}},
			resSchema: "IdentityApplicationApprovalPage", successCode: "200", perm: authz.IdentitiesRead,
			alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "GET", path: "/api/v1/identities/{id}/application/alerts", opID: "listIdentityApplicationAlerts",
			summary: "List one certificate's alerts past where the application view stopped, newest first, reading a bounded share of the tenant's notifications per call",
			handler: a.listIdentityApplicationAlerts, pathParams: []param{pathString("id", "identity ID")},
			query:     []param{{name: "cursor", typ: "string", desc: "alerts_next_cursor from the view, or next_cursor from a page"}},
			resSchema: "IdentityApplicationAlertPage", successCode: "200", perm: authz.IdentitiesRead,
			alsoRequires: requiredTenantPermissions(authz.NotificationsRead)},
	}
}

func identityApplicationSchemas() map[string]*Schema {
	backends := &Schema{Type: "array", MinItems: 1, MaxItems: store.MaxApplicationBackends, Items: object(map[string]*Schema{"target_id": uuid(), "revision": str()}, "target_id", "revision")}
	strs := &Schema{Type: "array", Items: str()}
	approval := object(map[string]*Schema{
		"id": uuid(), "status": str(), "action": str(), "created_at": timestamp(), "expires_at": timestamp(),
		"changed": {Type: "array", Items: &Schema{Type: "string", Enum: []string{"profile", "destination", "issuer", "identity"}}},
	}, "id", "status", "action", "created_at", "expires_at", "changed")
	alert := object(map[string]*Schema{
		"id": str(), "kind": str(), "destination": str(), "status": str(), "created_at": timestamp(),
	}, "id", "destination", "status", "created_at")
	states := inventoryStates()
	return map[string]*Schema{
		"ApplicationRecheckRequest":       object(map[string]*Schema{"review_id": str(), "expected_fingerprint": str()}, "review_id", "expected_fingerprint"),
		"ApplicationRecheckReceipt":       object(map[string]*Schema{"request_id": uuid(), "queued_at": timestamp(), "expected": {Type: "integer"}}, "request_id", "queued_at", "expected"),
		"ApplicationBackendReviewRequest": object(map[string]*Schema{"backends": backends, "previous_review_id": str()}, "backends"),
		"ApplicationBackendReview":        object(map[string]*Schema{"review_id": str(), "reviewed_at": timestamp(), "backends": backends}, "review_id", "reviewed_at", "backends"),
		"IdentityApplicationView": object(map[string]*Schema{
			"host_pool":            applicationHostPoolSchema(),
			"backend_verification": applicationVerificationSchema(),
			"can_review_backends":  {Type: "boolean"},
			"can_export_cbom":      {Type: "boolean"},
			"identity":             ref("Identity"),
			"inventory_state":      {Type: "string", Enum: states},
			"owner": object(map[string]*Schema{
				"id": uuid(), "name": str(), "kind": str(), "application": str(), "service": str(), "environment": str(),
			}, "id", "name", "kind"),
			"issuer": object(map[string]*Schema{
				"source": {Type: "string", Enum: []string{"platform", "private", "external"}}, "id": str(), "name": str(),
				"certificate_issuer": str(),
			}, "source"),
			"profile": object(map[string]*Schema{
				"name": str(), "version": {Type: "integer"}, "spec_digest": str(), "requires_approval": {Type: "boolean"},
				"enrollment_methods": strs,
			}, "name", "version", "spec_digest", "requires_approval", "enrollment_methods"),
			"certificate": object(map[string]*Schema{
				"id": uuid(), "fingerprint": str(), "serial": str(), "status": str(), "not_after": timestamp(),
				"placement":      {Type: "string", Enum: []string{placementOnServer, placementWaiting}, Description: "on_server: the server presents this certificate. waiting: it is issued but the server still presents an older one; see waiting_reason and served."},
				"waiting_reason": str(),
			}, "id", "fingerprint", "serial", "status"),
			"enrollment": {Type: "object", Description: "How the identity's certificates were enrolled (A244-L4): the path that issued its first certificate and the one that issued the active certificate (api, agent, acme, est, scep, cmp, broker, attested, ephemeral); empty is unrecorded.",
				Properties: map[string]*Schema{"first_method": str(), "first_certificate_id": uuid(), "current_method": str()}},
			"destination": object(map[string]*Schema{
				"target_id": uuid(), "name": str(), "connector": str(), "revision": str(), "enabled": {Type: "boolean"},
				"verify_address":       {Type: "string", Description: "The endpoint the destination serves, from its target's verify_address, verified every interval (A244-L1); empty when nothing observes the destination."},
				"last_delivery_status": str(), "last_delivery_fingerprint": str(), "last_delivery_at": timestamp(),
			}, "target_id", "name", "connector", "revision", "enabled"),
			"served": object(map[string]*Schema{
				"fingerprint": str(), "vantage": {Type: "string", Enum: []string{"connector", "local", "relay"}},
				"at": timestamp(), "matches_current": {Type: "boolean"},
			}, "fingerprint", "vantage", "matches_current"),
			"approvals":             {Type: "array", Items: approval},
			"approvals_next_cursor": {Type: "string", Description: "Continues the approvals past the newest ten (A244-L3); absent when none are older."},
			"renewal": object(map[string]*Schema{
				"due": {Type: "boolean"}, "not_after": timestamp(), "source": str(), "next_action": str(),
				"latest_run_status": str(), "blockers": strs,
			}, "due", "next_action", "blockers"),
			"alerts":             {Type: "array", Items: alert},
			"alerts_next_cursor": {Type: "string", Description: "Continues the identity's alerts from where this read stopped (A244-L3): after the newest ten, or where a bounded scan of the tenant's notifications ended; absent when it reached the oldest."},
			"actions": {Type: "array", Items: object(map[string]*Schema{
				"action": {Type: "string", Enum: []string{"recover", "revoke", "retire"}}, "available": {Type: "boolean"},
				"reason": str(), "method": str(), "path": str(),
			}, "action", "available", "method", "path")},
			"defaults": object(map[string]*Schema{
				"owner_id": str(), "profile_name": str(), "issuer_source": str(), "issuer_id": str(), "connector": str(),
			}),
			"review_plan": {Type: "array", Items: object(map[string]*Schema{
				"action": {Type: "string", Enum: []string{"approve", "issue", "deploy", "verify"}}, "subject": str(),
				"preview": {Type: "object", Description: "The effect-free transition preview's result for the step (A244-L2): previewed (its transition starts at the identity's state and was previewed now), accepted (the identity is in its transition) or later (it runs after an earlier step, which it waits on when that step is refused).",
					Properties: map[string]*Schema{
						"state": {Type: "string", Enum: []string{"previewed", "accepted", "later"}},
						"from":  str(), "to": str(), "event_type": str(),
						"ready": {Type: "boolean"}, "waits_on": {Type: "string", Enum: []string{"approve", "issue", "deploy"}},
						"refusals": strs, "warnings": strs, "policy": strs, "readback": strs,
					}, Required: []string{"state", "ready", "refusals", "warnings", "policy", "readback"}},
			}, "action", "subject", "preview")},
		}, "identity", "inventory_state", "issuer", "approvals", "renewal", "alerts", "actions", "defaults", "review_plan"),
		"IdentityApplicationApprovalPage": object(map[string]*Schema{"items": {Type: "array", Items: approval},
			"next_cursor": {Type: "string", Description: "Continues past this page; absent when none are older."}}, "items"),
		"IdentityApplicationAlertPage": object(map[string]*Schema{"items": {Type: "array", Items: alert},
			"next_cursor": {Type: "string", Description: "Continues from where this read stopped; absent when it reached the tenant's oldest notification."}}, "items"),
	}
}

// targetVerifyAddress is a deployment target's verify_address, the endpoint it
// serves, or empty.
func targetVerifyAddress(config json.RawMessage) string {
	var fields struct {
		VerifyAddress string `json:"verify_address"`
	}
	if len(config) == 0 || json.Unmarshal(config, &fields) != nil {
		return ""
	}
	return strings.TrimSpace(fields.VerifyAddress)
}
