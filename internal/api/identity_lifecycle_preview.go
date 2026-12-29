// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

type identityLifecyclePreviewResponse struct {
	SelectedRenewal        *store.ReviewedCertificateRenewal `json:"selected_renewal,omitempty"`
	Capability             string                            `json:"capability"`
	Ready                  bool                              `json:"ready"`
	IdentityID             string                            `json:"identity_id"`
	IdentityName           string                            `json:"identity_name"`
	IdentityKind           string                            `json:"identity_kind"`
	OwnerID                string                            `json:"owner_id"`
	OwnerName              string                            `json:"owner_name,omitempty"`
	From                   string                            `json:"from"`
	ObservedStatus         string                            `json:"observed_status,omitempty"`
	To                     string                            `json:"to"`
	ExpectedVersion        uint64                            `json:"expected_version"`
	EventType              string                            `json:"event_type"`
	SideEffect             bool                              `json:"side_effect"`
	SideEffectDestination  string                            `json:"side_effect_destination,omitempty"`
	RequestFingerprint     string                            `json:"request_fingerprint"`
	RequiredPermission     string                            `json:"required_permission"`
	Prerequisites          []string                          `json:"prerequisites"`
	PreviewWrites          []string                          `json:"preview_writes"`
	PreviewExternalEffects []string                          `json:"preview_external_effects"`
	ExecutionWrites        []string                          `json:"execution_writes"`
	ExecutionEffects       []string                          `json:"execution_external_effects"`
	VerificationSteps      []string                          `json:"verification_steps"`
	Warnings               []string                          `json:"warnings"`
	NoNotificationChannel  bool                              `json:"no_notification_channel,omitempty"`
	Guidance               string                            `json:"guidance"`
	// KeygenRefused says the issuance needs a requester key: the tenant has
	// control-plane key generation off and nothing else would supply one.
	KeygenRefused bool `json:"keygen_refused,omitempty"`
	// ProfileRefused says the certificate profile the mint would apply
	// refuses this issuance for a reason that needs no key (its protocol or
	// validity); ProfileRefusal is the profile's own reason.
	ProfileRefused bool   `json:"profile_refused,omitempty"`
	ProfileRefusal string `json:"profile_refusal,omitempty"`
	// RequestedTTLSeconds and EffectiveTTLSeconds are the lifetime the issuance
	// asks for and the one the certificate gets; LifetimeReason says why the second
	// is shorter, when it is.
	RequestedTTLSeconds int64  `json:"requested_ttl_seconds,omitempty"`
	EffectiveTTLSeconds int64  `json:"effective_ttl_seconds,omitempty"`
	LifetimeReason      string `json:"lifetime_reason,omitempty"`
	// KeyPlan says, before a renewal runs, who will create the next key.
	KeyPlan *renewalKeyPlan `json:"key_plan,omitempty"`
	// ServedCertificateID is the certificate that the endpoint of an identity about to be
	// revoked serves now. Revoking only that certificate keeps the identity, and trstctl
	// replaces it where it is served.
	ServedCertificateID string `json:"served_certificate_id,omitempty"`
	// refusals are the warnings that made Ready false, each as it reads in
	// Warnings; the application view's review plan names them apart from
	// the other warnings (A244-L2).
	refusals []string
}

// refuse marks the plan not ready for reason, which reads among its warnings.
func (p *identityLifecyclePreviewResponse) refuse(reason string) {
	p.Ready = false
	p.Warnings = append(p.Warnings, reason)
	p.refusals = append(p.refusals, reason)
}

// transitionReadback is how to confirm an accepted lifecycle transition: the
// identity's status, its audit event and, for an edge with an outbox effect,
// that effect's receipt.
func transitionReadback(id, to, eventType string, sideEffect bool) []string {
	out := []string{
		"Read /api/v1/identities/" + id + " and confirm status is " + to + ".",
		"Find the immutable " + eventType + " audit event for this identity.",
	}
	if to == "issued" && sideEffect {
		out[0] = "After signing, read /api/v1/identities/" + id + " and confirm status is issued or has advanced to deployment. The initial response only confirms acceptance."
		out = append(out, "Use the original request key at /api/v1/identities/"+id+"/issuance-result. Check the issuer before retrying a failed or unconfirmed request.")
	}
	if sideEffect {
		out = append(out, "Follow the matching delivery or rotation receipt; accepted lifecycle state is not the same as completed external delivery.")
	}
	return out
}

func lifecyclePreviewAPIError(err error) error {
	if errors.Is(err, orchestrator.ErrIssuanceRequestNotReady) {
		return errWithStatus(http.StatusConflict, err)
	}
	if errors.Is(err, store.ErrIdentityIssuanceBusy) {
		return errWithStatus(http.StatusConflict, err)
	}
	if errors.Is(err, store.ErrIdentityEnrollmentConflict) {
		return errWithStatus(http.StatusConflict, err)
	}
	if errors.Is(err, orchestrator.ErrStaleLifecyclePreview) {
		return errStatus(http.StatusConflict, "The identity changed after this lifecycle action was previewed. Review the current state and preview the action again.")
	}
	if errors.Is(err, orchestrator.ErrKeyCompromiseContainmentRequired) {
		refusal := errStatus(http.StatusConflict, orchestrator.ErrKeyCompromiseContainmentRequired.Error())
		refusal.ext = map[string]any{
			"code":                  "key_compromise_containment_required",
			"recovery_operation_id": "previewKeyCompromise",
		}
		return refusal
	}
	return err
}

func selectedRenewalReadPermissions(ctx context.Context, tenantID string) error {
	for _, perm := range []authz.Permission{authz.CertsRead, authz.IdentitiesRead, authz.IssuersRead, authz.ProfilesRead, authz.ConnectorsRead} {
		if !applicationSectionAllowed(ctx, tenantID, perm) {
			return errStatus(http.StatusForbidden, "reviewing this renewal requires "+string(perm))
		}
	}
	return nil
}

// previewIdentityTransition is a POST-shaped read because the proposed target,
// reason, and optional public CSR live in a structured body. It emits no event,
// writes no projection, enqueues no outbox intent, and contacts no signer or
// external system. Execution rechecks ExpectedVersion while holding the identity
// row lock, so this explanation cannot authorize work against newer state.
func (a *API) previewIdentityTransition(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	var req transitionRequest
	if err := decodeJSONWithLimitOptions(r, &req, defaultRESTJSONBodyLimit, true); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	if req.SelectedCertificateID != "" {
		if err := a.checkReviewedAccount(r); err != nil {
			a.writeError(w, err)
			return
		}
	}
	plan, err := a.identityTransitionPlan(r.Context(), tenantID, r.PathValue("id"), req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, plan)
}

// identityTransitionPlan is the preview's plan for one transition (the
// identity application view's review plan carries it too, A244-L2). It emits
// no event, writes no projection, enqueues no outbox intent, and contacts no
// signer or external system.
func (a *API) identityTransitionPlan(ctx context.Context, tenantID, id string, req transitionRequest) (identityLifecyclePreviewResponse, error) {
	// A client cannot choose the preview fence. The server returns the current
	// immutable projection sequence and execution must echo that value.
	req.ExpectedVersion = nil
	if err := canonicalizeTransitionRequest(&req); err != nil {
		return identityLifecyclePreviewResponse{}, err
	}
	identity, version, signing, err := a.store.IdentityTransitionReview(ctx, tenantID, id)
	if err != nil {
		return identityLifecyclePreviewResponse{}, err
	}
	to := orchestrator.State(req.To)
	eventType, valid := orchestrator.EventTypeFor(orchestrator.State(identity.Status), to)
	unconfirmedRenewal := false
	if !valid {
		if unconfirmedRenewal, err = a.renewsUnconfirmed(ctx, tenantID, identity, to); err != nil {
			return identityLifecyclePreviewResponse{}, err
		}
		if unconfirmedRenewal {
			eventType, valid = "identity.renewing", true
		}
	}
	if !valid {
		return identityLifecyclePreviewResponse{}, a.transitionError(ctx, tenantID, id, orchestrator.State(identity.Status), to)
	}
	var profileRefusal error
	var lifetime orchestrator.ProfileApprovalRequirement
	if to == orchestrator.StateIssued && (identity.Kind == store.KindX509Certificate || identity.Kind == "x509") {
		requirement, err := a.issuanceProfileRequirement(ctx, tenantID, id, a.gate.Profile, req.SubjectCSRPEM, to)
		lifetime = requirement
		if err == nil {
			err = a.validateIdentityProfileLifetime(ctx, tenantID, identity, requirement, req.SubjectCSRPEM)
		}
		if errors.Is(err, orchestrator.ErrIssuanceProfileRefused) {
			// The plan below reports it: execution refuses this issuance
			// before recording anything.
			profileRefusal, err = err, nil
		}
		if err != nil {
			return identityLifecyclePreviewResponse{}, err
		}
	}
	if to == orchestrator.StateRenewing {
		retry := orchestrator.State(identity.Status) == orchestrator.StateRenewalFailed
		work, err := a.store.IdentityRenewalWork(ctx, tenantID, id, retry, time.Now())
		if err != nil {
			return identityLifecyclePreviewResponse{}, err
		}
		if work.Pending {
			return identityLifecyclePreviewResponse{}, orchestrator.RenewalWorkPending(work)
		}
		replacement, err := a.store.ActiveEndpointReplacement(ctx, tenantID, id)
		if err != nil {
			return identityLifecyclePreviewResponse{}, err
		}
		if replacement != "" {
			return identityLifecyclePreviewResponse{}, errStatus(http.StatusConflict,
				"This identity has active replacement "+replacement+". Complete or revoke that replacement before renewing the original.")
		}
	}
	csrPEM := strings.TrimSpace(req.SubjectCSRPEM)
	if csrPEM != "" {
		if to != orchestrator.StateIssued {
			return identityLifecyclePreviewResponse{}, a.csrRefusal(ctx, tenantID, id, to)
		}
		if err := a.validateSubjectCSRPEM(ctx, tenantID, csrPEM); err != nil {
			return identityLifecyclePreviewResponse{}, errWithStatus(http.StatusBadRequest, err)
		}
	}
	owner, err := a.store.GetOwner(ctx, tenantID, identity.OwnerID)
	if err != nil {
		return identityLifecyclePreviewResponse{}, err
	}
	destination, sideEffect := orchestrator.SideEffectFor(orchestrator.State(identity.Status), to)
	if unconfirmedRenewal {
		destination, sideEffect = "ca.renew", true
	}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	var selection *store.ReviewedCertificateRenewal
	if req.SelectedCertificateID != "" {
		if err := selectedRenewalReadPermissions(ctx, tenantID); err != nil {
			return identityLifecyclePreviewResponse{}, err
		}
		if _, paused := orchestrator.RenewalPausedTarget(identity); paused {
			return identityLifecyclePreviewResponse{}, errStatus(http.StatusConflict, "this destination is paused after rollback; review the live certificate before resuming renewal")
		}
		route, err := a.store.ReviewCertificateRenewal(ctx, tenantID, identity, req.SelectedCertificateID)
		if err != nil {
			if errors.Is(err, store.ErrApprovalDrifted) {
				return identityLifecyclePreviewResponse{}, errWithStatus(http.StatusConflict, err)
			}
			return identityLifecyclePreviewResponse{}, err
		}
		profile, err := a.issuanceProfileRequirement(ctx, tenantID, id, a.gate.Profile, "", to)
		if err != nil {
			return identityLifecyclePreviewResponse{}, err
		}
		selection = &store.ReviewedCertificateRenewal{CertificateRenewalSelection: route, Profile: *profile.IssuanceBinding(), ApprovalRequired: a.gate.RequireApproval || profile.RequiresApproval}
	}
	fingerprintBody, err := json.Marshal(struct {
		Selection       *store.ReviewedCertificateRenewal `json:"selection,omitempty"`
		Domain          string                            `json:"domain"`
		TenantID        string                            `json:"tenant_id"`
		Requester       string                            `json:"requester"`
		IdentityID      string                            `json:"identity_id"`
		ExpectedVersion uint64                            `json:"expected_version"`
		To              string                            `json:"to"`
		Reason          string                            `json:"reason"`
		CSRDigest       string                            `json:"csr_digest,omitempty"`
	}{
		Selection: selection, Domain: "trstctl.api.identity-lifecycle-preview.v2", TenantID: tenantID, Requester: principal.Subject,
		IdentityID: id, ExpectedVersion: version, To: req.To, Reason: req.Reason,
		CSRDigest: crypto.SHA256Hex([]byte(csrPEM)),
	})
	if err != nil {
		return identityLifecyclePreviewResponse{}, err
	}
	plan := identityLifecyclePreviewResponse{
		SelectedRenewal: selection, Capability: "nhi_lifecycle_transition", Ready: true,
		IdentityID: id, IdentityName: identity.Name, IdentityKind: string(identity.Kind),
		OwnerID: identity.OwnerID, OwnerName: owner.Name,
		From: identity.Status, ObservedStatus: signing.Status, To: req.To, ExpectedVersion: version, EventType: eventType,
		SideEffect: sideEffect, SideEffectDestination: destination,
		RequestFingerprint: crypto.SHA256Hex(fingerprintBody),
		RequiredPermission: string(authz.IdentitiesWrite),
		Prerequisites: []string{
			"The identity is still in " + identity.Status + " state at lifecycle version " + strconv.FormatUint(version, 10) + ".",
			"The tenant-local owner “" + owner.Name + "” is still assigned.",
			"Execution requires identities:write and one Idempotency-Key.",
		},
		PreviewWrites: []string{}, PreviewExternalEffects: []string{},
		ExecutionWrites: []string{
			"Append one tenant-scoped " + eventType + " event.",
			"Project the identity from " + identity.Status + " to " + req.To + ".",
		},
		ExecutionEffects:    []string{},
		VerificationSteps:   transitionReadback(id, req.To, eventType, sideEffect),
		Warnings:            []string{},
		Guidance:            "This preview performed no write and contacted no external system. Execution rechecks the lifecycle version, policy, quota, approval, and idempotency boundaries.",
		RequestedTTLSeconds: lifetime.RequestedTTLSeconds, EffectiveTTLSeconds: lifetime.EffectiveTTLSeconds, LifetimeReason: lifetime.LifetimeReason,
	}
	// Never describe an accepted command as a fulfilled signature. The
	// state machine still uses the raw edge for event and effect selection.
	if identity.NeedsIssuanceEvidence() && signing.Unkeyed {
		plan.Prerequisites[0] = "This identity has no original signing request key. Review the certificate records at lifecycle version " + strconv.FormatUint(version, 10) + "."
		plan.ExecutionWrites[1] = "Record the identity transition to " + req.To + " without asserting that a certificate was signed."
		if to != orchestrator.StateRevoked {
			plan.Warnings = append(plan.Warnings, "The original signature cannot be verified from this lifecycle record. Check the exact certificate with its issuing CA.")
		}
	} else if identity.NeedsIssuanceEvidence() && signing.Status != "issued" {
		plan.Prerequisites[0] = "The accepted signing request is still at lifecycle version " + strconv.FormatUint(version, 10) + "."
		plan.ExecutionWrites[1] = "Record the identity transition to " + req.To + " without asserting that a certificate was signed."
		plan.Warnings = append(plan.Warnings, "The original signing request was accepted, but trstctl has no confirmed certificate for it. Check the original result with the selected issuer.")
		if to == orchestrator.StateRevoked {
			plan.VerificationSteps = append(plan.VerificationSteps, "Check the original request with the issuing CA. If it signed a certificate, verify revocation of that exact serial and confirm clients reject it. Stopping local issuance alone cannot prove revocation.")
		}
	}
	if to == orchestrator.StateRenewing || to == orchestrator.StateIssued {
		note, found, err := a.store.ExternalCAIdentityNote(ctx, tenantID, identity.ID)
		if err != nil {
			return identityLifecyclePreviewResponse{}, err
		}
		if found && note.Waiting() {
			plan.Warnings = append(plan.Warnings, note.Sentence())
		}
	}
	if to == orchestrator.StateRenewing {
		keyPlan, err := a.renewalKeyPlan(ctx, tenantID, identity)
		if err != nil {
			return identityLifecyclePreviewResponse{}, err
		}
		plan.KeyPlan = &keyPlan
		block, err := a.renewalBlock(ctx, tenantID, identity)
		if err != nil {
			return identityLifecyclePreviewResponse{}, err
		}
		if block.Blocked() {
			plan.refuse("This identity cannot be renewed: " + block.Reason + ".")
		}
		if req.SelectedCertificateID == "" {
			refusal, err := a.nothingToRenew(ctx, tenantID, identity)
			if err != nil {
				return identityLifecyclePreviewResponse{}, err
			}
			if refusal != "" {
				plan.refuse(refusal)
			}
		}
	}
	if sideEffect {
		plan.ExecutionWrites = append(plan.ExecutionWrites,
			"Enqueue one "+destination+" intent in the same PostgreSQL transaction as the state change.")
		plan.ExecutionEffects = append(plan.ExecutionEffects,
			"A bounded outbox worker performs "+destination+" asynchronously after the transaction commits.")
	}
	if to == orchestrator.StateIssued {
		plan.Prerequisites = append(plan.Prerequisites,
			"Certificate profile, quota, approval, CSR, and signer checks run again at execution.")
		authorityFact, authorityWarning := issuingAuthorityFacts(identity.Attributes)
		plan.Prerequisites = append(plan.Prerequisites, authorityFact)
		if authorityWarning != "" {
			plan.Warnings = append(plan.Warnings, authorityWarning)
		}
		// B2-04: say before issuing when the certificate will carry no
		// revocation links, rather than leaving it to be found after a revoke.
		switch issuingAuthoritySource(identity.Attributes) {
		case "", endpointIssuerPlatform:
			if a.platformLinkWarning != "" {
				plan.Warnings = append(plan.Warnings, a.platformLinkWarning)
			}
		case endpointIssuerPrivate:
			if a.hierarchyLinksMissing {
				plan.Warnings = append(plan.Warnings, hierarchyLinkWarning)
			}
		}
		admission := profileRefusal
		if admission == nil {
			admission = a.orch.IssuanceAdmissionRefusal(ctx, tenantID, identity, csrPEM, nil)
		}
		if errors.Is(admission, orchestrator.ErrIssuanceProfileRefused) {
			// The profile the mint would apply refuses it; execution would
			// refuse this issuance before recording anything.
			plan.ProfileRefused = true
			plan.ProfileRefusal = admission.Error()
			plan.refuse(admission.Error())
		} else if errors.Is(admission, orchestrator.ErrBuiltInCANamesRefused) {
			plan.refuse(admission.Error())
		} else if admission != nil {
			return identityLifecyclePreviewResponse{}, admission
		}
		if csrPEM == "" {
			if err := a.orch.ControlPlaneKeygenRefusal(ctx, tenantID, identity, csrPEM); errors.Is(err, orchestrator.ErrControlPlaneKeygenOff) {
				// The tenant turned control-plane key generation off; execution
				// would refuse this issuance before recording anything.
				plan.KeygenRefused = true
				plan.refuse(err.Error())
			} else if err != nil {
				return identityLifecyclePreviewResponse{}, err
			} else if !a.keyMadeOnTheHost(ctx, tenantID, identity) {
				plan.Warnings = append(plan.Warnings,
					"No requester-generated CSR is attached. The deprecated compatibility path may generate a subject key inside the control plane.")
			}
		}
	}
	if needsDeploymentCertificate(identity, to) {
		plan.Prerequisites = append(plan.Prerequisites, "This identity must have a retrievable, active certificate within its validity period.")
		refusal, err := a.deploymentCertificateRefusal(ctx, tenantID, id)
		if err != nil {
			return identityLifecyclePreviewResponse{}, err
		}
		if refusal == "" {
			refusal = deliveryReceiptRefusal(identity, to)
		}
		if refusal != "" {
			plan.refuse(refusal)
		}
	} else if refusal := deliveryReceiptRefusal(identity, to); refusal != "" {
		plan.refuse(refusal)
	}
	if to == orchestrator.StateRevoked && (identity.Kind == store.KindX509Certificate || identity.Kind == "x509") {
		gate, err := a.revocationGate(ctx, tenantID, identity)
		if err != nil {
			return identityLifecyclePreviewResponse{}, err
		}
		if gate.RequireApproval {
			plan.Prerequisites = append(plan.Prerequisites, "Revocation needs independent approval. Submit this request for review, then retry the same request after approval.")
		}
		if orchestrator.KeyCompromiseNeedsContainment(identity, to, req.Reason) {
			plan.refuse(
				"This X.509 identity may still be serving a compromised leaf. The disabled ordinary transition would queue CA revocation but no host containment, so it cannot complete a key-compromise response. Use Certificates → Revocation & CT → Revocation center, select the exact host target, and review the compound key-compromise command. If no managed target is available, revoke the exact certificate with its issuing CA and stop the host through an independently verified procedure.")
			plan.Guidance = "Ordinary key-compromise revocation is unavailable for a serving X.509 identity. Review CA revocation and host containment together in the Revocation center."
			plan.VerificationSteps = append(plan.VerificationSteps,
				"Follow both CA publication and host containment receipts, then verify signed CA revocation evidence and the fresh served leaf with stock clients.")
		}
		outlook, noChannel, err := a.revocationOutlook(ctx, tenantID, id)
		if err != nil {
			return identityLifecyclePreviewResponse{}, err
		}
		plan.ExecutionEffects = append(plan.ExecutionEffects, outlook...)
		plan.NoNotificationChannel = noChannel
		certs, err := a.store.IdentityRevocationCertificates(ctx, tenantID, id, 101)
		if err != nil {
			return identityLifecyclePreviewResponse{}, err
		}
		if signing.Unkeyed && len(certs) == 0 {
			plan.Warnings = append(plan.Warnings, "There is no linked certificate to revoke. Check the issuing CA for any outstanding certificate before relying on local revocation.")
			plan.VerificationSteps = append(plan.VerificationSteps, "Check the issuing CA for the exact serial and confirm clients reject it after revocation.")
		}
		if len(certs) > 100 {
			plan.refuse(
				"More than 100 exact certificates need revocation. This preview cannot confirm every issuing CA in one bounded read; review the certificate inventory and revocation receipts.")
		}
		for _, cert := range certs {
			if a.certRevocationAuthority == nil {
				plan.refuse(
					"The issuing CA revocation capability is unavailable for certificate " + cert.ID + ". Confirm revocation with its issuing CA.")
				continue
			}
			if _, err := a.certRevocationAuthority(ctx, cert); err != nil {
				if !errors.Is(err, orchestrator.ErrCertificateRevocationUnsupported) {
					return identityLifecyclePreviewResponse{}, err
				}
				plan.refuse(
					"trstctl cannot confirm revocation through the issuing CA for exact certificate " + cert.ID + ". Revoke it with its issuing CA and verify upstream CRL or OCSP status; a local identity state change does not revoke the certificate.")
			}
		}
		if len(certs) != 0 {
			plan.VerificationSteps = append(plan.VerificationSteps,
				"Confirm every exact certificate with its issuing CA and verify upstream revocation evidence; identity status alone is not certificate revocation.")
		}
		if identity.Status == "deployed" || identity.Status == "renewing" || identity.Status == "renewal_failed" {
			var binding struct {
				TargetID string `json:"deployment_target_id"`
			}
			if len(identity.Attributes) != 0 {
				if err := json.Unmarshal(identity.Attributes, &binding); err != nil {
					return identityLifecyclePreviewResponse{}, err
				}
			}
			target := "a bound serving workload"
			if binding.TargetID != "" {
				target = "deployment target " + binding.TargetID
			}
			served, deployed, err := a.store.LatestDeployedCertificateFingerprintForIdentity(ctx, tenantID, id)
			if err != nil {
				return identityLifecyclePreviewResponse{}, err
			}
			for _, cert := range certs {
				if deployed && cert.Fingerprint == served {
					plan.ServedCertificateID = cert.ID
				}
			}
			replace := "Nothing replaces the certificate of “" + identity.Name + "” after this: revoking the identity also ends its renewals."
			if plan.ServedCertificateID != "" && plan.Ready && store.ReplacedWhenRevoked(req.Reason) {
				replace += " To withdraw the certificate and get a new one in its place, revoke only the certificate: POST /api/v1/certificates/bulk-revoke with certificate_ids [\"" + plan.ServedCertificateID + "\"]."
			}
			plan.Warnings = append(plan.Warnings, replace,
				"CA revocation and an identity state change alone do not stop "+target+
					". It may still serve the revoked certificate to clients that do not enforce CRLs or OCSP. For key compromise, stop or replace the serving credential immediately; never roll back to a revoked predecessor.")
			plan.VerificationSteps = append(plan.VerificationSteps,
				"Open a fresh connection to the serving target and confirm that no revoked serial or fingerprint is served. Confirm a verified replacement delivery or independently verify service refusal; CA revocation alone is not endpoint containment.")
		}
	}
	return plan, nil
}

// nothingToRenew says why a renewal of the identity could not start. It would be accepted
// and then fail for good, since the next certificate takes its names, issuer and
// destination from the one it replaces.
func (a *API) nothingToRenew(ctx context.Context, tenantID string, identity store.Identity) (string, error) {
	if identity.Kind != store.KindX509Certificate && identity.Kind != "x509" {
		return "", nil
	}
	// The worker reads the same list, so that a renewal which is accepted has one to start from.
	certificates, err := orchestrator.CertificatesToRenew(ctx, a.store, tenantID, identity)
	if err != nil && !store.IsNotFound(err) {
		return "", err
	}
	if len(certificates) > 0 {
		return "", nil
	}
	return "This identity has no certificate to renew: none is active, and none is known to be in service. Authorize a new one for its destination: preview an endpoint binding with replace_identity_id set to this identity, or revoke and retire it.", nil
}

func needsDeploymentCertificate(identity store.Identity, to orchestrator.State) bool {
	return to == orchestrator.StateDeployed && orchestrator.State(identity.Status) == orchestrator.StateIssued &&
		(identity.Kind == store.KindX509Certificate || identity.Kind == "x509")
}

// deliveryReceiptRefusal refuses to mark a certificate deployed by hand when it
// has a destination: the receipt of its delivery records that, so an operator
// cannot make a delivery that failed or is still waiting read as installed.
func deliveryReceiptRefusal(identity store.Identity, to orchestrator.State) string {
	from := orchestrator.State(identity.Status)
	if to != orchestrator.StateDeployed || identityDeploymentTargetID(identity) == "" && !hasConnectorRoute(identity) ||
		from != orchestrator.StateIssued && from != orchestrator.StateRenewing && from != orchestrator.StateRenewalFailed {
		return ""
	}
	return "This certificate has a destination, and only the receipt of a delivery there marks it deployed. Read the newest delivery receipt for the reason, then use Retry delivery or renew the certificate. Nothing was changed."
}

// hasConnectorRoute reports whether the identity names a connector its
// certificate is delivered by, with or without a saved destination.
func hasConnectorRoute(identity store.Identity) bool {
	var attributes map[string]any
	if json.Unmarshal(identity.Attributes, &attributes) != nil {
		return false
	}
	for _, key := range []string{"connector", "deployment_connector", "connector_name"} {
		if name, ok := attributes[key].(string); ok && strings.TrimSpace(name) != "" {
			return true
		}
	}
	return false
}

// renewsUnconfirmed reports whether this asks to renew a certificate that is installed
// and that no check has confirmed, which is allowed at any time although the identity
// still reads issued.
func (a *API) renewsUnconfirmed(ctx context.Context, tenantID string, identity store.Identity, to orchestrator.State) (bool, error) {
	if orchestrator.State(identity.Status) != orchestrator.StateIssued || to != orchestrator.StateRenewing {
		return false, nil
	}
	sites, err := a.store.ListUnconfirmedInstallations(ctx, tenantID, []string{identity.ID}, 1)
	if err != nil || len(sites) == 1 {
		return len(sites) == 1, err
	}
	// A certificate whose delivery failed reaches its destination by a renewal.
	return a.store.DeliveryFailedSite(ctx, tenantID, identity.ID)
}

// The issued transition records acceptance of a command. Signing can still
// be queued, waiting for an agent, or failed. Never use a matching DNS name
// or owner as evidence that this identity obtained a certificate.
func (a *API) deploymentCertificateRefusal(ctx context.Context, tenantID, id string) (string, error) {
	// What is installed and not confirmed must not be marked deployed by hand: say
	// which action does what this one cannot.
	sites, err := a.store.ListUnconfirmedInstallations(ctx, tenantID, []string{id}, 1)
	if err != nil {
		return "", err
	}
	if len(sites) == 1 {
		if !time.Now().Before(sites[0].NotAfter) {
			return "The installed certificate has ended, so deploying it again cannot help. Use Renew: it installs a new one.", nil
		}
		return "This certificate is installed already and only its check is missing. Use Retry delivery on its receipt to install it again, or Renew for a new one. The site becomes deployed when a check sees the certificate.", nil
	}
	replacement, err := a.store.ActiveEndpointReplacement(ctx, tenantID, id)
	if err != nil {
		return "", err
	}
	if replacement != "" {
		return "Identity " + replacement + " replaced this one at its destination, so deploying this certificate would put the old one back. Revoke this identity when the replacement is in service.", nil
	}
	cert, found, err := a.store.LatestActiveIdentityCertificate(ctx, tenantID, id)
	if err != nil {
		return "", err
	}
	if !found {
		return "No active certificate is available for this identity. Check the issuance result and any pending agent work before deploying.", nil
	}
	if err := a.resolveRenewalReceipt(ctx, tenantID, &cert); err != nil {
		return "", err
	}
	_, info, err := cert.RetainedPublicCertificate()
	if err != nil {
		return "The stored certificate could not be verified. Check the recorded issuance result before deploying.", nil
	}
	now := time.Now()
	if info.IsCA || now.Before(info.NotBefore) || !now.Before(info.NotAfter) {
		return "Deployment requires a currently valid end-entity certificate. Check its type and validity dates.", nil
	}
	// This transition queues a connector job. It has no access to the
	// requester's private key and cannot attest a manual installation.
	if cert.KeyOrigin == string(custody.OriginRequester) {
		return "The requester holds the private key, so trstctl cannot deploy this certificate on its own, and cannot renew this identity in place. " +
			"Download the public certificate from Certificates, install it where the key was created, then verify the live endpoint. " +
			orchestrator.RequesterKeyNewRequest, nil
	}
	return "", nil
}

// issuingAuthorityFacts explains which CA will sign when this identity moves to
// issued. The dispatcher pins the authority from the identity's
// issuing_authority_* attributes and otherwise falls back to the built-in
// platform CA. That fallback was invisible in the preview: an operator who
// claimed a discovered listener and pressed Issue got a platform-CA
// certificate without ever choosing a CA. The preview now names the authority
// and warns when it is the silent default, so a CA-preserving customer can stop
// before execution and use the endpoint lifecycle wizard instead.
// issuingAuthoritySource is the identity's pinned issuing-authority source, or
// "" when none is pinned (the built-in platform CA issues).
func issuingAuthoritySource(raw json.RawMessage) string {
	var attrs map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &attrs) != nil {
		return ""
	}
	source, _ := attrs["issuing_authority_source"].(string)
	return strings.TrimSpace(source)
}

func issuingAuthorityFacts(raw json.RawMessage) (fact, warning string) {
	const defaultFact = "Issuing authority: the built-in platform CA (trstctl issuing CA) — no CA is pinned on this identity."
	const defaultWarning = "No issuing authority is pinned on this identity, so execution uses the built-in platform CA. " +
		"To issue through an external or private CA, use the endpoint lifecycle wizard or pin the authority before issuing."
	if len(raw) == 0 {
		return defaultFact, defaultWarning
	}
	var attrs map[string]any
	if err := json.Unmarshal(raw, &attrs); err != nil {
		return defaultFact, defaultWarning
	}
	source, _ := attrs["issuing_authority_source"].(string)
	id, _ := attrs["issuing_authority_id"].(string)
	name, _ := attrs["issuing_authority_name"].(string)
	source, id, name = strings.TrimSpace(source), strings.TrimSpace(id), strings.TrimSpace(name)
	if source == "" && id == "" {
		return defaultFact, defaultWarning
	}
	label := name
	if label == "" {
		label = id
	}
	switch source {
	case "external":
		return "Issuing authority: external CA " + label + " (" + source + ":" + id + "), pinned on this identity; no built-in CA is substituted.", ""
	case "private":
		return "Issuing authority: private CA " + label + " (" + source + ":" + id + "), pinned on this identity; no built-in CA is substituted.", ""
	case "platform":
		return "Issuing authority: the built-in platform CA (" + label + "), pinned on this identity.", ""
	default:
		return "Issuing authority: " + source + ":" + id + " is pinned on this identity but is not a supported source; execution refuses rather than substituting a CA.", ""
	}
}

// keyMadeOnTheHost reports whether the destination that this identity is bound to makes the key on the host
// or the appliance and sends only a signing request, so that the control plane never holds the key.
func (a *API) keyMadeOnTheHost(ctx context.Context, tenantID string, identity store.Identity) bool {
	id := boundTargetID(identity)
	if id == "" || a.store == nil {
		return false
	}
	target, err := a.store.GetDeploymentTarget(ctx, tenantID, id)
	if err != nil {
		return false
	}
	return custody.TargetGeneratesKeyOnHost(target.Type, target.Config) || custody.TargetGeneratesKeyOnAppliance(target.Type, target.Config)
}
