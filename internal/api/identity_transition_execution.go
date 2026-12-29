// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"time"
	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/usage"
)

// executeIdentityTransition is the shared issuer authorization and execution
// boundary. Every operator path that issues a lifecycle credential must preserve
// these policy, approval, profile, version and replay checks.
func (a *API) executeIdentityTransition(ctx context.Context, tenantID string, principal authz.Principal, id string, req transitionRequest, idempotencyKey string, reviewed ...endpointBindingPreviewResponse) (int, any, error) {
	state := orchestrator.State(req.To)
	if a.store != nil && (state == orchestrator.StateIssued || state == orchestrator.StateRenewing) {
		ctx = a.store.WithUpcomingReads(ctx, tenantID,
			store.IdentityApprovalTargetRead(tenantID, id), store.IdentityRead(tenantID, id).Times(4),
			store.IdentityInitialIssuanceRead(tenantID, id), store.ControlPlaneKeygenRead(tenantID),
			store.LiveSwitchingIssuanceSubjectRead(tenantID, id))
	}
	identity, targetVersion, err := a.store.IdentityApprovalTarget(ctx, tenantID, id)
	if err != nil {
		return 0, nil, err
	}
	csrPEM := strings.TrimSpace(req.SubjectCSRPEM)
	idempotencyKeyDigest, subjectCSRDigest := identityTransitionAttemptDigests(idempotencyKey, csrPEM)
	if csrPEM != "" {
		if state != orchestrator.StateIssued {
			return 0, nil, a.csrRefusal(ctx, tenantID, id, state)
		}
		if err := a.validateSubjectCSRPEM(ctx, tenantID, csrPEM); err != nil {
			if store.IsBusy(err) {
				// A busy datastore refuses nothing: answer the retryable 503
				// and record no disposition, so the same key can retry.
				return 0, nil, err
			}
			// Persist this exact refusal through the bound recorder. No
			// transition, approval intent or signer/outbox call has run.
			// A lost reply can retry the SAME key and recover this specific
			// disposition; generic 4xx responses do not authorize a new key.
			refused := problem.New(http.StatusBadRequest, err.Error()).
				WithExtension("code", "identity_csr_rejected_before_transition").
				WithExtension("disposition", map[string]any{
					"tenant_id": tenantID, "subject": principal.Subject, "identity_id": id,
					"request_key": idempotencyKey, "subject_csr_sha256": subjectCSRDigest,
					"to": req.To, "reason": req.Reason,
				})
			return http.StatusBadRequest, refused, nil
		}
	}
	// An attempt that ended before it recorded its answer may have made this change
	// already. Doing it again would be refused, or for a renewal that has since finished,
	// would renew a second time.
	if orchestrator.ResumesCommand(ctx) && req.compromise == nil {
		made, err := a.orch.TransitionMadeByKey(ctx, tenantID, id, state, idempotencyKey)
		if err != nil {
			return 0, nil, err
		}
		if made {
			return acceptedTransitionResponse(identity, state)
		}
	}
	_, ok := orchestrator.EventTypeFor(orchestrator.State(identity.Status), state)
	if !ok {
		var err error
		if ok, err = a.renewsUnconfirmed(ctx, tenantID, identity, state); err != nil {
			return 0, nil, err
		}
	}
	if !ok {
		if orchestrator.State(identity.Status) == state {
			if req.compromise != nil {
				return a.replayIdentityKeyCompromise(ctx, tenantID, principal, id,
					req, idempotencyKey, idempotencyKeyDigest, subjectCSRDigest)
			}
			recovered, recoverErr := a.replayConsumedIdentityTransition(ctx, tenantID, id,
				principal.Subject, state, req.Reason, idempotencyKey, csrPEM,
				idempotencyKeyDigest, subjectCSRDigest, req)
			if recoverErr != nil {
				return 0, nil, approvalAPIError(recoverErr)
			}
			if recovered {
				updated, err := a.store.GetIdentity(ctx, tenantID, id)
				if err != nil {
					return 0, nil, err
				}
				return acceptedTransitionResponse(updated, state)
			}
		}
		return 0, nil, a.transitionError(ctx, tenantID, id, orchestrator.State(identity.Status), state)
	}
	if orchestrator.KeyCompromiseNeedsContainment(identity, state, req.Reason) && req.compromise == nil {
		return 0, nil, lifecyclePreviewAPIError(orchestrator.ErrKeyCompromiseContainmentRequired)
	}
	if req.ExpectedVersion != nil && targetVersion != *req.ExpectedVersion {
		return 0, nil, lifecyclePreviewAPIError(orchestrator.ErrStaleLifecyclePreview)
	}
	if needsDeploymentCertificate(identity, state) {
		refusal, err := a.deploymentCertificateRefusal(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		if refusal != "" {
			return 0, nil, errStatus(http.StatusConflict, refusal)
		}
	}
	if refusal := deliveryReceiptRefusal(identity, state); refusal != "" {
		return 0, nil, errStatus(http.StatusConflict, refusal)
	}
	if state == orchestrator.StateRenewing && req.SelectedCertificateID == "" {
		refusal, err := a.nothingToRenew(ctx, tenantID, identity)
		if err != nil {
			return 0, nil, err
		}
		if refusal != "" {
			denial := errStatus(http.StatusConflict, refusal)
			denial.ext = map[string]any{"code": "nothing_to_renew"}
			return 0, nil, denial
		}
	}
	if req.PreviewFingerprint != "" && req.SelectedCertificateID == "" && req.compromise == nil {
		plan, err := a.identityTransitionPlan(ctx, tenantID, id, req)
		if err != nil {
			return 0, nil, err
		}
		if plan.RequestFingerprint != req.PreviewFingerprint {
			return 0, nil, lifecyclePreviewAPIError(orchestrator.ErrStaleLifecyclePreview)
		}
	}
	gate := a.gate
	var selected *store.ReviewedCertificateRenewal
	if req.SelectedCertificateID != "" {
		plan, err := a.identityTransitionPlan(ctx, tenantID, id, req)
		if err != nil {
			return 0, nil, err
		}
		if !plan.Ready || req.ExpectedVersion == nil || plan.ExpectedVersion != *req.ExpectedVersion || req.PreviewFingerprint == "" || req.PreviewFingerprint != plan.RequestFingerprint {
			return 0, nil, errStatus(http.StatusConflict, "the certificate, account or destination changed after this preview, or it is not the latest one; preview the renewal again and send its preview_fingerprint")
		}
		selected = plan.SelectedRenewal
		req.reviewedIdentity = &identity
	}
	// Whether the caller may do this at all comes before what the certificate profile and
	// the CA say about it.
	if refusal := separationRefusal(principal, state, authz.Scope{TenantID: tenantID}); refusal != nil {
		return 0, nil, errStatus(refusal.status, refusal.detail)
	}
	var profileReq orchestrator.ProfileApprovalRequirement
	if (state == orchestrator.StateIssued || state == orchestrator.StateRenewing) && a.orch != nil {
		profileReq, err = a.issuanceProfileRequirement(ctx, tenantID, id, gate.Profile, csrPEM, state)
		if err != nil {
			return 0, nil, err
		}
		if state == orchestrator.StateIssued {
			if err := a.validateIdentityProfileLifetime(ctx, tenantID, identity, profileReq, csrPEM); err != nil {
				return 0, nil, err
			}
		}
		gate = gateWithProfileApproval(gate, profileReq)
	} else if state == orchestrator.StateDeployed && a.orch != nil {
		// A deployment is judged against the profile the identity was issued
		// under, read where issuance recorded it, not the served-path default.
		profileReq, err = a.issuanceProfileRequirement(ctx, tenantID, id, gate.Profile, csrPEM, state)
		if err != nil {
			return 0, nil, err
		}
		gate = gateWithProfileApproval(gate, profileReq)
	} else if state == orchestrator.StateRevoked {
		gate, err = a.revocationGate(ctx, tenantID, identity)
		if err != nil {
			return 0, nil, err
		}
	}
	var issuanceBinding *store.OperationApprovalIssuanceBinding
	if state == orchestrator.StateIssued {
		issuanceBinding = profileReq.IssuanceBinding()
	}
	if len(reviewed) > 0 && (!reflect.DeepEqual(issuanceBinding, reviewed[0].Issuance) || gate.RequireApproval != reviewed[0].ApprovalRequired) {
		return 0, nil, errStatus(http.StatusConflict, "endpoint certificate profile or approval policy changed after review; build a fresh preview with a new request key")
	}
	if issuanceBinding != nil {
		// A244: an issuance approval also binds where the certificate goes and
		// which authority issues it.
		if err := a.bindApprovalDestination(ctx, tenantID, identity, issuanceBinding); err != nil {
			return 0, nil, err
		}
	}
	evidenceRefs, err := identityTransitionApprovalEvidence(idempotencyKeyDigest, subjectCSRDigest, gate.Profile, issuanceBinding)
	if err != nil {
		return 0, nil, err
	}
	if selected != nil {
		if selected.Profile != *profileReq.IssuanceBinding() || selected.ApprovalRequired != gate.RequireApproval {
			return 0, nil, errStatus(http.StatusConflict, "renewal policy changed during review")
		}
		ref, err := selected.EvidenceRef()
		if err != nil {
			return 0, nil, err
		}
		evidenceRefs = append(evidenceRefs, ref, selectedRenewalRequestEvidence(req))
	}
	if req.reviewedIdentity != nil {
		raw, err := json.Marshal(req.reviewedIdentity)
		if err != nil {
			return 0, nil, err
		}
		evidenceRefs = append(evidenceRefs, "identity_snapshot_sha256:"+crypto.SHA256Hex(raw))
	}
	if req.compromise != nil {
		raw, err := json.Marshal(req.compromise)
		if err != nil {
			return 0, nil, err
		}
		evidenceRefs = append(evidenceRefs, "key_compromise_host_intent_sha256:"+crypto.SHA256Hex(raw))
	}

	// Validate every part of the operation before creating an approval request.
	// An invalid transition/CSR/quota denial is not genuine work for a reviewer.
	if state == orchestrator.StateIssued {
		// MTR-D1: a new certificate counts against the tenant's current
		// certificates, so the predecessors renewals leave behind never fill
		// the cap; a renewal does not pass through here.
		if err := usage.AllowCreate(ctx, tenantID, usage.MeterCertificatesCurrent); err != nil {
			if errors.Is(err, usage.ErrQuotaExhausted) {
				return 0, nil, errStatusFrom(http.StatusTooManyRequests, err)
			}
			return 0, nil, err
		}
	}

	var resourceAttrs map[string]string
	if a.gate.ABAC != nil {
		resourceAttrs, err = a.identityABACResourceAttrs(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		resourceAttrs["transition.to"] = req.To
	}
	gateCtx := ctx
	if csrPEM != "" {
		gateCtx = contextWithCSR(ctx, []byte(csrPEM))
	}
	var facts []string
	if gate.RequireApproval && (issuanceBinding != nil || state == orchestrator.StateRenewing) {
		var names []string
		if facts, names, err = a.furtherNamesAsked(ctx, tenantID, identity, state, profileReq.ProtectedBy); err != nil {
			return 0, nil, err
		}
		evidenceRefs = append(evidenceRefs, names...)
	}
	authority, err := gate.checkWithApproval(gateCtx, principal, tenantID, id, state, resourceAttrs, &ApprovalIntent{
		ResourceKind: "identity", ResourceID: id, ResourceName: identity.Name,
		FromState: identity.Status, ToState: req.To, TargetVersion: targetVersion,
		Reason: req.Reason, EvidenceRefs: evidenceRefs, Facts: facts,
	})
	if err != nil {
		var ge *gateError
		if errors.As(err, &ge) {
			if csrPEM != "" && ge.approval != nil && ge.approval.RequestID != "" && a.orch != nil {
				// The approver reads the names, key and lifetime from this request.
				if err := a.orch.AttachApprovalCSR(ctx, tenantID, ge.approval.RequestID, csrPEM); err != nil {
					return 0, nil, err
				}
			}
			if ge.approval != nil && profileReq.ProtectedBy != "" {
				ge.detail += ". " + profileReq.ProtectedBy
			}
			denial := errStatus(ge.status, ge.detail)
			denial.ext = approvalRefusalExtension("identity_approval_required", ge.approval, map[string]any{"identity_id": id})
			return 0, nil, denial
		}
		return 0, nil, err
	}
	start := time.Now()
	var terr error
	var containmentReceipt store.ConnectorDeliveryReceipt
	if selected != nil {
		var use *store.OperationApprovalUse
		if authority != nil {
			use = &store.OperationApprovalUse{RequestID: authority.RequestID, IntentDigest: authority.IntentDigest, Requester: authority.Requester,
				ResourceKind: authority.ResourceKind, ResourceID: authority.ResourceID, Action: authority.Action, FromState: authority.FromState,
				ToState: authority.ToState, TargetVersion: authority.TargetVersion, RequiredApprovals: authority.RequiredApprovals, Reason: authority.Reason,
				EvidenceRefs: append([]string(nil), authority.EvidenceRefs...), Issuance: authority.Issuance}
		}
		terr = a.orch.RenewReviewedCertificate(ctx, tenantID, identity, req.Reason, idempotencyKey, req.ExpectedVersion, selected, use)
	} else if req.compromise != nil {
		if authority != nil {
			containmentReceipt, terr = a.orch.TransitionKeyCompromiseWithApproval(ctx,
				tenantID, id, idempotencyKey, req.ExpectedVersion, *req.compromise,
				store.OperationApprovalUse{
					RequestID: authority.RequestID, IntentDigest: authority.IntentDigest,
					Requester: authority.Requester, ResourceKind: authority.ResourceKind,
					ResourceID: authority.ResourceID, Action: authority.Action,
					FromState: authority.FromState, ToState: authority.ToState,
					TargetVersion: authority.TargetVersion, RequiredApprovals: authority.RequiredApprovals,
					Reason: authority.Reason, EvidenceRefs: append([]string(nil), authority.EvidenceRefs...),
					Issuance: authority.Issuance,
				})
		} else {
			containmentReceipt, terr = a.orch.TransitionKeyCompromise(ctx, tenantID, id,
				idempotencyKey, req.ExpectedVersion, *req.compromise)
		}
	} else if authority != nil {
		terr = a.orch.TransitionWithSubjectCSRAndApprovalAtVersion(ctx, tenantID, id, state,
			req.Reason, idempotencyKey, csrPEM, store.OperationApprovalUse{
				RequestID: authority.RequestID, IntentDigest: authority.IntentDigest,
				Requester: authority.Requester, ResourceKind: authority.ResourceKind,
				ResourceID: authority.ResourceID, Action: authority.Action,
				FromState: authority.FromState, ToState: authority.ToState,
				TargetVersion: authority.TargetVersion, RequiredApprovals: authority.RequiredApprovals,
				Reason: authority.Reason, EvidenceRefs: append([]string(nil), authority.EvidenceRefs...),
				Issuance: authority.Issuance,
			}, req.ExpectedVersion, req.reviewedIdentity)
	} else {
		terr = a.orch.TransitionWithSubjectCSRAtIdentitySnapshot(ctx, tenantID, id, state, req.Reason, idempotencyKey, csrPEM, req.ExpectedVersion, req.reviewedIdentity, issuanceBinding)
	}
	if feature, action, ok := transitionFeatureAction(state); ok {
		a.observeFeature(feature, action, start, terr)
	}
	if terr != nil {
		return 0, nil, lifecyclePreviewAPIError(approvalAPIError(terr))
	}
	updated, err := a.store.GetIdentity(ctx, tenantID, id)
	if err != nil {
		return 0, nil, err
	}
	if req.compromise != nil {
		revocation, _, err := a.orch.KeyCompromiseStatus(ctx, tenantID, id, idempotencyKey)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusAccepted, keyCompromiseResult{
			Identity:    toIdentityResponse(updated),
			Revocation:  revocation,
			Containment: toConnectorDeliveryResponse(containmentReceipt),
		}, nil
	}
	return acceptedTransitionResponse(updated, state)
}

// A replay of acceptance is a receipt for the original request. Fetch the
// identity or the exact issuance result to learn how the worker finished.
func acceptedTransitionResponse(updated store.Identity, state orchestrator.State) (int, any, error) {
	if state == orchestrator.StateIssued {
		return http.StatusOK, acceptedIssuanceResponse(updated), nil
	}
	return http.StatusOK, toIdentityResponse(updated), nil
}

func acceptedIssuanceResponse(updated store.Identity) identityResponse {
	response := toIdentityResponse(updated)
	if updated.NeedsIssuanceEvidence() {
		response.Status = store.IdentityIssuing
		response.InventoryState = store.IdentityIssuing
	}
	return response
}

// csrRefusal answers a certificate request sent with a transition that takes none.
// For a renewal of an identity whose requester holds the key, that is the whole
// story: a renewal in place has no key to sign with, and the answer says what to do.
func (a *API) csrRefusal(ctx context.Context, tenantID, id string, to orchestrator.State) error {
	if to == orchestrator.StateRenewing && a.requesterHoldsKey(ctx, tenantID, id) {
		return errStatus(http.StatusBadRequest, orchestrator.RequesterKeyRenewal)
	}
	if to == orchestrator.StateRenewing {
		return errStatus(http.StatusBadRequest, "a renewal in place takes no certificate request; send the transition to renewing without subject_csr_pem")
	}
	return errStatus(http.StatusBadRequest, "subject_csr_pem is only meaningful on a transition to issued")
}

// transitionError is the refusal of a transition the state machine does not allow.
// A renewal of an identity whose requester holds the key says why it cannot work.
func (a *API) transitionError(ctx context.Context, tenantID, id string, from, to orchestrator.State) error {
	return &orchestrator.TransitionError{IdentityID: id, From: from, To: to,
		RequesterKey: to == orchestrator.StateRenewing && a.requesterHoldsKey(ctx, tenantID, id)}
}

// requesterHoldsKey reports whether the identity's newest active certificate has
// a private key that its requester made and kept.
func (a *API) requesterHoldsKey(ctx context.Context, tenantID, id string) bool {
	cert, found, err := a.store.LatestActiveIdentityCertificate(ctx, tenantID, id)
	return err == nil && found && cert.KeyOrigin == string(custody.OriginRequester)
}
