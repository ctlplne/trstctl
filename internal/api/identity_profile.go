// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type identityProfileRequest struct {
	ProfileName string `json:"profile_name"`
	Reason      string `json:"reason"`
	Preview     bool   `json:"preview,omitempty"`
}

type identityProfileResponse struct {
	IdentityID          string `json:"identity_id"`
	Name                string `json:"name"`
	Preview             bool   `json:"preview"`
	PreviousProfileName string `json:"previous_profile_name,omitempty"`
	ProfileName         string `json:"profile_name"`
	Changed             bool   `json:"changed"`
	ApprovalRequired    bool   `json:"approval_required"`
	// ChangeApprovalRequired says that the change itself waits for a second person,
	// because the present profile or the deployment asks for approval.
	ChangeApprovalRequired bool     `json:"change_approval_required"`
	EffectiveTTLSeconds    int64    `json:"effective_ttl_seconds"`
	Steps                  []string `json:"steps"`
}

// changeIdentityProfile is the reviewed command that gives an identity the certificate
// profile its issuance and renewals follow. With preview true it says what would change and
// writes nothing. The certificate that is valid now stays; the next issuance or renewal
// follows the new profile.
//
//trstctl:mutation
func (a *API) changeIdentityProfile(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	identityID := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req identityProfileRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		req.ProfileName, req.Reason = strings.TrimSpace(req.ProfileName), strings.TrimSpace(req.Reason)
		if req.ProfileName == "" || req.Reason == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "name the certificate profile and say why the identity changes to it")
		}
		identity, err := a.store.GetIdentity(ctx, tenantID, identityID)
		if err != nil {
			return 0, nil, err
		}
		current, err := a.orch.IdentityProfileName(ctx, tenantID, identity)
		if err != nil {
			return 0, nil, err
		}
		requirement, err := a.orch.ProfileApprovalRequirementByName(ctx, tenantID, req.ProfileName)
		if err != nil {
			return 0, nil, err
		}
		if err := a.validateIdentityAgainstProfile(ctx, tenantID, identity, requirement); err != nil {
			return 0, nil, err
		}
		resp := identityProfileResponse{IdentityID: identity.ID, Name: identity.Name, Preview: req.Preview, PreviousProfileName: current,
			ProfileName: req.ProfileName, Changed: current != req.ProfileName, ApprovalRequired: requirement.RequiresApproval,
			EffectiveTTLSeconds: requirement.EffectiveTTLSeconds, Steps: []string{}}
		if !resp.Changed {
			resp.Steps = append(resp.Steps, "The identity follows this profile already. Nothing changes.")
			return http.StatusOK, resp, nil
		}
		resp.Steps = append(resp.Steps, "The next issuance and every renewal follow the profile "+req.ProfileName+".",
			"The certificate that is valid now stays until it is renewed or revoked.")
		review, err := a.presentProfileAsksForReview(ctx, tenantID, identity)
		if err != nil {
			return 0, nil, err
		}
		why := "because the present profile or the deployment asks for approval."
		if !review && identity.Status != string(orchestrator.StateRequested) {
			// A renewal at its set time asks nobody for the names that the identity has. How long
			// they last and what they are for would otherwise change without a second person.
			sites, err := a.orch.ProtectedSites(ctx, tenantID, changeRequester(ctx), identity.ID)
			if err != nil {
				return 0, nil, err
			}
			if review = len(sites) > 0; review {
				why = "because of the names on its certificate. " + sites[0].Why
			}
		}
		if review {
			resp.ChangeApprovalRequired = true
			resp.Steps = append(resp.Steps, "Somebody else must approve this change before it applies, "+why)
		}
		if !req.Preview {
			var use *store.OperationApprovalUse
			if review {
				if use, err = a.authorizeIdentityProfileChange(ctx, tenantID, identity, current, requirement, req.Reason); err != nil {
					return 0, nil, err
				}
			}
			if err := a.orch.ChangeIdentityProfile(ctx, tenantID, identity, current, req.ProfileName, req.Reason, use); err != nil {
				if errors.Is(err, orchestrator.ErrInvalidTransition) {
					return 0, nil, errWithStatus(http.StatusConflict, err)
				}
				return 0, nil, err
			}
		}
		return http.StatusOK, resp, nil
	})
}

// presentProfileAsksForReview reports whether the profile an identity follows
// now, or the deployment, gives a second person a say in its certificates. The
// profile decides that, so a change of the profile needs the same say.
func (a *API) presentProfileAsksForReview(ctx context.Context, tenantID string, identity store.Identity) (bool, error) {
	if a.gate.RequireApproval {
		return true, nil
	}
	revocation, err := a.orch.RevocationRequiresApproval(ctx, tenantID, identity, a.gate.Profile)
	if err != nil || revocation {
		return revocation, err
	}
	// The chosen rule by itself: a rule that protects names holds them whichever rule the
	// identity follows, so leaving for another rule takes nothing from it.
	issuance, err := a.selectedIssuanceRequirement(ctx, tenantID, identity.ID, a.gate.Profile)
	var inactive *orchestrator.ProfileNotActiveError
	if errors.As(err, &inactive) {
		return true, nil // a retired profile must not end its own review
	}
	if errors.Is(err, errRuleNotChosen) {
		return false, nil // there is no present rule; this is the choice of the first one
	}
	return issuance.RequiresApproval, err
}

// identityProfileEndedApproval are the states of a request that can no longer be
// used, so the same change asks again.
var identityProfileEndedApproval = map[ApprovalDisposition]bool{
	ApprovalDispositionConsumed: true, ApprovalDispositionExpired: true, ApprovalDispositionSuperseded: true,
}

// authorizeIdentityProfileChange returns the approval of exactly this change: the
// identity, the old and the new profile, and the reason. Without one it records
// the request and refuses with its ID.
func (a *API) authorizeIdentityProfileChange(ctx context.Context, tenantID string, identity store.Identity, from string,
	to orchestrator.ProfileApprovalRequirement, reason string) (*store.OperationApprovalUse, error) {
	exact, ok := a.gate.Checker.(ExactApprovalChecker)
	if !ok {
		return nil, errStatus(http.StatusForbidden, "this change needs approval, and no approval store is configured")
	}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	if principal.Subject == "" {
		return nil, errStatus(http.StatusUnauthorized, "an authenticated requester is required")
	}
	before := projections.IdentityProfileApprovalState(from)
	intent := ApprovalIntent{
		TenantID: tenantID, ResourceKind: "identity_profile", ResourceID: identity.ID, ResourceName: identity.Name,
		Action: "change", Requester: principal.Subject, FromState: before, ToState: to.ProfileName, Reason: reason,
		EvidenceRefs: []string{"identity:" + identity.ID, "profile-from:" + before, "profile-to:" + to.ProfileName,
			"profile-to-sha256:" + to.ProfileSpecDigest},
	}
	// A used or lapsed request stays on record. The next one names it, so that the
	// same change can be asked for again.
	for range 64 {
		authority, approved, why := exact.AuthorizeApproval(ctx, intent)
		if authority.Failure != nil {
			return nil, authority.Failure
		}
		if identityProfileEndedApproval[authority.Disposition] {
			intent.EvidenceRefs = append(intent.EvidenceRefs[:4:4], "after-request:"+authority.RequestID)
			continue
		}
		if !approved || authority.Disposition != ApprovalDispositionApproved {
			if why == "" {
				why = "this profile change awaits distinct approval"
			}
			refusal := errStatus(http.StatusForbidden, fmt.Sprintf("dual control: approval_required:identity_profile request_id=%s intent_digest=%s: %s",
				authority.RequestID, authority.IntentDigest, why))
			refusal.ext = approvalRefusalExtension("identity_profile_approval_required", &authority, map[string]any{"intent_digest": authority.IntentDigest})
			return nil, refusal
		}
		return &store.OperationApprovalUse{
			RequestID: authority.RequestID, IntentDigest: authority.IntentDigest, Requester: authority.Requester,
			ResourceKind: authority.ResourceKind, ResourceID: authority.ResourceID, Action: authority.Action,
			FromState: authority.FromState, ToState: authority.ToState, TargetVersion: authority.TargetVersion,
			RequiredApprovals: authority.RequiredApprovals, Reason: authority.Reason, EvidenceRefs: authority.EvidenceRefs,
		}, nil
	}
	return nil, errStatus(http.StatusConflict, "this change has been asked for too often; give another reason")
}

// refuseReviewDroppedByBinding keeps a new destination or a replacement from
// putting a site under a profile without review while the present profile of the
// identity it continues asks for one. Changing that profile is itself reviewed.
func (a *API) refuseReviewDroppedByBinding(ctx context.Context, tenantID, sourceIdentityID string, next orchestrator.ProfileApprovalRequirement) error {
	if sourceIdentityID == "" || a.gate.RequireApproval || next.RequiresApproval {
		return nil
	}
	if next.ProfileName == "" && a.gate.Profile != "" {
		served, err := a.orch.ProfileApprovalRequirementByName(ctx, tenantID, a.gate.Profile)
		if err != nil || served.RequiresApproval {
			return err
		}
	}
	source, err := a.store.GetIdentity(ctx, tenantID, sourceIdentityID)
	if err != nil {
		return err
	}
	review, err := a.presentProfileAsksForReview(ctx, tenantID, source)
	if err != nil || !review {
		return err
	}
	return errStatus(http.StatusConflict, "the present profile of this identity asks for approval, and the one that this destination would use does not. "+
		"Choose a profile that asks for approval, or change the profile of the identity first; that change waits for approval")
}

// validateIdentityAgainstProfile refuses a profile that the identity's next renewal would be
// refused by: its name, key kind or lifetime against the new rule. The change then fails now,
// with the reason, and not on the day the certificate is renewed.
func (a *API) validateIdentityAgainstProfile(ctx context.Context, tenantID string, identity store.Identity, requirement orchestrator.ProfileApprovalRequirement) error {
	if identity.Kind != store.KindX509Certificate && identity.Kind != "x509" {
		return nil
	}
	var attrs struct {
		Source    string `json:"issuing_authority_source"`
		Authority string `json:"issuing_authority_id"`
		Algorithm string `json:"subject_key_algorithm"`
	}
	if len(identity.Attributes) > 0 {
		if err := json.Unmarshal(identity.Attributes, &attrs); err != nil {
			return err
		}
	}
	issuer := endpointIssuerSummary{Source: attrs.Source, ID: attrs.Authority}
	return a.validateEndpointProfileMetadata(ctx, tenantID, []string{identity.Name}, issuer, requirement, attrs.Algorithm)
}
