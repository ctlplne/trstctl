// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

type identityProfileRequest struct {
	ProfileName string `json:"profile_name"`
	Reason      string `json:"reason"`
	Preview     bool   `json:"preview,omitempty"`
}

type identityProfileResponse struct {
	IdentityID          string   `json:"identity_id"`
	Name                string   `json:"name"`
	Preview             bool     `json:"preview"`
	PreviousProfileName string   `json:"previous_profile_name,omitempty"`
	ProfileName         string   `json:"profile_name"`
	Changed             bool     `json:"changed"`
	ApprovalRequired    bool     `json:"approval_required"`
	EffectiveTTLSeconds int64    `json:"effective_ttl_seconds"`
	Steps               []string `json:"steps"`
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
		if !req.Preview {
			if err := a.orch.ChangeIdentityProfile(ctx, tenantID, identity, req.ProfileName, req.Reason); err != nil {
				if errors.Is(err, orchestrator.ErrInvalidTransition) {
					return 0, nil, errWithStatus(http.StatusConflict, err)
				}
				return 0, nil, err
			}
		}
		return http.StatusOK, resp, nil
	})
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
