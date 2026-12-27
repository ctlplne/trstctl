// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"net/http"

	"trstctl.com/trstctl/internal/store"
)

// continuedInstall is the failed first installation that a request to enroll the same name
// on the same destination takes up again, instead of being refused as set up already.
type continuedInstall struct {
	Identity store.Identity
	TargetID string
}

// installDestination is the part of a destination's settings that says which files of which
// host it writes.
type installDestination struct {
	Agent    string `json:"required_agent_id"`
	CertPath string `json:"cert_path"`
}

func (a *API) continuedInstall(ctx context.Context, tenantID string, req endpointBindingRequest) (continuedInstall, bool, error) {
	var none continuedInstall
	if req.PoolIdentityID != "" || req.ReplaceIdentityID != "" {
		return none, false, nil
	}
	identity, found, err := a.store.FindIdentityByName(ctx, tenantID, req.IdentityName)
	if err != nil || !found || identity.Name != req.IdentityName || identity.Status != "issued" {
		return none, false, err
	}
	if _, failed, err := a.store.FailedHostInstall(ctx, tenantID, identity.ID); err != nil || !failed {
		return none, false, err
	}
	bound := identityDeploymentTargetID(identity)
	target, err := a.store.GetDeploymentTarget(ctx, tenantID, bound)
	if store.IsNotFound(err) {
		return none, false, nil
	}
	if err != nil {
		return none, false, err
	}
	same := req.TargetID == bound
	if req.Target != nil && req.Target.Connector == target.Type {
		var asked, has installDestination
		same = json.Unmarshal(req.Target.Config, &asked) == nil && json.Unmarshal(target.Config, &has) == nil && asked == has
	}
	if !same {
		return none, false, errStatus(http.StatusConflict, req.IdentityName+" is set up already for the destination "+target.Name+
			", and its installation failed there. Choose that destination to continue it, or choose Try again on the installation. Nothing was queued or changed")
	}
	if !identityAsks(identity, req) {
		return none, false, errStatus(http.StatusConflict, req.IdentityName+" is set up already for this destination with another owner, CA, rule or key, "+
			"and its installation failed there. Choose Try again on the installation, or retire it first and enroll the site anew. Nothing was queued or changed")
	}
	return continuedInstall{Identity: identity, TargetID: bound}, true, nil
}

// identityAsks reports whether the request names what the identity was accepted with.
func identityAsks(identity store.Identity, req endpointBindingRequest) bool {
	var attrs struct {
		Source    string `json:"issuing_authority_source"`
		ID        string `json:"issuing_authority_id"`
		Profile   string `json:"profile_name"`
		Algorithm string `json:"subject_key_algorithm"`
	}
	return json.Unmarshal(identity.Attributes, &attrs) == nil && identity.OwnerID == req.OwnerID &&
		attrs.Source == req.Issuer.Source && attrs.ID == req.Issuer.ID &&
		(req.ProfileName == "" || req.ProfileName == attrs.Profile) &&
		(req.SubjectKeyAlgorithm == "" || req.SubjectKeyAlgorithm == attrs.Algorithm)
}

// continueInstall takes up a failed first installation under the accepted request: the
// same review, the same question, then another try of the job.
func (a *API) continueInstall(ctx context.Context, tenantID string, req endpointBindingRequest, key string,
	continued continuedInstall) (endpointBindingResponse, endpointEnrollmentPrepared, error) {
	var none endpointBindingResponse
	var prepared endpointEnrollmentPrepared
	preview, err := a.endpointBindingPreview(ctx, tenantID, req)
	if err != nil {
		return none, prepared, err
	}
	if !preview.Ready {
		return none, prepared, unansweredDestination(preview.DestinationCertificate)
	}
	if req.PreviewFingerprint != preview.RequestFingerprint {
		return none, prepared, errStatus(http.StatusConflict, "this destination changed after your review; review the request again. Nothing was queued or changed")
	}
	if a.firstIssuanceRetry == nil {
		return none, prepared, errStatus(http.StatusServiceUnavailable, "issuance recovery is not configured")
	}
	if err := a.recordDestinationAnswer(ctx, tenantID, key, req, continued.TargetID, preview.DestinationCertificate); err != nil {
		return none, prepared, err
	}
	if _, err := a.firstIssuanceRetry.RetryFirstIssuance(ctx, tenantID, continued.Identity.ID, "", key, endpointBindingReason(req)); err != nil {
		return none, prepared, errStatusFrom(http.StatusConflict, err)
	}
	target, err := a.store.GetDeploymentTarget(ctx, tenantID, continued.TargetID)
	if err != nil {
		return none, prepared, err
	}
	prepared = endpointEnrollmentPrepared{Identity: continued.Identity, Target: target}
	return endpointBindingResponse{Identity: acceptedIssuanceResponse(continued.Identity),
		Target: toDeploymentTargetResponse(target), Issuer: preview.Issuer, PreviewFingerprint: preview.RequestFingerprint,
		QueuedLifecycleIntents: []string{"ca.issue", "connector.deploy"}, RenewalIntent: "ca.renew"}, prepared, nil
}
