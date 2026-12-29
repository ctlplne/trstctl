// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"time"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/ca/digicert"
	"trstctl.com/trstctl/internal/ca/sectigo"
	"trstctl.com/trstctl/internal/connector/native/fileaccess"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// Retain the reviewed inputs before creating anything. A second durable stage
// retains the resulting identity/version before asking for issuance approval.
// Retrying the same request can therefore wait for approval without duplicate
// binding events or a second approval intent. The full prepared identity is
// checked at issuance because metadata edits do not advance lifecycle versions.
type endpointEnrollmentSnapshot struct {
	Preview    endpointBindingPreviewResponse
	IdentityID string
	TargetID   string
	Replaced   store.Identity
	PoolDigest string `json:",omitempty"`
}

func (req endpointBindingRequest) poolMember(revision string) orchestrator.EndpointPoolMember {
	return orchestrator.EndpointPoolMember{SourceID: req.PoolIdentityID, Name: req.IdentityName, TargetID: req.TargetID, Revision: revision, OwnerID: req.OwnerID, IssuerSource: req.Issuer.Source, IssuerID: req.Issuer.ID, Profile: req.ProfileName, Algorithm: req.SubjectKeyAlgorithm}
}

type endpointEnrollmentPrepared struct {
	Identity store.Identity
	Version  uint64
	Target   store.DeploymentTarget
}

func (a *API) endpointIssuanceRequirement(ctx context.Context, tenantID string, existing *identityResponse, selectedProfile string, newNames ...string) (orchestrator.ProfileApprovalRequirement, error) {
	if existing != nil {
		req, err := a.orch.ProfileApprovalRequirement(ctx, tenantID, existing.ID)
		if err != nil {
			return req, err
		}
		if req.ProfileName == "" && selectedProfile != "" {
			// An identity without a profile takes the one named now.
			return a.orch.ProfileApprovalRequirementByName(ctx, tenantID, selectedProfile)
		}
		if req.ProfileName == "" {
			req, err = a.issuanceProfileRequirement(ctx, tenantID, existing.ID, a.gate.Profile, "", "")
			if err != nil {
				return req, err
			}
		}
		if selectedProfile != "" && selectedProfile != req.ProfileName {
			return orchestrator.ProfileApprovalRequirement{}, errStatus(http.StatusConflict, "the existing identity follows the certificate profile "+req.ProfileName+", not "+selectedProfile+". Change its profile first with 'trstctl-cli identities profile "+fileaccess.ShellWord(existing.ID)+"' (or leave the profile field empty to keep "+req.ProfileName+"), then preview again")
		}
		return req, nil
	}
	if selectedProfile == "" {
		selectedProfile = a.gate.Profile
	}
	selectedProfile, err := a.ruleForUnnamedRequest(ctx, tenantID, selectedProfile)
	if err != nil {
		return orchestrator.ProfileApprovalRequirement{}, err
	}
	req, err := a.orch.ProfileApprovalRequirementByName(ctx, tenantID, selectedProfile)
	if err != nil {
		return req, err
	}
	return req, a.protectNames(ctx, tenantID, &req, profile.AskedFromNames(newNames...), false)
}

// refuseUnboundEndpointIssuance takes, at the review, the policy decision that enrolling
// takes later when no certificate profile is bound: a review that passes and an enrollment
// that the policy then refuses is a wasted approval.
func (a *API) refuseUnboundEndpointIssuance(ctx context.Context, tenantID, identityID string, requirement orchestrator.ProfileApprovalRequirement) error {
	gate := gateWithProfileApproval(a.gate, requirement)
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	if !ok || gate.Policy == nil || gate.Profile != "" {
		return nil
	}
	gate.ABAC, gate.RequireApproval = nil, false
	err := gate.check(ctx, principal, tenantID, identityID, orchestrator.StateIssued, nil)
	var refused *gateError
	if errors.As(err, &refused) {
		return errStatus(refused.status, refused.detail+". Name a certificate profile in profile_name, then preview again")
	}
	return err
}

func (a *API) validateEndpointProfileMetadata(ctx context.Context, tenantID string, dnsNames []string, issuer endpointIssuerSummary, requirement orchestrator.ProfileApprovalRequirement, subjectAlgorithm ...string) error {
	if requirement.ProfileName == "" {
		return nil
	}
	record, err := a.store.GetProfileVersion(ctx, tenantID, requirement.ProfileName, requirement.ProfileVersion)
	if err != nil {
		return err
	}
	if record.ID != requirement.ProfileID || store.ProfileSpecDigest(record.Spec) != requirement.ProfileSpecDigest {
		return errStatus(http.StatusConflict, "endpoint certificate profile changed during preview; preview again")
	}
	var policy profile.CertificateProfile
	if err := json.Unmarshal(record.Spec, &policy); err != nil {
		return fmt.Errorf("decode endpoint certificate profile: %w", err)
	}
	policy.Name, policy.Version = record.Name, record.Version
	request := profile.Request{Protocol: "api", DNSNames: dnsNames, TTL: time.Duration(requirement.EffectiveTTLSeconds) * time.Second}
	validate := policy.ValidateRequestMetadata
	if len(subjectAlgorithm) > 0 && subjectAlgorithm[0] != "" {
		request.KeyAlgorithm = subjectAlgorithm[0]
		if request.KeyAlgorithm == string(crypto.ECDSAP256) {
			request.KeyAlgorithm, request.KeyBits = "ECDSA", 256
		}
		validate = policy.Validate
	}
	if err := validate(request); err != nil {
		return errStatus(http.StatusUnprocessableEntity, err.Error()+"; choose a certificate profile that permits this endpoint before authorizing issuance; nothing was queued")
	}
	// An authority with whole-day terms is asked before the order, not after.
	wholeDays := map[string]func(time.Duration) error{"digicert": digicert.ValidateValidity, "sectigo": sectigo.ValidateValidity}
	if check := wholeDays[issuer.Type]; issuer.Source == endpointIssuerExternal && check != nil {
		if err := check(request.TTL); err != nil {
			return errStatusFrom(http.StatusUnprocessableEntity, err)
		}
	}
	if err := validateProfileSigningLifetime(record.Name, request.TTL, issuer.Source); err != nil {
		return err
	}
	return validateUnattendedRenewalLifetime(record.Name, request.TTL, issuer.Source)
}

// endpointIssuanceRefusal asks, before anything is created, what the issuance
// of this binding would refuse: the caller's authority to issue, and a subject
// key that the control plane may not make for this organization. A refusal
// after the identity and destination were written would leave both behind.
func (a *API) endpointIssuanceRefusal(ctx context.Context, tenantID string, target endpointBindingTargetSummary, existing *identityResponse) error {
	p, _ := ctx.Value(principalCtxKey).(authz.Principal)
	if refusal := separationRefusal(p, orchestrator.StateIssued, authz.Scope{TenantID: tenantID}); refusal != nil {
		return errStatus(refusal.status, refusal.detail)
	}
	if custody.TargetGeneratesKeyOnHost(target.Connector, target.Config) ||
		existing != nil && existing.Status != string(orchestrator.StateRequested) {
		return nil
	}
	probe := store.Identity{Status: string(orchestrator.StateRequested)}
	if existing != nil {
		probe.ID, probe.Attributes = existing.ID, existing.Attributes
	}
	if err := a.orch.ControlPlaneKeygenRefusal(ctx, tenantID, probe, ""); err != nil {
		if errors.Is(err, orchestrator.ErrControlPlaneKeygenOff) {
			return errWithStatus(http.StatusConflict, err)
		}
		return err
	}
	return nil
}

func requireEndpointIssuancePermission(ctx context.Context, tenantID string) error {
	p, _ := ctx.Value(principalCtxKey).(authz.Principal)
	if !p.Can(authz.CertsIssue, authz.Scope{TenantID: tenantID}) {
		return errStatus(http.StatusForbidden, "endpoint enrollment issues a certificate and requires certs:issue as well as connectors:write; nothing was changed")
	}
	return nil
}

//trstctl:mutation
func (a *API) createEndpointBinding(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Idempotency-Key")
	a.mutateDurable(w, r, key, func(ctx context.Context, tenantID string) (int, any, error) {
		if err := requireEndpointIssuancePermission(ctx, tenantID); err != nil {
			return 0, nil, err
		}
		req, err := decodeEndpointBindingRequest(r)
		if err != nil {
			return 0, nil, err
		}
		out, _, err := a.bindEndpoint(ctx, tenantID, req, key)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, out, nil
	})
}

// bindEndpoint creates one reviewed binding under its idempotency key, with every check
// of the ordinary command. When the command stops after preparing the identity, for
// example to wait for an approval, the prepared identity and destination are returned
// with the error so that a caller can show where it stopped.
func (a *API) bindEndpoint(ctx context.Context, tenantID string, req endpointBindingRequest, key string) (endpointBindingResponse, endpointEnrollmentPrepared, error) {
	var none endpointBindingResponse
	var prepared endpointEnrollmentPrepared
	if req.Target != nil {
		// A235-L2: an inline destination's references, as for a target.
		if err := a.requireSecretReferencesReadIn(ctx, tenantID, "target.config", req.Target.Config); err != nil {
			return none, prepared, err
		}
	}
	if continued, found, err := a.continuedInstall(ctx, tenantID, req); err != nil {
		return none, prepared, err
	} else if found {
		return a.continueInstall(ctx, tenantID, req, key, continued)
	}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	requestJSON, err := json.Marshal(struct {
		Subject string
		Request endpointBindingRequest
	}{principal.Subject, req})
	if err != nil {
		return none, prepared, err
	}
	binding := crypto.SHA256Hex(requestJSON)
	keyDigest := crypto.SHA256Hex([]byte(key))
	snapshot, err := a.endpointEnrollmentSnapshot(ctx, tenantID, keyDigest, binding, req)
	if err != nil {
		return none, prepared, err
	}
	prepared, err = a.prepareEndpointEnrollment(ctx, tenantID, keyDigest, binding, req, snapshot)
	if err != nil {
		return none, prepared, err
	}
	identity := prepared.Identity
	if identity.Status == string(orchestrator.StateRequested) {
		// The identity's immutable issued transition proves the exact raw
		// request key even after the HTTP result was lost and the worker
		// advanced its lifecycle. This branch only recovers a receipt.
		_, acceptedErr := a.store.GetIdentityIssuanceResult(ctx, tenantID, identity.ID, key)
		if acceptedErr != nil {
			if !store.IsNotFound(acceptedErr) {
				return none, prepared, acceptedErr
			}
			if err := a.validateEndpointEnrollmentSnapshot(ctx, tenantID, req, snapshot); err != nil {
				return none, prepared, err
			}
			transition := transitionRequest{To: string(orchestrator.StateIssued), Reason: endpointBindingReason(req), ExpectedVersion: &prepared.Version, reviewedIdentity: &prepared.Identity}
			if _, _, err := a.executeIdentityTransition(ctx, tenantID, principal, identity.ID, transition, key, snapshot.Preview); err != nil {
				return none, prepared, err
			}
		}
		// Return the accepted command snapshot, independent of how quickly
		// background issuance updates validity or deployment metadata.
		identity.Status = string(orchestrator.StateIssued)
	} else if snapshot.Preview.ReplacedIdentity == nil {
		return none, prepared, errStatus(http.StatusConflict, "prepared identity already advanced without this enrollment receipt; inspect its issuance history")
	}
	a.askNamedPeople(ctx, tenantID, req.OwnerID)
	// EnsureEndpointReplacement validates the complete original and exact
	// reviewed successor binding. An already-accepted successor is read
	// here; no approval is reused and no issuance is queued again.
	return endpointBindingResponse{
		Identity: acceptedIssuanceResponse(identity), ReplacedIdentityID: req.ReplaceIdentityID,
		Target: toDeploymentTargetResponse(prepared.Target), Issuer: snapshot.Preview.Issuer,
		PreviewFingerprint:     snapshot.Preview.RequestFingerprint,
		QueuedLifecycleIntents: []string{"ca.issue", "connector.deploy"}, RenewalIntent: "ca.renew",
	}, prepared, nil
}

func (a *API) endpointEnrollmentSnapshot(ctx context.Context, tenantID, keyDigest, binding string, req endpointBindingRequest) (endpointEnrollmentSnapshot, error) {
	var out endpointEnrollmentSnapshot
	raw, err := a.idem.DoBound(ctx, tenantID, "endpoint-review:v1:"+keyDigest, binding, func(ctx context.Context) ([]byte, error) {
		preview, err := a.endpointBindingPreview(ctx, tenantID, req)
		if err != nil {
			return nil, err
		}
		if err := preview.DestinationCertificate.unanswered(); err != nil {
			return nil, err
		}
		if req.PreviewFingerprint == "" {
			return nil, errStatus(http.StatusConflict, "preview_fingerprint is required; preview the exact endpoint before enrollment; nothing was queued or changed")
		}
		if req.PreviewFingerprint != preview.RequestFingerprint {
			return nil, errStatus(http.StatusConflict, "endpoint binding changed after preview or preview_fingerprint is missing; preview the exact owner, issuer, destination, DNS name and profile again; nothing was queued or changed")
		}
		if err := recoveryNotReadyError(preview.RecoveryReadiness); err != nil {
			return nil, err
		}
		snapshot := endpointEnrollmentSnapshot{Preview: preview, IdentityID: googleuuid.NewString(), TargetID: req.TargetID, Replaced: preview.replacementSource, PoolDigest: preview.poolDigest}
		if preview.ExistingIdentity != nil {
			snapshot.IdentityID = preview.ExistingIdentity.ID
		}
		if snapshot.TargetID == "" {
			snapshot.TargetID = googleuuid.NewString()
		}
		return json.Marshal(snapshot)
	})
	defer secret.Wipe(raw)
	if err != nil {
		return out, err
	}
	err = json.Unmarshal(raw, &out)
	return out, err
}

func (a *API) validateEndpointEnrollmentSnapshot(ctx context.Context, tenantID string, req endpointBindingRequest, snapshot endpointEnrollmentSnapshot) error {
	if err := a.validateEndpointExecutionReady(ctx, tenantID, snapshot.Preview.Target); err != nil {
		return err
	}
	if _, err := a.store.ValidateHostTargetAssignment(ctx, tenantID, snapshot.Preview.Target.Connector, snapshot.Preview.Target.Config); err != nil {
		return errWithStatus(http.StatusConflict, err)
	}
	owner, err := a.store.GetOwner(ctx, tenantID, req.OwnerID)
	if err != nil {
		return err
	}
	if cadence := a.ownershipAttestationCadence; cadence > 0 {
		if ready, _ := ownerReadyForLifecycle(owner, time.Now().UTC(), cadence); !ready {
			return errStatus(http.StatusConflict, "endpoint owner is no longer ready; restore accountability before issuance")
		}
	}
	issuer, err := a.resolveEndpointIssuer(ctx, tenantID, req.Issuer)
	if err != nil {
		return err
	}
	if err := a.checkEndpointIssuerValidationPrerequisites(ctx, tenantID, issuer, req.IdentityName); err != nil {
		return err
	}
	// DNS-01 capability is runtime-only metadata and is intentionally omitted
	// from the durable JSON review. Check its current prerequisites above, then
	// compare the issuer facts that were actually retained for authorization.
	reviewedIssuer := snapshot.Preview.Issuer
	reviewedIssuer.upstreamDNS01 = issuer.upstreamDNS01
	if !reflect.DeepEqual(issuer, reviewedIssuer) {
		return errStatus(http.StatusConflict, "endpoint issuer changed after review; preview again")
	}
	profile, err := a.endpointIssuanceRequirement(ctx, tenantID, snapshot.Preview.ExistingIdentity, req.ProfileName, req.IdentityName)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(profile.IssuanceBinding(), snapshot.Preview.Issuance) ||
		(a.gate.RequireApproval || profile.RequiresApproval) != snapshot.Preview.ApprovalRequired {
		return errStatus(http.StatusConflict, "endpoint certificate profile or approval policy changed after review; build a fresh preview with a new request key")
	}
	if err := a.endpointIssuanceRefusal(ctx, tenantID, snapshot.Preview.Target, snapshot.Preview.ExistingIdentity); err != nil {
		return err
	}
	if err := a.validateReviewedDestinationCertificate(ctx, tenantID, req, snapshot.Preview); err != nil {
		return err
	}
	if req.TargetID != "" {
		target, err := a.endpointBindingPreviewTarget(ctx, tenantID, req)
		if err != nil {
			return err
		}
		target.Config, err = canonicalEndpointBindingConfig(target.Config)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(target, snapshot.Preview.Target) {
			return errStatus(http.StatusConflict, "endpoint destination changed after review; build a fresh preview with a new request key")
		}
	}
	return nil
}

func (a *API) prepareEndpointEnrollment(ctx context.Context, tenantID, keyDigest, binding string, req endpointBindingRequest, snapshot endpointEnrollmentSnapshot) (endpointEnrollmentPrepared, error) {
	var out endpointEnrollmentPrepared
	raw, err := a.idem.DoBound(ctx, tenantID, "endpoint-identity:v1:"+keyDigest, binding, func(ctx context.Context) ([]byte, error) {
		if err := a.validateEndpointEnrollmentSnapshot(ctx, tenantID, req, snapshot); err != nil {
			return nil, err
		}
		target, err := a.endpointEnrollmentTarget(ctx, tenantID, req, snapshot)
		if err != nil {
			return nil, err
		}
		issuer := store.IdentityEndpointIssuer{OwnerID: req.OwnerID, Source: snapshot.Preview.Issuer.Source,
			ID: snapshot.Preview.Issuer.ID, Name: snapshot.Preview.Issuer.Name, PreviewFingerprint: snapshot.Preview.RequestFingerprint, SubjectKeyAlgorithm: snapshot.Preview.SubjectKeyAlgorithm,
			WildcardAcknowledged: snapshot.Preview.WildcardAcknowledged}
		var identity store.Identity
		if req.PoolIdentityID != "" {
			if snapshot.Preview.PoolIdentityID != req.PoolIdentityID {
				return nil, errStatus(http.StatusConflict, "the reviewed server changed. Preview again")
			}
			identity, err = a.orch.EnsureEndpointPoolMember(ctx, tenantID, req.poolMember(snapshot.Preview.Target.Revision), snapshot.PoolDigest, target, issuer)
		} else if snapshot.Preview.ReplacedIdentity != nil {
			identity, err = a.orch.EnsureEndpointReplacementWithProfile(ctx, tenantID, snapshot.Replaced, snapshot.Preview.ReplacedIdentityVersion, target, issuer, req.ProfileName)
		} else {
			attrs := map[string]any{"issuing_authority_source": issuer.Source,
				"issuing_authority_id": issuer.ID, "issuing_authority_name": issuer.Name, "endpoint_preview_sha256": issuer.PreviewFingerprint}
			if issuer.SubjectKeyAlgorithm != "" {
				attrs["subject_key_algorithm"] = issuer.SubjectKeyAlgorithm
			}
			if req.ProfileName != "" {
				attrs["profile_name"] = req.ProfileName
			}
			issuer.AddWildcardAttributes(attrs)
			attributes, marshalErr := json.Marshal(attrs)
			if marshalErr != nil {
				return nil, marshalErr
			}
			if snapshot.Preview.ExistingIdentity != nil {
				issuer.Profile = req.ProfileName
				identity, err = a.store.GetIdentity(ctx, tenantID, snapshot.IdentityID)
			} else {
				identity, err = a.orch.EnsureIdentity(ctx, tenantID, snapshot.IdentityID, store.Identity{
					Kind: store.KindX509Certificate, Name: req.IdentityName, OwnerID: req.OwnerID, Attributes: attributes})
			}
			if err == nil {
				var expectedVersion *uint64
				if snapshot.Preview.ExistingIdentity != nil {
					expectedVersion = &snapshot.Preview.ExistingIdentityVersion
				} else if identity.Name != req.IdentityName || identity.Kind != store.KindX509Certificate || !endpointCreatedIdentityMatches(identity, issuer, req.ProfileName) {
					return nil, errStatus(http.StatusConflict, "prepared endpoint identity changed; review its current state before continuing")
				}
				var reviewed []store.Identity
				if source := snapshot.Preview.ExistingIdentity; source != nil {
					reviewed = append(reviewed, store.Identity{ID: source.ID, TenantID: source.TenantID, Kind: store.IdentityKind(source.Kind), Name: source.Name, OwnerID: source.OwnerID, IssuerID: source.IssuerID, Status: source.Status, NotBefore: source.NotBefore, NotAfter: source.NotAfter, Attributes: source.Attributes, CreatedAt: source.CreatedAt})
				}
				identity, err = a.orch.BindIdentityEndpointAtVersion(ctx, tenantID, identity.ID, target, issuer, expectedVersion, reviewed...)
			}
		}
		if err != nil {
			if errors.Is(err, store.ErrIdentityEnrollmentConflict) {
				return nil, errWithStatus(http.StatusConflict, err)
			}
			return nil, err
		}
		identity, version, err := a.store.IdentityApprovalTarget(ctx, tenantID, identity.ID)
		if err != nil {
			return nil, err
		}
		if err := a.recordDestinationAnswer(ctx, tenantID, keyDigest, req, target.ID, snapshot.Preview.DestinationCertificate); err != nil {
			return nil, err
		}
		return json.Marshal(endpointEnrollmentPrepared{Identity: identity, Version: version, Target: target})
	})
	defer secret.Wipe(raw)
	if err != nil {
		return out, err
	}
	err = json.Unmarshal(raw, &out)
	return out, err
}

func (a *API) endpointEnrollmentTarget(ctx context.Context, tenantID string, req endpointBindingRequest, snapshot endpointEnrollmentSnapshot) (store.DeploymentTarget, error) {
	if req.TargetID != "" {
		return a.store.GetDeploymentTarget(ctx, tenantID, req.TargetID)
	}
	if target, err := a.store.GetDeploymentTarget(ctx, tenantID, snapshot.TargetID); err == nil {
		config, configErr := canonicalEndpointBindingConfig(target.Config)
		if configErr != nil {
			return store.DeploymentTarget{}, configErr
		}
		if target.Name != snapshot.Preview.Target.Name || target.Type != snapshot.Preview.Target.Connector || !target.Enabled || !reflect.DeepEqual(config, snapshot.Preview.Target.Config) {
			return store.DeploymentTarget{}, errStatus(http.StatusConflict, "prepared endpoint destination changed; review its current state before continuing")
		}
		return target, nil
	} else if !store.IsNotFound(err) {
		return store.DeploymentTarget{}, err
	}
	return a.orch.UpsertDeploymentTarget(ctx, tenantID, store.DeploymentTarget{ID: snapshot.TargetID,
		Name: req.Target.Name, Type: req.Target.Connector, Config: req.Target.Config, Enabled: true})
}

func endpointCreatedIdentityMatches(identity store.Identity, issuer store.IdentityEndpointIssuer, profileName string) bool {
	var attrs map[string]json.RawMessage
	if json.Unmarshal(identity.Attributes, &attrs) != nil {
		return false
	}
	for key, want := range map[string]string{"issuing_authority_source": issuer.Source, "issuing_authority_id": issuer.ID,
		"issuing_authority_name": issuer.Name, "endpoint_preview_sha256": issuer.PreviewFingerprint} {
		var got string
		if json.Unmarshal(attrs[key], &got) != nil || got != want {
			return false
		}
	}
	var retainedAlgorithm string
	if raw, ok := attrs["subject_key_algorithm"]; ok && json.Unmarshal(raw, &retainedAlgorithm) != nil {
		return false
	}
	if retainedAlgorithm != issuer.SubjectKeyAlgorithm {
		return false
	}
	// A recovered preparation cannot adopt a newly edited identity policy.
	var retainedProfile, legacyProfile string
	if raw, ok := attrs["profile_name"]; ok && json.Unmarshal(raw, &retainedProfile) != nil {
		return false
	}
	if raw, ok := attrs["profile"]; ok && json.Unmarshal(raw, &legacyProfile) != nil {
		return false
	}
	if retainedProfile != profileName || legacyProfile != "" {
		return false
	}
	return true
}
