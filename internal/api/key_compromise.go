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
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

type keyCompromisePlanRequest struct {
	TargetID string `json:"target_id"`
}

type keyCompromiseCertificate struct {
	ID          string `json:"id"`
	Fingerprint string `json:"fingerprint"`
	Serial      string `json:"serial"`
	Authority   string `json:"authority"`
}

// keyCompromiseExcludedCertificate is a leaf bound to the identity that this
// command will not send to any CA, with the exact reason. Today that is only a
// superseded predecessor whose managed issuing CA key was destroyed by signed
// retirement: nothing can sign that CA's revocation any more.
type keyCompromiseExcludedCertificate struct {
	ID          string `json:"id"`
	Fingerprint string `json:"fingerprint"`
	Serial      string `json:"serial"`
	Issuer      string `json:"issuer"`
	Status      string `json:"certificate_status"`
	Reason      string `json:"reason"`
}

const keyCompromiseDestroyedPredecessorReason = "issuing CA key destroyed by signed retirement; this superseded predecessor cannot be revoked anywhere and is not part of this command"

const keyCompromiseRevokedPredecessorReason = "issuing CA key revoked; this superseded predecessor cannot be revoked on that CA's CRL, the revocation of the CA's own certificate covers it, and it is not part of this command"

type keyCompromisePlan struct {
	Capability           string                             `json:"capability"`
	Ready                bool                               `json:"ready"`
	EffectFree           bool                               `json:"effect_free"`
	IdentityID           string                             `json:"identity_id"`
	ExpectedVersion      uint64                             `json:"expected_version"`
	Target               endpointContainmentPreview         `json:"target"`
	Certificates         []keyCompromiseCertificate         `json:"certificates"`
	ExcludedCertificates []keyCompromiseExcludedCertificate `json:"excluded_certificates"`
	Warnings             []string                           `json:"warnings"`
	PreviewFingerprint   string                             `json:"preview_fingerprint"`
	RequiredPermissions  []string                           `json:"required_permissions"`
	ExecutionEffects     []string                           `json:"execution_effects"`
	VerificationSteps    []string                           `json:"verification_steps"`
}

type keyCompromiseExecutionRequest struct {
	TargetID            string `json:"target_id"`
	TargetRevision      string `json:"target_revision"`
	TargetName          string `json:"target_name"`
	Connector           string `json:"connector"`
	IdentityID          string `json:"identity_id"`
	ExpectedFingerprint string `json:"expected_fingerprint"`
	RequiredAgentID     string `json:"required_agent_id"`
	ExpectedVersion     uint64 `json:"expected_version"`
	PreviewFingerprint  string `json:"preview_fingerprint"`
}

type keyCompromiseRetryRequest struct {
	RequestKey string `json:"request_key"`
	Effect     string `json:"effect"`
}

type keyCompromiseResult struct {
	Identity    identityResponse          `json:"identity"`
	Revocation  store.OutboxAttempt       `json:"revocation"`
	Containment connectorDeliveryResponse `json:"containment"`
}

// MarshalJSON shows the revocation command under the tenant's masked form of
// its outbox row ID, which is a counter every tenant shares (M0067).
func (r keyCompromiseResult) MarshalJSON() ([]byte, error) {
	type plain keyCompromiseResult
	out := plain(r)
	out.Revocation.ID = tenantview.MaskID(r.Identity.TenantID, tenantview.OutboxID, r.Revocation.ID)
	return json.Marshal(out)
}

func (a *API) readKeyCompromise(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	scope := authz.Scope{TenantID: tenantID}
	if !principal.Can(authz.ConnectorsRead, scope) ||
		a.checkABAC(r.Context(), r, principal, authz.ConnectorsRead, scope) != nil {
		a.writeError(w, errStatus(http.StatusForbidden, "key compromise result needs connectors:read authority"))
		return
	}
	keys := r.URL.Query()["request_key"]
	if len(keys) != 1 || strings.TrimSpace(keys[0]) == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Provide one request_key from the original key compromise command."))
		return
	}
	if a.orch == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "Key compromise status is unavailable."))
		return
	}
	identityID := r.PathValue("id")
	revocation, containment, err := a.orch.KeyCompromiseStatus(r.Context(), tenantID, identityID, keys[0])
	if errors.Is(err, orchestrator.ErrKeyCompromiseCommandNotFound) {
		a.writeError(w, &apiError{status: http.StatusNotFound, detail: "No retained key compromise command matches this identity and request_key. Check the original command receipt.", ext: map[string]any{"code": "key_compromise_command_not_found"}})
		return
	}
	if errors.Is(err, store.ErrIdempotencyConflict) {
		a.writeError(w, errStatus(http.StatusConflict, "The retained command and its delivery evidence disagree. Verify CA revocation and host containment separately."))
		return
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	identity, err := a.store.GetIdentity(r.Context(), tenantID, identityID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, keyCompromiseResult{
		Identity: toIdentityResponse(identity), Revocation: revocation,
		Containment: toConnectorDeliveryResponse(containment),
	})
}

func (a *API) keyCompromisePlan(ctx context.Context, tenantID, identityID, targetID, requester string) (keyCompromisePlan, error) {
	if err := a.validateContainmentExecutionReady(); err != nil {
		return keyCompromisePlan{}, err
	}
	identity, version, err := a.store.IdentityApprovalTarget(ctx, tenantID, identityID)
	if err != nil {
		return keyCompromisePlan{}, err
	}
	if identity.Kind != store.KindX509Certificate ||
		!orchestrator.CanTransition(orchestrator.State(identity.Status), orchestrator.StateRevoked) {
		return keyCompromisePlan{}, errStatus(http.StatusConflict, "key compromise requires an active X.509 lifecycle identity")
	}
	target, err := a.endpointContainmentPlan(ctx, tenantID, targetID)
	if err != nil {
		return keyCompromisePlan{}, err
	}
	if target.IdentityID != identityID {
		return keyCompromisePlan{}, errStatus(http.StatusConflict, "the exact served leaf belongs to a different identity")
	}
	certs, err := a.store.IdentityRevocationCertificates(ctx, tenantID, identityID, 101)
	if err != nil {
		return keyCompromisePlan{}, err
	}
	if len(certs) == 0 || len(certs) > 100 || a.certRevocationAuthority == nil {
		return keyCompromisePlan{}, errStatus(http.StatusConflict, "exact issuing CA revocation authority is unavailable or exceeds the bounded review")
	}
	reviewed := make([]keyCompromiseCertificate, 0, len(certs))
	excluded := []keyCompromiseExcludedCertificate{}
	for _, cert := range certs {
		authority, err := a.certRevocationAuthority(ctx, cert)
		destroyedCA := errors.Is(err, orchestrator.ErrCertificateAuthorityKeyDestroyed)
		revokedCA := errors.Is(err, orchestrator.ErrCertificateAuthorityKeyRevoked)
		if destroyedCA || revokedCA {
			// A superseded predecessor under a destroyed or revoked CA key
			// cannot be revoked on that CA's CRL. Excluding it keeps the live
			// successor containable; the served leaf itself is refused.
			if cert.Status == "superseded" && !strings.EqualFold(cert.Fingerprint, target.ExpectedFingerprint) {
				reason := keyCompromiseDestroyedPredecessorReason
				if revokedCA {
					reason = keyCompromiseRevokedPredecessorReason
				}
				excluded = append(excluded, keyCompromiseExcludedCertificate{
					ID: cert.ID, Fingerprint: cert.Fingerprint, Serial: cert.Serial,
					Issuer: cert.Issuer, Status: cert.Status, Reason: reason,
				})
				continue
			}
			if revokedCA {
				return keyCompromisePlan{}, errStatus(http.StatusConflict, "the served leaf's issuing CA key is revoked, so it signs no revocation; the revocation of that CA's own certificate covers the leaf. Replace the leaf under a live CA before any irreversible command")
			}
			return keyCompromisePlan{}, errStatus(http.StatusConflict, "the served leaf's issuing CA key was destroyed by signed retirement, so nothing can publish its revocation; replace the leaf under a live CA and distrust the retired CA at relying parties before any irreversible command")
		}
		if err != nil || authority == "" {
			return keyCompromisePlan{}, errStatus(http.StatusConflict, "the issuing CA cannot revoke every exact certificate; review certificate inventory")
		}
		reviewed = append(reviewed, keyCompromiseCertificate{
			ID: cert.ID, Fingerprint: cert.Fingerprint, Serial: cert.Serial, Authority: authority,
		})
	}
	if len(reviewed) == 0 {
		return keyCompromisePlan{}, errStatus(http.StatusConflict, "every certificate bound to this identity was issued by a CA whose key was destroyed or revoked; nothing can publish a revocation for them")
	}
	warnings := []string{}
	destroyedCount, revokedCount := 0, 0
	for _, item := range excluded {
		if item.Reason == keyCompromiseRevokedPredecessorReason {
			revokedCount++
		} else {
			destroyedCount++
		}
	}
	if destroyedCount > 0 {
		warnings = append(warnings, fmt.Sprintf("%d superseded predecessor certificate(s) were issued by a CA whose key was destroyed by signed retirement. This command cannot revoke them; relying parties that still trust that retired CA must remove it from their trust stores.", destroyedCount))
	}
	if revokedCount > 0 {
		warnings = append(warnings, fmt.Sprintf("%d superseded predecessor certificate(s) were issued by a CA whose key is revoked. This command cannot revoke them on that CA's CRL; the revocation of the CA's own certificate covers them.", revokedCount))
	}
	material, err := json.Marshal(struct {
		Domain       string                             `json:"domain"`
		TenantID     string                             `json:"tenant_id"`
		Requester    string                             `json:"requester"`
		IdentityID   string                             `json:"identity_id"`
		Version      uint64                             `json:"version"`
		Target       endpointContainmentPreview         `json:"target"`
		Certificates []keyCompromiseCertificate         `json:"certificates"`
		Excluded     []keyCompromiseExcludedCertificate `json:"excluded_certificates,omitempty"`
	}{"trstctl.key-compromise-preview.v1", tenantID, requester, identityID, version, target, reviewed, excluded})
	if err != nil {
		return keyCompromisePlan{}, err
	}
	return keyCompromisePlan{
		Capability: "key_compromise", Ready: true, EffectFree: true,
		IdentityID: identityID, ExpectedVersion: version, Target: target,
		Certificates: reviewed, ExcludedCertificates: excluded, Warnings: warnings,
		PreviewFingerprint:  crypto.SHA256Hex(material),
		RequiredPermissions: []string{string(authz.IdentitiesWrite), string(authz.ConnectorsWrite)},
		ExecutionEffects: []string{
			"One immutable identity.revoked event projects the revoked identity and queues separate CA publication and exact-fingerprint host containment jobs in the same tenant transaction.",
			"The CA publisher and host agent deliver independently; an accepted command is not either terminal result.",
		},
		VerificationSteps: []string{
			"Follow the CA revocation receipt and verify the exact serial through signed CRL or OCSP with a stock client.",
			"Follow the host containment receipt; independently verify that a fresh client no longer receives the compromised leaf.",
			"Deploy a new credential and independently read it back. Never restore the revoked predecessor.",
		},
	}, nil
}

func (a *API) requireKeyCompromiseAuthority(r *http.Request, tenantID string) (authz.Principal, error) {
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	scope := authz.Scope{TenantID: tenantID}
	if !principal.Can(authz.ConnectorsWrite, scope) ||
		a.checkABAC(r.Context(), r, principal, authz.ConnectorsWrite, scope) != nil {
		return principal, errStatus(http.StatusForbidden, "key compromise host containment requires connectors:write authority")
	}
	return principal, nil
}

// sentTargetFingerprint holds when the command carries the fingerprint of the host containment
// that sits inside the plan's target, in place of the plan's own.
func sentTargetFingerprint(request keyCompromiseExecutionRequest, plan keyCompromisePlan) bool {
	return request.PreviewFingerprint != plan.PreviewFingerprint && request.PreviewFingerprint == plan.Target.PreviewFingerprint
}

func (a *API) previewKeyCompromise(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	principal, err := a.requireKeyCompromiseAuthority(r, tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	var request keyCompromisePlanRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	plan, err := a.keyCompromisePlan(r.Context(), tenantID, r.PathValue("id"), request.TargetID, principal.Subject)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, plan)
}

//trstctl:mutation
func (a *API) executeKeyCompromise(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	principal, err := a.requireKeyCompromiseAuthority(r, tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	var request keyCompromiseExecutionRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	identityID := r.PathValue("id")
	if request.IdentityID != identityID || strings.TrimSpace(request.PreviewFingerprint) == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "key compromise needs the exact reviewed identity and preview fingerprint"))
		return
	}
	key := r.Header.Get("Idempotency-Key")
	bindingBody, err := json.Marshal(struct {
		Domain  string                        `json:"domain"`
		Actor   string                        `json:"actor"`
		Request keyCompromiseExecutionRequest `json:"request"`
	}{"trstctl.key-compromise-command.v1", principal.Subject, request})
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateDurableBound(w, r, key, crypto.SHA256Hex(bindingBody),
		func(ctx context.Context, tenantID string) (int, any, error) {
			identity, _, err := a.store.IdentityApprovalTarget(ctx, tenantID, identityID)
			if err != nil {
				return 0, nil, err
			}
			if identity.Status != string(orchestrator.StateRevoked) {
				plan, err := a.keyCompromisePlan(ctx, tenantID, identityID, request.TargetID, principal.Subject)
				if err != nil {
					return 0, nil, err
				}
				if sentTargetFingerprint(request, plan) {
					return 0, nil, errStatus(http.StatusBadRequest, "preview_fingerprint is the one at the top level of the compromise preview. The one inside target belongs to the host containment alone.")
				}
				if request.ExpectedVersion != plan.ExpectedVersion ||
					request.TargetRevision != plan.Target.TargetRevision ||
					request.TargetName != plan.Target.TargetName ||
					request.Connector != plan.Target.Connector ||
					request.ExpectedFingerprint != plan.Target.ExpectedFingerprint ||
					request.RequiredAgentID != plan.Target.RequiredAgentID ||
					request.PreviewFingerprint != plan.PreviewFingerprint {
					return 0, nil, errStatus(http.StatusConflict, "identity, CA certificates, target or served leaf changed after review; preview the compromise again")
				}
			}
			req := transitionRequest{To: "revoked", Reason: "keyCompromise",
				ExpectedVersion: &request.ExpectedVersion,
				compromise: &orchestrator.EndpointContainmentRequest{
					TargetID: request.TargetID, TargetRevision: request.TargetRevision,
					IdentityID: identityID, ExpectedFingerprint: request.ExpectedFingerprint,
					RequiredAgentID: request.RequiredAgentID, Connector: request.Connector,
					Target: request.TargetName, Reason: "keyCompromise", RequestedBy: principal.Subject,
					IdempotencyKey: key,
				},
			}
			return a.executeIdentityTransition(ctx, tenantID, principal, identityID, req, key)
		})
}

func (a *API) replayIdentityKeyCompromise(ctx context.Context, tenantID string,
	principal authz.Principal, identityID string, req transitionRequest, key,
	keyDigest, csrDigest string) (int, any, error) {
	if a.orch == nil || req.compromise == nil {
		return 0, nil, errors.New("key compromise orchestrator is unavailable")
	}
	var receipt store.ConnectorDeliveryReceipt
	approvalRequest, found, err := a.store.ConsumedOperationApprovalForAttempt(ctx, tenantID,
		store.OperationApprovalAttempt{ResourceKind: "identity", ResourceID: identityID,
			Action: "revoke", Requester: principal.Subject, ToState: "revoked",
			Reason: "keyCompromise", IdempotencyKeyDigest: keyDigest, SubjectCSRDigest: csrDigest})
	if err != nil {
		return 0, nil, err
	}
	if found {
		approval, err := store.OperationApprovalUseFromRequest(approvalRequest)
		if err != nil {
			return 0, nil, err
		}
		receipt, err = a.orch.TransitionKeyCompromiseWithApproval(ctx, tenantID,
			identityID, key, req.ExpectedVersion, *req.compromise, approval)
		if err != nil {
			return 0, nil, err
		}
	} else {
		receipt, err = a.orch.TransitionKeyCompromise(ctx, tenantID,
			identityID, key, req.ExpectedVersion, *req.compromise)
		if err != nil {
			return 0, nil, err
		}
	}
	updated, err := a.store.GetIdentity(ctx, tenantID, identityID)
	if err != nil {
		return 0, nil, err
	}
	revocation, _, err := a.orch.KeyCompromiseStatus(ctx, tenantID, identityID, key)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusAccepted, keyCompromiseResult{
		Identity: toIdentityResponse(updated), Revocation: revocation,
		Containment: toConnectorDeliveryResponse(receipt),
	}, nil
}

// retryKeyCompromise re-queues one failed effect of a retained compound
// command. It needs the same host authority as the original command, binds to
// the original request key, and never re-reviews: the reviewed leaf, target and
// agent are already fixed in the retained event.
//
//trstctl:mutation
func (a *API) retryKeyCompromise(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	principal, err := a.requireKeyCompromiseAuthority(r, tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	var request keyCompromiseRetryRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	request.RequestKey = strings.TrimSpace(request.RequestKey)
	effect := orchestrator.KeyCompromiseEffect(strings.TrimSpace(request.Effect))
	if request.RequestKey == "" || (effect != orchestrator.KeyCompromiseEffectHost && effect != orchestrator.KeyCompromiseEffectCA) {
		a.writeError(w, errStatus(http.StatusBadRequest, "key compromise retry needs the original request_key and an effect of host or ca"))
		return
	}
	if a.orch == nil {
		a.writeError(w, errors.New("key compromise orchestrator is unavailable"))
		return
	}
	identityID := r.PathValue("id")
	key := r.Header.Get("Idempotency-Key")
	bindingBody, err := json.Marshal(struct {
		Domain     string                    `json:"domain"`
		Actor      string                    `json:"actor"`
		IdentityID string                    `json:"identity_id"`
		Request    keyCompromiseRetryRequest `json:"request"`
	}{"trstctl.key-compromise-retry.v1", principal.Subject, identityID, request})
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateDurableBound(w, r, key, crypto.SHA256Hex(bindingBody),
		func(ctx context.Context, tenantID string) (int, any, error) {
			revocation, containment, err := a.orch.RetryKeyCompromiseEffect(ctx, tenantID, identityID,
				request.RequestKey, effect, principal.Subject)
			if err != nil {
				return 0, nil, err
			}
			identity, err := a.store.GetIdentity(ctx, tenantID, identityID)
			if err != nil {
				return 0, nil, err
			}
			return http.StatusAccepted, keyCompromiseResult{
				Identity: toIdentityResponse(identity), Revocation: revocation,
				Containment: toConnectorDeliveryResponse(containment),
			}, nil
		})
}
