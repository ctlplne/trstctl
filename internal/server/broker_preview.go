// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/policy"
)

func (s *Server) PreviewBrokerAgentIdentity(ctx context.Context, tenantID, requester string, req api.BrokerAgentIdentityRequest) (api.BrokerAgentIdentityPreview, error) {
	if s.agentBroker == nil {
		return api.BrokerAgentIdentityPreview{}, api.ErrBrokerUnavailable
	}
	return s.agentBroker.PreviewBrokerAgentIdentity(ctx, tenantID, requester, req)
}

// PreviewBrokerAgentIdentity answers what issuing the same command would answer,
// without writing, signing or consuming anything: the binding and registration
// of the agent ID, the proof where reading it has no effect, and the policy
// without a decision record. The task gate does not run.
func (s *agentBrokerService) PreviewBrokerAgentIdentity(ctx context.Context, tenantID, requester string, req api.BrokerAgentIdentityRequest) (api.BrokerAgentIdentityPreview, error) {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(requester) == "" {
		return api.BrokerAgentIdentityPreview{}, fmt.Errorf("%w: tenant and requester are required", api.ErrBrokerInvalid)
	}
	methods, err := availableWorkloadAttestationMethods(ctx, s.store, s.methods, tenantID)
	if err != nil {
		return api.BrokerAgentIdentityPreview{}, fmt.Errorf("%w: resolve tenant trust: %v", api.ErrBrokerInvalid, err)
	}
	method := strings.TrimSpace(req.Method)
	configured := false
	for _, available := range methods {
		configured = configured || method == available
	}
	blockers := []string{}
	if !configured {
		blockers = append(blockers, fmt.Sprintf("Attestation method %q is not configured for this tenant. Add or enable its public trust source first.", method))
	}
	if strings.TrimSpace(req.AgentID) == "" {
		blockers = append(blockers, "Name the agent whose requested scopes will be checked by policy.")
	}
	if len(req.Scopes) == 0 {
		blockers = append(blockers, "Specify at least one scope for policy to check.")
	}
	if len(req.Payload) == 0 {
		blockers = append(blockers, "Provide fresh workload proof before issuing.")
	}
	if err := crypto.ValidatePublicKeyDER(req.PublicKeyDER); err != nil {
		blockers = append(blockers, "Provide a valid public key; keep its private key on the workload.")
	}
	answer := brokerPreviewAnswer{attestation: "execution_only", policy: "execution_only", ttl: s.ttl(req.TTLSeconds)}
	if len(blockers) == 0 {
		if answer, err = s.previewDecision(ctx, tenantID, strings.TrimSpace(requester), req); err != nil {
			return api.BrokerAgentIdentityPreview{}, err
		}
		blockers = append(blockers, answer.blockers...)
	}
	taskVerification, taskDigest := "not_requested", ""
	if len(req.TaskEnvelope) > 0 {
		taskDigest = crypto.SHA256Hex(req.TaskEnvelope)
		taskVerification = "execution_only"
		if s.taskEnvelopeGate == nil {
			taskVerification = "unavailable"
			blockers = append(blockers, "This deployment cannot verify the supplied task envelope. Check the server log for the agent delegation setup; the broker will not silently issue an unscoped identity.")
		}
	}
	return api.BrokerAgentIdentityPreview{
		Capability: "agent_broker", Ready: len(blockers) == 0, EffectFree: true,
		AgentID: strings.TrimSpace(req.AgentID), Method: method, Requester: strings.TrimSpace(requester), TrustDomain: s.trustDomain,
		Scopes: append([]string{}, req.Scopes...), SupportedMethods: methods,
		RequestedTTLSeconds: req.TTLSeconds, EffectiveTTLSeconds: int64(answer.ttl / time.Second),
		AttestedSubject:   answer.subject,
		DefaultTTLSeconds: int64(s.defaultTTL / time.Second), MaxTTLSeconds: int64(s.maxTTL / time.Second),
		TTLDefaulted: req.TTLSeconds <= 0, TTLClamped: req.TTLSeconds > int64(answer.ttl/time.Second),
		RequiredPermission: "certs:issue", AttestationVerification: answer.attestation, PolicyEvaluation: answer.policy,
		TaskEnvelopeVerification: taskVerification, PayloadSHA256: crypto.SHA256Hex(req.Payload), PublicKeySHA256: crypto.SHA256Hex(req.PublicKeyDER), TaskEnvelopeSHA256: taskDigest,
		PreviewWrites: []string{}, PreviewExternalEffects: []string{}, PreviewSignerCalls: []string{},
		ExecutionWrites: []string{
			"Record verification and issuance events, the agent owner, its shared certificate inventory row, and the idempotent result.",
			"Publish the issuing CA's initial certificate revocation list, or refresh it when due, before reporting successful issuance.",
		},
		ExecutionExternalEffects: []string{},
		ExecutionSignerCalls: []string{
			"Ask the isolated signer for one certificate with the verified workload subject and the effective lifetime.",
			"Sign the public certificate revocation list when it is missing or due for refresh; this does not sign another workload certificate.",
		},
		Steps: []string{
			"Review the exact agent, scopes, attested subject, proof fingerprints, and effective lifetime. Ready means the same command would be accepted now; issuing checks everything again.",
			"Issue explicitly. The server checks tenant trust, any task envelope, scope policy, and attestation before signing.",
			"Inspect the shared certificate record and audit trail. The workload keeps the private key and receives only a public certificate.",
		},
		Blockers: blockers,
		RecoverySteps: []string{
			"If the response is lost, retry the unchanged request with the same Idempotency-Key. Do not create a new key just because delivery was uncertain.",
			"If proof or policy is refused, correct tenant trust, request permitted scopes, or obtain fresh proof and review a new command. Never disable verification to continue.",
			"If signing is unavailable, restore the isolated signer, then retry the unchanged command. Use the certificate inventory and audit trail to inspect the outcome.",
			"If initial revocation-list publication fails after the certificate was recorded, retry the same command. The server recovers that certificate and completes publication instead of issuing another leaf.",
		},
		DataHandling: []string{
			"Preview returns digests and operational metadata only. Raw proof and task-envelope bytes are not returned; their server buffers are wiped after the request.",
			"Preview does not consume one-time evidence, record a decision, append events, take the agent ID, reserve a key, or call the signer.",
			"Scopes are issuance-policy inputs. A certificate proves identity; each receiving service must still enforce its own access policy.",
			"No private key is uploaded, generated, stored, or returned by this workflow.",
		},
	}, nil
}

// brokerPreviewAnswer is what a preview found out about the request itself.
type brokerPreviewAnswer struct {
	attestation, policy, subject string
	ttl                          time.Duration
	blockers                     []string
}

// previewPolicy is a policy gate that can answer without recording a decision.
type previewPolicy interface {
	Preview(context.Context, policy.Input) (policy.Decision, error)
}

func (s *agentBrokerService) previewDecision(ctx context.Context, tenantID, requester string, req api.BrokerAgentIdentityRequest) (brokerPreviewAnswer, error) {
	out := brokerPreviewAnswer{attestation: "execution_only", policy: "execution_only", ttl: s.ttl(req.TTLSeconds)}
	admission, err := s.admitAgent(ctx, tenantID, requester, req)
	switch {
	case errors.Is(err, api.ErrBrokerRejected), errors.Is(err, api.ErrBrokerInvalid):
		out.blockers = append(out.blockers, brokerBlocker(err))
		return out, nil
	case err != nil:
		return out, err
	}
	out.ttl = s.lifetime(admission, req.TTLSeconds)
	// A TPM quote answers a challenge that reading it uses up.
	if req.Method == "tpm" || len(req.Payload) == 0 {
		return out, nil
	}
	attestors, err := resolveWorkloadAttestors(ctx, s.store, s.attestors, tenantID, req.Method)
	if err != nil || len(attestors) != 1 {
		return out, err
	}
	att, err := attestors[0].Attest(ctx, req.Payload)
	if err != nil || att.Subject == "" {
		out.attestation = "failed"
		out.blockers = append(out.blockers, attestedRejectionReason)
		return out, nil
	}
	att.Method = req.Method
	out.attestation, out.subject = "passed", att.Subject
	if admission.held && !admission.agent.Admits(att.Method, att.Subject, attestedIssuer(att), att.TrustSource) {
		out.blockers = append(out.blockers, brokerBlocker(agentBelongsElsewhere(req.AgentID)))
		return out, nil
	}
	gate, canPreview := s.policy.(previewPolicy)
	if !canPreview {
		return out, nil
	}
	decision, err := gate.Preview(ctx, policy.Input{Action: policy.ActionIssue, TenantID: tenantID, Subject: req.AgentID, Actor: requester,
		Attrs: map[string]any{"agent_id": req.AgentID, "scopes": req.Scopes, "attestation_method": att.Method,
			"attested_subject": att.Subject, "attested_selectors": append([]string(nil), att.Selectors...),
			"requester": requester, "attestation_checked": true}})
	if err != nil {
		return out, fmt.Errorf("%w: policy evaluation failed", api.ErrBrokerRejected)
	}
	out.policy = "allowed"
	if !decision.Allow {
		out.policy = "denied"
		out.blockers = append(out.blockers, fmt.Sprintf("Policy denies agent %q: %s", req.AgentID, decision.Reason))
	}
	return out, nil
}

// brokerBlocker is the sentence of a refusal without its error class.
func brokerBlocker(err error) string {
	text := strings.TrimPrefix(err.Error(), api.ErrBrokerRejected.Error()+": ")
	return strings.TrimPrefix(text, api.ErrBrokerInvalid.Error()+": ")
}
