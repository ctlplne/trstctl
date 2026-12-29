// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Rolling back a deploy the listener never accepted (epic D2 + D4).
//
// This is the pair that makes verification worth having. Detection alone tells
// an operator that production is serving the wrong certificate; it does not
// stop production serving the wrong certificate. D4 built appliance re-bind;
// AUD32 adds host-local predecessor restore. Both could only be triggered by
// hand until `verify_failed` became the automatic decision.
//
// It fires only on verify_failed and never on plain failure, and the difference
// is load-bearing: a deploy that FAILED did not change the target, so rolling
// it back would undo something that was never done — at best a no-op, at worst
// a restore away from a certificate that is serving perfectly well.
//
// OPT-IN, per target, default off.
//
// Automatic rollback of a production listener is a mutation an operator did
// not ask for at the moment it happens, and this codebase's habit is that
// consent for one thing is not consent for another: enabling verification says
// "tell me when this breaks", not "change my load balancer when you think it
// has". An operator who wants the loop closed says so on the target, and the
// receipt records that they did.

// autoRollbackConfigKey is the deployment-target config flag that opts a target
// into automatic rollback on verification failure.
const autoRollbackConfigKey = "auto_rollback_on_verify_failure"

// maybeAutoRollbackAfterVerifyFailure queues a rollback when a deploy applied
// but the listener is not serving it.
//
// The completed claim supplies the target. A host renewal learns its leaf
// only after signing, so its accepted custody report must also agree with
// the certificate the server issued for that job.
func (a *agentService) maybeAutoRollbackAfterVerifyFailure(ctx context.Context, tenantID, reportingAgentID string,
	claim store.AgentJobResultClaim, credentialFingerprint string) {
	if a.store == nil || a.orch == nil {
		return
	}
	intent, rollback := deployIntentForVerificationReceipt(claim.Payload)
	if rollback || strings.TrimSpace(intent.TargetID) == "" {
		return
	}

	target, err := a.store.GetDeploymentTarget(ctx, tenantID, intent.TargetID)
	if err != nil || !target.Enabled || target.Type != intent.Connector {
		return
	}
	if !connector.CanRollbackOnHost(target.Type) && intent.Revision != "" && intent.Revision != target.RevisionID {
		// A failed verification for a previous destination cannot authorize
		// an automatic change to a newly edited appliance or cloud store.
		return
	}
	if !autoRollbackEnabled(target.Config) {
		// The operator has not asked for this. Detection already alerted; doing
		// more without being asked would be the platform deciding on its own to
		// change a production listener.
		return
	}
	// Executable families either re-bind an already-installed appliance object
	// or restore an encrypted predecessor retained by the exact host agent. For
	// every other family there is nothing to automate, so fail closed here.
	if !connector.CanExecuteRollback(target.Type) {
		return
	}
	if claim.Destination == agentJobKindEndpointRenew {
		// A later edit must not turn an earlier renewal into consent to
		// restore a different configuration. Only the host owns this backup.
		if !connector.CanRollbackOnHost(target.Type) || !autoRollbackEnabled(intent.TargetConfig) ||
			(intent.Revision != "" && intent.Revision != target.RevisionID) {
			return
		}
		intent.Fingerprint = strings.TrimSpace(credentialFingerprint)
		if intent.Fingerprint == "" {
			return
		}
	}

	predecessor := a.store.ResolvePredecessorCertificateForFingerprint(ctx, tenantID, intent.Fingerprint)
	if connector.CanRollbackOnHost(target.Type) {
		evidence, found, evidenceErr := a.store.LastSuccessfulHostDeployEvidence(ctx, tenantID, target.ID)
		if evidenceErr != nil || !found || evidence.AgentID != reportingAgentID ||
			evidence.IdentityID != intent.IdentityID || evidence.Fingerprint != intent.Fingerprint ||
			evidence.PredecessorFingerprint == "" {
			return
		}
		previous, loadErr := a.store.GetCertificateByFingerprint(ctx, tenantID, evidence.PredecessorFingerprint)
		if loadErr != nil {
			return
		}
		predecessor.Fingerprint, predecessor.Serial = previous.Fingerprint, previous.Serial
	}
	if predecessor.Fingerprint == "" {
		// No predecessor means there is nothing to roll back TO. A first
		// deployment that fails verification is a deployment to fix, not a
		// state to restore.
		return
	}

	if intent.IdentityID != "" {
		// Nothing shows that an older certificate is better for a site that no check
		// ever passed: the new one stays, and is checked again.
		allowed, err := a.store.InstallationRollbackAllowed(ctx, tenantID, intent.IdentityID, predecessor.Fingerprint)
		if err != nil || !allowed {
			return
		}
	}

	route := strings.TrimSpace(intent.Target)
	if route == "" {
		route = target.Name
	}
	_, _ = a.orch.RequestConnectorRollback(ctx, tenantID, orchestrator.ConnectorRollbackRequest{
		Connector: target.Type, Target: route, TargetID: target.ID,
		IdentityID: intent.IdentityID, TargetConfig: target.Config, TargetRevision: target.RevisionID,
		PredecessorFingerprint: predecessor.Fingerprint,
		PredecessorSerial:      predecessor.Serial,
		SuccessorFingerprint:   intent.Fingerprint,
		RequiredAgentID: func() string {
			if connector.CanRollbackOnHost(target.Type) {
				return reportingAgentID
			}
			return ""
		}(),
		// The reason travels into the receipt so an operator reading the
		// evidence chain later sees WHY a rollback they did not request
		// happened, and can tell it from one they did.
		Reason: "automatic rollback: post-deploy verification found the listener serving a different certificate",
	})
}

// autoRollbackEnabled reads the opt-in flag from a target's operator-owned
// config.
//
// Absent means off. A missing flag is not consent, and a target whose config
// predates this feature must never start rolling itself back because a new
// version shipped.
func autoRollbackEnabled(cfg json.RawMessage) bool {
	if len(cfg) == 0 {
		return false
	}
	var fields map[string]any
	if err := json.Unmarshal(cfg, &fields); err != nil {
		return false
	}
	v, ok := fields[autoRollbackConfigKey]
	if !ok {
		return false
	}
	enabled, ok := v.(bool)
	return ok && enabled
}
