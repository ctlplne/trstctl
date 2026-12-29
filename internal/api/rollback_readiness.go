// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/store"
)

// Rollback readiness (A46).
//
// A rollback that would find nothing to restore used to be discovered only by
// asking for one: the route refused, or the relay reported the predecessor
// object absent. Both are truthful and both are late. The target read now
// answers the same question up front, applying the same refusals the rollback
// route applies, so an operator knows before an incident whether this target
// can be put back and what would make it rollable.

type rollbackReadiness struct {
	// Model is how a rollback would execute: re-bind on the appliance, restore
	// from the host agent's ledger, or none for a family without a route.
	Model string `json:"model"`
	Ready bool   `json:"ready"`
	// Reason says what a rollback would be refused for, or what would make the
	// target rollable; empty when ready.
	Reason                 string `json:"reason,omitempty"`
	IdentityID             string `json:"identity_id,omitempty"`
	PredecessorFingerprint string `json:"predecessor_fingerprint,omitempty"`
	PredecessorSerial      string `json:"predecessor_serial,omitempty"`
	// PredecessorNotAfter is when the certificate that would come back ends.
	PredecessorNotAfter *time.Time `json:"predecessor_not_after,omitempty"`
}

// rollbackReadinessInputs are the resolved facts the verdict is computed from,
// so the rules are testable without a store.
type rollbackReadinessInputs struct {
	Family       string
	Config       json.RawMessage
	Rebind       bool
	HostRollback bool

	HostEvidenceFound          bool
	HostIdentityID             string
	HostFingerprint            string
	HostPredecessorFingerprint string
	// HostJobRefused is why no agent may carry out a rollback now, or empty.
	HostJobRefused string

	BoundIdentityID string

	PredecessorKnown         bool
	PredecessorRevoked       bool
	PredecessorFingerprint   string
	PredecessorSerial        string
	PredecessorDeliveredHere bool
}

func rollbackReadinessFrom(in rollbackReadinessInputs) rollbackReadiness {
	switch {
	case in.HostRollback:
		out := rollbackReadiness{Model: "host"}
		if !in.HostEvidenceFound {
			out.Reason = "no successful enrolled host-agent deploy owns a predecessor for this target; the first successful host deploy records the current certificate, the second makes it rollable"
			return out
		}
		out.IdentityID = in.HostIdentityID
		if in.HostPredecessorFingerprint == "" {
			out.Reason = "the host has one successful deploy, no earlier trstctl delivery for the same identity and target, and its agent reported no adopted pre-trstctl pair; a second successful deploy makes it rollable"
			return out
		}
		out.PredecessorFingerprint = in.HostPredecessorFingerprint
		out.PredecessorSerial = in.PredecessorSerial
		if !in.PredecessorKnown {
			out.Reason = "the host's retained predecessor is not in this tenant's certificate inventory; a rollback would be refused"
			return out
		}
		if in.PredecessorRevoked {
			out.Reason = "the retained predecessor is revoked; a rollback would be refused rather than restore a revoked certificate"
			return out
		}
		if in.HostJobRefused != "" {
			out.Reason = in.HostJobRefused
			return out
		}
		out.Ready = true
		return out
	case in.Rebind:
		out := rollbackReadiness{Model: "re-bind"}
		if reason := rebindBindingMissing(in.Family, in.Config); reason != "" {
			out.Reason = reason
			return out
		}
		if in.BoundIdentityID == "" {
			out.Reason = "no identity is bound to this target; a rollback needs the identity whose predecessor to re-bind"
			return out
		}
		out.IdentityID = in.BoundIdentityID
		if !in.PredecessorKnown || in.PredecessorFingerprint == "" {
			out.Reason = "no predecessor certificate: the bound identity has not been renewed onto this target yet; it becomes rollable after its next deployment"
			return out
		}
		out.PredecessorFingerprint = in.PredecessorFingerprint
		out.PredecessorSerial = in.PredecessorSerial
		if in.PredecessorRevoked {
			out.Reason = "the predecessor certificate is revoked; a rollback would be refused rather than restore it"
			return out
		}
		if !in.PredecessorDeliveredHere {
			out.Reason = "the previous certificate was never delivered here or the delivery could not be verified. Check the delivery history for this identity and destination before retrying"
			return out
		}
		out.Ready = true
		return out
	default:
		reason := "this connector family has no executable rollback route"
		if why := connector.RollbackUnsupportedReason(in.Family); why != "" {
			reason += ": " + why
		}
		return rollbackReadiness{Model: "none", Reason: reason}
	}
}

// rebindBindingMissing names the binding a re-bind-capable target must
// configure before its deploys become fingerprint-named and re-bindable; the
// relay refuses such a rollback with the same check (connector.RebindBindingMissing).
func rebindBindingMissing(family string, config json.RawMessage) string {
	return connector.RebindBindingMissing(family, config)
}

// rollbackReadiness resolves the facts for one target and computes the verdict.
func (a *API) rollbackReadiness(ctx context.Context, tenantID string, target store.DeploymentTarget) rollbackReadiness {
	in := rollbackReadinessInputs{Family: target.Type, Config: target.Config,
		Rebind: connector.CanRollback(target.Type), HostRollback: connector.CanRollbackOnHost(target.Type)}
	if a.store == nil {
		return rollbackReadinessFrom(in)
	}
	if !target.Enabled && (in.HostRollback || in.Rebind) {
		model := "re-bind"
		if in.HostRollback {
			model = "host"
		}
		return rollbackReadiness{Model: model, Reason: "this destination is disabled. Verify the endpoint and its agent or relay before enabling it."}
	}
	switch {
	case in.HostRollback:
		evidence, found, err := a.store.SettledHostDeployEvidence(ctx, tenantID, target.ID)
		if errors.Is(err, store.ErrHostDeliveryUnsettled) {
			return rollbackReadiness{Model: "host", Reason: err.Error()}
		}
		if err != nil {
			return rollbackReadiness{Model: "host", Reason: "host deploy evidence could not be read: " + err.Error()}
		}
		in.HostEvidenceFound, in.HostIdentityID, in.HostFingerprint, in.HostPredecessorFingerprint =
			found, evidence.IdentityID, evidence.Fingerprint, evidence.PredecessorFingerprint
		if err := a.requireAgentJobKind("connector.rollback", "a rollback on this host"); err != nil {
			in.HostJobRefused = err.Error()
		}
		if in.HostPredecessorFingerprint != "" {
			if previous, err := a.store.GetCertificateByFingerprint(ctx, tenantID, in.HostPredecessorFingerprint); err == nil {
				in.PredecessorKnown, in.PredecessorSerial, in.PredecessorRevoked = true, previous.Serial, previous.Status == "revoked"
			}
		}
	case in.Rebind:
		if rebindBindingMissing(target.Type, target.Config) != "" {
			return rollbackReadinessFrom(in)
		}
		candidate, err := a.store.TargetRebindCandidate(ctx, tenantID, target.ID)
		if err != nil {
			return rollbackReadiness{Model: "re-bind", Reason: "could not verify the previous certificate and delivery history. Retry before requesting rollback."}
		}
		in.BoundIdentityID = candidate.IdentityID
		in.PredecessorKnown = candidate.Fingerprint != ""
		in.PredecessorFingerprint = candidate.Fingerprint
		in.PredecessorSerial = candidate.Serial
		in.PredecessorRevoked = candidate.Revoked
		in.PredecessorDeliveredHere = candidate.Delivered
	}
	return rollbackReadinessFrom(in)
}
