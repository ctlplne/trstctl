// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/store"
)

// Whether a host can stop a listener is written in the host operator's own
// profile, which never leaves the host. A containment preview said so and no
// more: an operator learned that the profile had no binding for the destination
// only when the stop failed, during the incident. The host's last answer to a
// read-only check says it beforehand, and the check can be asked for at any time.
const (
	hostCannotStop  = "cannot_stop"
	hostCanStop     = "can_stop"
	hostCanRestore  = "can_stop_and_restore"
	hostUnchecked   = "unchecked"
	hostCheckQueued = "queued"
	hostCheckStale  = "stale"
	hostCheckFailed = "failed"
)

type endpointHostReadiness struct {
	State     string     `json:"state"`
	Detail    string     `json:"detail"`
	CheckedAt *time.Time `json:"checked_at,omitempty"`
}

func (a *API) endpointHostReadiness(ctx context.Context, tenantID, targetID, revision, agentID string) (*endpointHostReadiness, error) {
	check, found, err := a.store.GetEndpointRecoveryCheck(ctx, tenantID, targetID)
	if err != nil {
		return nil, err
	}
	if !found {
		return &endpointHostReadiness{State: hostUnchecked,
			Detail: "The host has not been asked whether its profile can stop this listener. Check host readiness, ideally before you need it."}, nil
	}
	out := &endpointHostReadiness{CheckedAt: check.CheckedAt}
	switch {
	case check.TargetRevision != revision || check.AgentID != agentID:
		out.State, out.Detail = hostCheckStale, "The destination or its enrolled host changed after the host last answered. Check host readiness again."
	case check.Status == store.EndpointRecoveryCheckQueued:
		out.State, out.Detail = hostCheckQueued, "The host has been asked and has not answered yet. If it stays like this, the host's agent is not claiming work."
	case check.Status == store.EndpointRecoveryCheckFailed:
		out.State, out.Detail = hostCheckFailed, "The host could not complete the last check: "+check.Failure
	case check.Recovery == relay.RecoveryCheckNoBinding:
		out.State, out.Detail = hostCannotStop, "The host said its profile has no containment binding for this destination, so it would refuse this stop. "+
			"Its operator adds one under containments in the --host-exec-profile file and restarts the agent; then check again."
	case check.Recovery == relay.RecoveryCheckNoRecoveryAction:
		out.State, out.Detail = hostCanStop, "The host said its profile can stop this listener. It names no recovery_action, so a replacement cannot bring the listener back by itself."
	case check.Recovery == relay.RecoveryCheckPinned:
		out.State, out.Detail = hostCanRestore, "The host said its profile can stop this listener and bring it back with a replacement."
	default:
		out.State, out.Detail = hostCheckFailed, "The host's last answer was not understood. Check host readiness again."
	}
	return out, nil
}

// servesIdentity reports whether the target's last settled host delivery put
// this identity's certificate on this agent's host: what a containment of the
// target would stop.
func (a *API) servesIdentity(ctx context.Context, tenantID, targetID, identityID string, targetConfig json.RawMessage) (bool, error) {
	evidence, found, err := a.reviewedHostDeployment(ctx, tenantID, targetID)
	if err != nil || !found {
		return false, err
	}
	agentID, err := connector.TargetHostAgentID(targetConfig)
	return err == nil && agentID != "" && evidence.AgentID == agentID && evidence.IdentityID == identityID, nil
}
