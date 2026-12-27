// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// An agent ID belongs to one workload. This file is the one place that says
// whether a request for an identity may use an ID: from the binding, from the
// certificates an ID had before bindings were kept, or as its first use.

// newAgentID is the form of an ID that nothing uses yet. One plain spelling
// keeps two IDs from looking like each other to a person or a receiver.
var newAgentID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)

const newAgentIDRule = "an agent ID has at most 128 letters, digits, dots, dashes, underscores, colons or @ signs, and starts with a letter or digit"

// brokerAdmission is what is known about an agent ID before a proof is read.
type brokerAdmission struct {
	agent store.BrokerAgent
	// held is true when the ID belongs to a workload.
	held bool
	// fromHistory is true when that follows from certificates and is not recorded yet.
	fromHistory bool
}

// refuseAgentRequest is a refusal that says what a person can do. It names no
// other workload: the caller may have no right to read it.
func refuseAgentRequest(format string, args ...any) error {
	return fmt.Errorf("%w: %s", api.ErrBrokerRejected, fmt.Sprintf(format, args...))
}

func agentBelongsElsewhere(agentID string) error {
	return refuseAgentRequest("agent ID %q belongs to another workload. Use an agent ID of your own, or ask an administrator to change its binding (trstctl-cli broker agents register) or to release it (trstctl-cli broker agents release)", agentID)
}

// admitAgent applies everything that does not need the proof. It writes nothing.
func (s *agentBrokerService) admitAgent(ctx context.Context, tenantID, requester string, req api.BrokerAgentIdentityRequest) (brokerAdmission, error) {
	var out brokerAdmission
	agent, found, err := s.store.GetBrokerAgent(ctx, tenantID, req.AgentID)
	if err != nil {
		return out, err
	}
	if !found {
		history, err := s.store.ReadBrokerAgentHistory(ctx, tenantID, req.AgentID, brokerOwnerID(tenantID, req.AgentID))
		if err != nil {
			return out, err
		}
		switch {
		case history.Undecided:
			return out, refuseAgentRequest("the earlier certificates of agent ID %q do not show one workload that it belongs to. An administrator has to register it (trstctl-cli broker agents register)", req.AgentID)
		case history.Found():
			agent = store.BrokerAgent{AgentID: history.AgentID, State: store.BrokerAgentActive, Method: history.Method,
				Subject: history.Subject, BoundSource: store.BrokerAgentFromHistory}
			out.fromHistory = true
		case !newAgentID.MatchString(req.AgentID):
			return out, fmt.Errorf("%w: %s", api.ErrBrokerInvalid, newAgentIDRule)
		}
	}
	out.agent, out.held = agent, agent.State == store.BrokerAgentActive
	if agent.State == store.BrokerAgentWithdrawn {
		return out, refuseAgentRequest("agent ID %q was withdrawn. An administrator has to register it again (trstctl-cli broker agents register) or release it", req.AgentID)
	}
	if out.held && agent.AgentID != req.AgentID {
		return out, refuseAgentRequest("agent ID %q differs only in spelling from an ID that is in use. Write the ID as it was first used, or choose another one", req.AgentID)
	}
	if s.requireRegistration && (!out.held || !agent.Registered) {
		return out, refuseAgentRequest("agent ID %q is not registered, and this installation issues identities to registered agents only. Ask an administrator to register it (trstctl-cli broker agents register)", req.AgentID)
	}
	if !out.held {
		return out, nil
	}
	if agent.Method != req.Method {
		return out, agentBelongsElsewhere(req.AgentID)
	}
	if !agent.Registered {
		return out, nil
	}
	if len(agent.Requesters) > 0 && !slices.Contains(agent.Requesters, requester) {
		return out, refuseAgentRequest("the registration of agent ID %q does not let you ask for it. Ask an administrator to add you to its requesters", req.AgentID)
	}
	for _, scope := range req.Scopes {
		if !slices.Contains(agent.Scopes, scope) {
			return out, refuseAgentRequest("the registration of agent ID %q does not allow the scope %q. Ask for the scopes it lists, or ask an administrator to change it", req.AgentID, scope)
		}
	}
	return out, nil
}

// lifetime is the requested lifetime within the broker's and the registration's limits.
func (s *agentBrokerService) lifetime(admission brokerAdmission, seconds int64) time.Duration {
	ttl := s.ttl(seconds)
	if registered := admission.agent.MaxTTLSeconds; admission.held && registered > 0 && registered < int64(ttl/time.Second) {
		return time.Duration(registered) * time.Second
	}
	return ttl
}

// attestedIssuer is the issuer a proof names, where its method has one.
func attestedIssuer(att attest.Attestation) string {
	if issuer := att.Claims["iss"]; issuer != "" {
		return issuer
	}
	return att.Claims["fulcio_issuer"]
}

// recordAgentHistory writes down the binding that the certificates of an ID
// already show, so that it holds from now on whatever happens to them.
func (s *agentBrokerService) recordAgentHistory(ctx context.Context, tenantID string, admission brokerAdmission) error {
	if !admission.fromHistory {
		return nil
	}
	a := admission.agent
	return s.orch.RecordBrokerAgentBound(ctx, tenantID, projections.BrokerAgentBound{AgentID: a.AgentID,
		Method: a.Method, Subject: a.Subject, Source: a.BoundSource})
}

// claimAgent runs with the verified proof, before anything is signed: the ID
// must belong to this workload, or to nobody, in which case it does from now on.
// The caller holds the ID's fence.
func (s *agentBrokerService) claimAgent(ctx context.Context, tenantID, agentID string, admission brokerAdmission, att attest.Attestation) error {
	agent, held := admission.agent, admission.held
	if !held {
		if err := s.orch.RecordBrokerAgentBound(ctx, tenantID, projections.BrokerAgentBound{AgentID: agentID, Method: att.Method,
			Subject: att.Subject, Issuer: attestedIssuer(att), TrustSource: att.TrustSource, Source: store.BrokerAgentFromFirstUse}); err != nil {
			return err
		}
		var err error
		if agent, held, err = s.store.GetBrokerAgent(ctx, tenantID, agentID); err != nil {
			return err
		}
	}
	if !held || !agent.Admits(att.Method, att.Subject, attestedIssuer(att), att.TrustSource) {
		return agentBelongsElsewhere(agentID)
	}
	return s.settleAgent(ctx, tenantID, agent, att)
}

// settleAgent fills in what a binding from before does not name, from the proof that
// it just admitted, so that the next proof is held to it.
func (s *agentBrokerService) settleAgent(ctx context.Context, tenantID string, agent store.BrokerAgent, att attest.Attestation) error {
	// Certificates from before the binding name no issuer, so the same subject
	// of another cluster would pass too. The next proof settles which it is.
	if issuer := attestedIssuer(att); agent.BoundSource == store.BrokerAgentFromHistory && agent.Issuer == "" && issuer != "" {
		if err := s.orch.RecordBrokerAgentBound(ctx, tenantID, projections.BrokerAgentBound{AgentID: agent.AgentID,
			Method: agent.Method, Subject: agent.Subject, Issuer: issuer, TrustSource: att.TrustSource, Source: store.BrokerAgentFromHistory}); err != nil {
			return err
		}
	}
	if agent.TrustSource != "" || att.TrustSource == "" {
		return nil
	}
	return s.orch.RecordBrokerAgentBound(ctx, tenantID, projections.BrokerAgentBound{AgentID: agent.AgentID,
		Method: agent.Method, Subject: agent.Subject, TrustSource: att.TrustSource, Source: store.BrokerAgentSourceSettled})
}

// auditAgentRefusal records who was refused an ID and why.
func (s *agentBrokerService) auditAgentRefusal(ctx context.Context, tenantID, requester string, req api.BrokerAgentIdentityRequest, reason error) {
	if err := auditsink.Emit(ctx, s.audit, nil, "agent.identity.refused", tenantID, brokerAuditJSON(struct {
		AgentID   string `json:"agent_id"`
		Method    string `json:"method"`
		Requester string `json:"requester"`
		Reason    string `json:"reason"`
	}{req.AgentID, req.Method, requester, reason.Error()})); err != nil {
		slog.WarnContext(ctx, "agent broker: could not record a refusal", slog.String("tenant_id", tenantID), slog.String("error", err.Error()))
	}
}
