// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// Which workload an agent ID belongs to, and the decisions people make about it.
const (
	EventBrokerAgentBound      = "broker.agent.bound"
	EventBrokerAgentRegistered = "broker.agent.registered"
	EventBrokerAgentReleased   = "broker.agent.released"
	EventBrokerAgentWithdrawn  = "broker.agent.withdrawn"

	// BrokerAgentApprovalKind is the approval of a registration, a change or a
	// release where a second person decides changes of authority.
	BrokerAgentApprovalKind     = "broker_agent"
	BrokerAgentActionRegister   = "register"
	BrokerAgentActionChange     = "change"
	BrokerAgentActionRelease    = "release"
	BrokerAgentActionWithdraw   = "withdraw"
	brokerAgentCommandRefPrefix = "agent-command-sha256:"
)

// BrokerAgentBound is the payload of broker.agent.bound: the workload that first
// proved itself for the ID, or the one its certificates name.
type BrokerAgentBound struct {
	AgentID string `json:"agent_id"`
	Method  string `json:"method"`
	Subject string `json:"subject"`
	Issuer  string `json:"issuer,omitempty"`
	// TrustSource is the ID of the trust source that verified the proof. Source is how
	// the binding came to be.
	TrustSource string `json:"trust_source,omitempty"`
	Source      string `json:"source"`
}

// BrokerAgentRegistration is what a person decides about an ID.
type BrokerAgentRegistration struct {
	AgentID        string   `json:"agent_id"`
	Method         string   `json:"method"`
	Subject        string   `json:"subject"`
	SubjectPattern bool     `json:"subject_pattern,omitempty"`
	Issuer         string   `json:"issuer,omitempty"`
	TrustSource    string   `json:"trust_source,omitempty"`
	Scopes         []string `json:"scopes"`
	MaxTTLSeconds  int64    `json:"max_ttl_seconds,omitempty"`
	Requesters     []string `json:"requesters,omitempty"`
	Principals     []string `json:"principals,omitempty"`
}

// BrokerAgentRegistered is the payload of broker.agent.registered.
type BrokerAgentRegistered struct {
	Registration BrokerAgentRegistration     `json:"registration"`
	UpdatedBy    string                      `json:"updated_by"`
	Approval     *store.OperationApprovalUse `json:"approval,omitempty"`
}

// BrokerAgentEnded is the payload of broker.agent.released and .withdrawn.
type BrokerAgentEnded struct {
	AgentID   string `json:"agent_id"`
	UpdatedBy string `json:"updated_by"`
	Reason    string `json:"reason"`
	// AlsoAgentIDs names the other agents withdrawn by the same command.
	AlsoAgentIDs []string                    `json:"also_agent_ids,omitempty"`
	Approval     *store.OperationApprovalUse `json:"approval,omitempty"`
}

// BrokerAgentApprovalBinding is what an approval of a change binds: the ID, and
// the digest of the exact command. The request is built and checked with it.
func BrokerAgentApprovalBinding(action string, command any) (resourceID, evidence string, err error) {
	var agentID string
	switch c := command.(type) {
	case BrokerAgentRegistration:
		agentID = c.AgentID
	case BrokerAgentEnded:
		agentID, c.Approval, c.UpdatedBy = c.AgentID, nil, ""
		command = c
	default:
		return "", "", fmt.Errorf("projections: unknown agent command %T", command)
	}
	raw, err := json.Marshal(command)
	if err != nil {
		return "", "", err
	}
	return "agent:" + crypto.SHA256Hex([]byte(store.BrokerAgentFold(agentID))),
		brokerAgentCommandRefPrefix + crypto.SHA256Hex(append([]byte(action+"\n"), raw...)), nil
}

func init() {
	for _, event := range []string{EventBrokerAgentBound, EventBrokerAgentRegistered, EventBrokerAgentReleased, EventBrokerAgentWithdrawn} {
		knownSchemaVersions[event] = map[int]bool{1: true}
	}
}

func (p *Projector) consumeBrokerAgentApprovalTx(ctx context.Context, tx pgx.Tx, e events.Event, use *store.OperationApprovalUse, command any, actions ...string) error {
	if use == nil {
		return nil
	}
	resourceID, evidence, err := BrokerAgentApprovalBinding(use.Action, command)
	if err != nil {
		return err
	}
	allowed, bound := false, false
	for _, action := range actions {
		allowed = allowed || use.Action == action
	}
	for _, ref := range use.EvidenceRefs {
		bound = bound || strings.HasPrefix(ref, brokerAgentCommandRefPrefix) && ref == evidence
	}
	if use.ResourceKind != BrokerAgentApprovalKind || use.ResourceID != resourceID || !allowed || !bound {
		return fmt.Errorf("projections: %s carries an approval for another command", e.Type)
	}
	eventID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("broker-agent-approval\x00"+e.TenantID+"\x00"+e.ID)).String()
	return p.store.ConsumeOperationApprovalTx(ctx, tx, e.TenantID, *use, eventID, e.Time)
}

func (p *Projector) applyBrokerAgentTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventBrokerAgentBound:
		var d BrokerAgentBound
		if err := json.Unmarshal(e.Data, &d); err != nil {
			return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		if d.Source == store.BrokerAgentSourceSettled {
			return true, p.store.SettleBrokerAgentSourceTx(ctx, tx, e.TenantID, d.AgentID, d.TrustSource, e.Time, e.Sequence)
		}
		return true, p.store.BindBrokerAgentTx(ctx, tx, e.TenantID, store.BrokerAgent{AgentID: d.AgentID, Method: d.Method,
			Subject: d.Subject, Issuer: d.Issuer, TrustSource: d.TrustSource, BoundSource: d.Source, UpdatedAt: e.Time}, e.Sequence)
	case EventBrokerAgentRegistered:
		var d BrokerAgentRegistered
		if err := json.Unmarshal(e.Data, &d); err != nil {
			return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		r := d.Registration
		if err := p.consumeBrokerAgentApprovalTx(ctx, tx, e, d.Approval, r, BrokerAgentActionRegister, BrokerAgentActionChange); err != nil {
			return true, err
		}
		return true, p.store.UpsertBrokerAgentTx(ctx, tx, e.TenantID, store.BrokerAgent{AgentID: r.AgentID, State: store.BrokerAgentActive,
			Registered: true, Method: r.Method, Subject: r.Subject, SubjectPattern: r.SubjectPattern, Issuer: r.Issuer, TrustSource: r.TrustSource,
			Scopes: r.Scopes, MaxTTLSeconds: r.MaxTTLSeconds, Requesters: r.Requesters, Principals: r.Principals,
			BoundSource: store.BrokerAgentFromRegistration, UpdatedBy: d.UpdatedBy, UpdatedAt: e.Time}, e.Sequence)
	case EventBrokerAgentReleased:
		var d BrokerAgentEnded
		if err := json.Unmarshal(e.Data, &d); err != nil {
			return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		if err := p.consumeBrokerAgentApprovalTx(ctx, tx, e, d.Approval, d, BrokerAgentActionRelease); err != nil {
			return true, err
		}
		return true, p.store.UpsertBrokerAgentTx(ctx, tx, e.TenantID, store.BrokerAgent{AgentID: d.AgentID,
			State: store.BrokerAgentReleased, UpdatedBy: d.UpdatedBy, Reason: d.Reason, UpdatedAt: e.Time}, e.Sequence)
	case EventBrokerAgentWithdrawn:
		var d BrokerAgentEnded
		if err := json.Unmarshal(e.Data, &d); err != nil {
			return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		if err := p.consumeBrokerAgentApprovalTx(ctx, tx, e, d.Approval, d, BrokerAgentActionWithdraw); err != nil {
			return true, err
		}
		return true, p.store.WithdrawBrokerAgentTx(ctx, tx, e.TenantID, store.BrokerAgent{AgentID: d.AgentID,
			State: store.BrokerAgentWithdrawn, UpdatedBy: d.UpdatedBy, Reason: d.Reason, UpdatedAt: e.Time}, e.Sequence)
	}
	return false, nil
}

// brokerAgentApprovalPrivacyRules covers the approval a decision spent.
func brokerAgentApprovalPrivacyRules() []events.PrivacyFieldRule {
	const opaque = events.PrivacyFieldOpaqueExact
	return []events.PrivacyFieldRule{
		privacyRule("/approval/request_id", opaque), privacyRule("/approval/intent_digest", opaque),
		privacyRule("/approval/requester", events.PrivacyFieldIdentityExact), privacyRule("/approval/resource_kind", opaque),
		privacyRule("/approval/resource_id", opaque), privacyRule("/approval/action", opaque),
		privacyRule("/approval/from_state", opaque), privacyRule("/approval/to_state", opaque),
		privacyRule("/approval/target_version", opaque), privacyRule("/approval/required_approvals", opaque),
		privacyRule("/approval/reason", events.PrivacyFieldFreeTextClear),
		privacyRule("/approval/evidence_refs", events.PrivacyFieldFreeTextClear), privacyRule("/approval/issuance", opaque),
	}
}

func addBrokerAgentPrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	const (
		exact  = events.PrivacyFieldIdentityExact
		token  = events.PrivacyFieldSubjectToken
		opaque = events.PrivacyFieldOpaqueExact
		text   = events.PrivacyFieldFreeTextClear
	)
	policies[privacyEventPolicyKey{EventBrokerAgentBound, 1}] = privacyRules(
		privacyRule("/agent_id", token), privacyRule("/method", opaque), privacyRule("/subject", token),
		privacyRule("/issuer", opaque), privacyRule("/trust_source", opaque), privacyRule("/source", opaque))
	registered := []events.PrivacyFieldRule{
		privacyRule("/registration/agent_id", token), privacyRule("/registration/method", opaque),
		privacyRule("/registration/subject", token), privacyRule("/registration/subject_pattern", opaque),
		privacyRule("/registration/issuer", opaque), privacyRule("/registration/trust_source", opaque), privacyRule("/registration/scopes/*", token),
		privacyRule("/registration/max_ttl_seconds", opaque), privacyRule("/registration/requesters/*", exact),
		privacyRule("/registration/principals/*", exact), privacyRule("/updated_by", exact),
	}
	policies[privacyEventPolicyKey{EventBrokerAgentRegistered, 1}] = privacyRules(append(registered, brokerAgentApprovalPrivacyRules()...)...)
	ended := []events.PrivacyFieldRule{
		privacyRule("/agent_id", token), privacyRule("/updated_by", exact), privacyRule("/reason", text),
		privacyRule("/also_agent_ids/*", token),
	}
	for _, event := range []string{EventBrokerAgentReleased, EventBrokerAgentWithdrawn} {
		policies[privacyEventPolicyKey{event, 1}] = privacyRules(append(ended, brokerAgentApprovalPrivacyRules()...)...)
	}
}

func addBrokerAgentPrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventBrokerAgentBound, 1}] = privacyPayloadShape[BrokerAgentBound]()
	shapes[privacyEventPolicyKey{EventBrokerAgentRegistered, 1}] = privacyPayloadShape[BrokerAgentRegistered]()
	shapes[privacyEventPolicyKey{EventBrokerAgentReleased, 1}] = privacyPayloadShape[BrokerAgentEnded]()
	shapes[privacyEventPolicyKey{EventBrokerAgentWithdrawn, 1}] = privacyPayloadShape[BrokerAgentEnded]()
}
