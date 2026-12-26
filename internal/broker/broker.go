// SPDX-License-Identifier: BUSL-1.1

// Package broker is the AI-agent / non-human-identity broker (S11.10, F61): a
// first-class surface for issuing and governing the identities of autonomous AI
// agents and MCP tools. Each identity is short-lived and attested (built over
// ephemeral issuance + the attestation pipeline), policy-scoped (gated by the
// S10.1 policy engine on every issuance), and fully audited (AN-2). An agent's
// blast radius is queryable in the credential graph, and revocation is one action.
package broker

import (
	"context"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/ephemeral"
	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/policy"
)

// PolicyGate is the policy decision seam (S10.1). policy.Engine satisfies it.
type PolicyGate interface {
	Evaluate(ctx context.Context, in policy.Input) (policy.Decision, error)
}

// Compile-time proof that the S10.1 engine is a valid gate for the broker.
var _ PolicyGate = (*policy.Engine)(nil)

// Revoker marks an issued credential revoked (KRL/CRL/status). It is a seam so the
// broker is testable without the revocation subsystem.
type Revoker interface {
	Revoke(ctx context.Context, tenantID, credentialID string) error
}

// Config configures a Broker.
type Config struct {
	TenantID string
	Issuer   *ephemeral.Issuer // attested, short-TTL issuance (S11.9)
	Policy   PolicyGate        // S10.1 gate; required
	Graph    *graph.Graph      // shared with the ephemeral verifier so edges connect
	Audit    auditsink.Auditor
	Revoker  Revoker
	// AuthorizedAtSigning says that the Issuer's signing step calls
	// AuthorizeAttested. The policy then decides once, with the whole input,
	// after the proof and before the signature.
	AuthorizedAtSigning bool
}

// Broker issues and governs AI-agent / NHI identities.
type Broker struct {
	cfg Config
	// issuancePrecondition is the optional, feature-neutral chain-bound issuance
	// precondition attached via WithIssuancePrecondition (issuanceprecondition.go).
	// Nil by default: the free single-hop Issue path never consults it, so an
	// unlicensed / core-only broker behaves exactly as before (INV-A10).
	issuancePrecondition IssuancePrecondition
}

// New validates configuration and constructs a Broker. Optional BrokerOptions
// (today only WithIssuancePrecondition) attach the feature-neutral chain-bound
// issuance seam; with no options the broker is exactly the single-hop broker it was
// before the seam existed.
func New(cfg Config, opts ...BrokerOption) (*Broker, error) {
	if cfg.TenantID == "" {
		return nil, fmt.Errorf("broker: TenantID required (AN-1)")
	}
	if cfg.Issuer == nil {
		return nil, fmt.Errorf("broker: Issuer required")
	}
	if cfg.Policy == nil {
		return nil, fmt.Errorf("broker: Policy gate required (S10.1)")
	}
	if cfg.Graph == nil {
		cfg.Graph = graph.New()
	}
	if cfg.Audit == nil {
		cfg.Audit = auditsink.Nop{}
	}
	b := &Broker{cfg: cfg}
	for _, opt := range opts {
		if opt != nil {
			opt(b)
		}
	}
	return b, nil
}

// IssueRequest requests an agent identity.
type IssueRequest struct {
	AgentID        string
	Method         string // attestation method
	Payload        []byte // attestation proof
	PublicKeyDER   []byte
	Scopes         []string
	IdempotencyKey string
	// Requester is the authenticated principal making the request. It is a
	// policy input after attestation (N0252); it is never taken from the proof.
	Requester string
}

// AgentIdentity is an issued, attested, policy-scoped agent identity.
type AgentIdentity struct {
	AgentID      string
	NodeID       string
	Subject      string
	CredentialID string
	CertDER      []byte
	Scopes       []string
	NotAfter     time.Time
	Attestation  attest.Attestation
}

func agentNodeID(id string) string { return "agent:" + id }

// Issue gates the request through policy (S10.1), mints an attested short-TTL
// credential (S11.9), records the agent and its credential in the graph, and
// audits the action. A policy-denied request mints nothing.
func (b *Broker) Issue(ctx context.Context, req IssueRequest) (AgentIdentity, error) {
	if req.AgentID == "" {
		return AgentIdentity{}, fmt.Errorf("broker: AgentID required")
	}
	if !b.cfg.AuthorizedAtSigning {
		if err := b.authorizeAsserted(ctx, req); err != nil {
			return AgentIdentity{}, err
		}
	}
	res, err := b.cfg.Issuer.Issue(ctx, ephemeral.Request{
		Method: req.Method, Payload: req.Payload, PublicKeyDER: req.PublicKeyDER, IdempotencyKey: req.IdempotencyKey,
	})
	if err != nil {
		return AgentIdentity{}, err
	}
	// N0252: without a hook in the signing step, the policy saw only the
	// caller's claims. Evaluate with the VERIFIED attestation, and do not record
	// or return the identity when that denies.
	if !b.cfg.AuthorizedAtSigning {
		if err := b.AuthorizeAttested(ctx, req, res.Attestation); err != nil {
			if b.cfg.Revoker != nil && res.CredentialID != "" {
				_ = b.cfg.Revoker.Revoke(ctx, b.cfg.TenantID, res.CredentialID)
			}
			return AgentIdentity{}, err
		}
	}
	return b.recordIssuedIdentity(ctx, req, issuedIdentityMaterial{
		Subject:      res.Subject,
		CredentialID: res.CredentialID,
		CertDER:      res.CertDER,
		NotAfter:     res.NotAfter,
		Attestation:  res.Attestation,
	}), nil
}

// authorizeAsserted asks the policy about the request before any proof is read,
// for a caller that cannot ask from inside the signing step.
func (b *Broker) authorizeAsserted(ctx context.Context, req IssueRequest) error {
	dec, err := b.cfg.Policy.Evaluate(ctx, policy.Input{
		Action:   policy.ActionIssue,
		TenantID: b.cfg.TenantID,
		Subject:  req.AgentID,
		Attrs: map[string]any{
			"agent_id":           req.AgentID,
			"scopes":             req.Scopes,
			"attestation_method": req.Method,
		},
	})
	if err != nil {
		return fmt.Errorf("broker: policy: %w", err)
	}
	if !dec.Allow {
		_ = auditsink.Emit(ctx, b.cfg.Audit, nil, "agent.identity.refused", b.cfg.TenantID,
			auditsink.Object("agent_id", req.AgentID, "reason", dec.Reason))
		return fmt.Errorf("broker: policy denied agent %q: %s", req.AgentID, dec.Reason)
	}
	return nil
}

// AuthorizeAttested evaluates the policy gate with the verified attestation as
// input: the attested subject, method and selectors and the authenticated
// requester, beside the asserted agent id and scopes (N0252). It returns an
// error when the gate denies. It performs no mint and is safe to call from an
// issuer's signing step, after the proof is verified and before the key is used.
func (b *Broker) AuthorizeAttested(ctx context.Context, req IssueRequest, att attest.Attestation) error {
	in := policy.Input{
		Action:   policy.ActionIssue,
		TenantID: b.cfg.TenantID,
		Subject:  req.AgentID,
		Actor:    req.Requester,
		Attrs: map[string]any{
			"agent_id":            req.AgentID,
			"scopes":              req.Scopes,
			"attestation_method":  att.Method,
			"attested_subject":    att.Subject,
			"attested_selectors":  append([]string(nil), att.Selectors...),
			"requester":           req.Requester,
			"attestation_checked": true,
		},
	}
	dec, err := b.cfg.Policy.Evaluate(ctx, in)
	if err != nil {
		return fmt.Errorf("broker: policy: %w", err)
	}
	if !dec.Allow {
		_ = auditsink.Emit(ctx, b.cfg.Audit, nil, "agent.identity.refused", b.cfg.TenantID,
			auditsink.Object("agent_id", req.AgentID, "reason", dec.Reason))
		return fmt.Errorf("broker: policy denied agent %q: %s", req.AgentID, dec.Reason)
	}
	return nil
}

type issuedIdentityMaterial struct {
	Subject      string
	CredentialID string
	CertDER      []byte
	NotAfter     time.Time
	Attestation  attest.Attestation
}

func (b *Broker) recordIssuedIdentity(ctx context.Context, req IssueRequest, mat issuedIdentityMaterial) AgentIdentity {
	if mat.Subject == "" {
		mat.Subject = req.AgentID
	}
	if mat.CredentialID == "" {
		mat.CredentialID = req.IdempotencyKey
	}
	nodeID := agentNodeID(req.AgentID)
	b.cfg.Graph.AddNode(graph.Node{
		ID: nodeID, Kind: graph.KindWorkload, Name: req.AgentID,
		Attrs: map[string]string{"tenant_id": b.cfg.TenantID, "kind": "ai-agent", "scopes": strings.Join(req.Scopes, ",")},
	})
	b.cfg.Graph.AddNode(graph.Node{
		ID: mat.CredentialID, Kind: graph.KindCredential, Name: mat.Subject,
		Attrs: map[string]string{"tenant_id": b.cfg.TenantID},
	})
	b.cfg.Graph.AddEdge(graph.Edge{From: nodeID, To: mat.CredentialID, Type: graph.EdgeOwns})
	_ = auditsink.Emit(ctx, b.cfg.Audit, nil, "agent.identity.issued", b.cfg.TenantID,
		auditsink.Object("agent_id", req.AgentID, "credential_id", mat.CredentialID, "subject", mat.Subject))
	return AgentIdentity{
		AgentID:      req.AgentID,
		NodeID:       nodeID,
		Subject:      mat.Subject,
		CredentialID: mat.CredentialID,
		CertDER:      mat.CertDER,
		Scopes:       req.Scopes,
		NotAfter:     mat.NotAfter,
		Attestation:  mat.Attestation,
	}
}

// Revoke revokes every credential the agent owns in one action and audits it.
func (b *Broker) Revoke(ctx context.Context, agentID string) error {
	nodeID := agentNodeID(agentID)
	if _, ok := b.cfg.Graph.Node(nodeID); !ok {
		return fmt.Errorf("broker: unknown agent %q", agentID)
	}
	creds := b.cfg.Graph.Neighbors(nodeID, graph.EdgeOwns)
	for _, c := range creds {
		if b.cfg.Revoker != nil {
			if err := b.cfg.Revoker.Revoke(ctx, b.cfg.TenantID, c.ID); err != nil {
				return fmt.Errorf("broker: revoke %s: %w", c.ID, err)
			}
		}
		n, _ := b.cfg.Graph.Node(c.ID)
		if n.Attrs == nil {
			n.Attrs = map[string]string{}
		}
		n.Attrs["revoked"] = "true"
		b.cfg.Graph.AddNode(n)
	}
	return b.cfg.Audit.Audit(ctx, "agent.identity.revoked", b.cfg.TenantID,
		auditsink.Object("agent_id", agentID, "credentials", len(creds)))
}

// BlastRadius returns everything reachable from the agent in the credential graph
// — its credentials and the attestations they exhibit — so an operator can see an
// agent's exposure before acting.
func (b *Broker) BlastRadius(agentID string) []graph.Node {
	return b.cfg.Graph.Reachable(agentNodeID(agentID))
}
