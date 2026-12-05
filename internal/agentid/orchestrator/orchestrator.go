// SPDX-License-Identifier: BUSL-1.1

// Package orchestrator is the AGID licensed-outbox worker: the PRODUCTION CALLER that
// DRAINS the AGID outbox destinations enqueued by internal/agentid/api and DRIVES the AGID
// mechanisms, exactly as internal/succession/orchestrator drains pcas.succession-request and
// drives the minter. It is the control-plane counterpart to the API: the API stages a
// request onto the AN-6 outbox and returns an id; this worker turns that staged request
// into a real invocation of the mechanism.
//
// It registers, on the server's outbox dispatcher (INT-04, via the FeatureAgentDelegation
// attach block), handlers for the two AGID user journeys plus the cascade's own job
// destinations:
//
//   - agentid.issue-chain-bound  -> issuance.go: compute the reachability verdict with
//     reach.NewEngine (the production caller for the reach engine), then drive
//     broker.IssueChainBound (which consults the AGID-04 in-signer gate via the
//     brokerstore precondition). The reach ceiling policy (reach.NewCeilingPolicy), the
//     agent-stack tool sets (agentstack.NewRegisteredToolSet / delegation.NewToolRegistry),
//     and the directive-backed revocation reader (revoke.NewDirectiveRevocationReader)
//     are all constructed here so those previously test-only constructors gain a
//     non-test caller on the attach path.
//   - agentid.revoke-directive   -> revocation.go: drive revoke.NewCascade
//     (descendant determination + transactional per-descendant job enqueue).
//   - agent.revocation.job       -> revocation.go: drive revoke.NewExecutor (idempotent
//     job execution + signed evidence), then check the terminal transition
//     (revoke.NewTerminalTransition) + the interval monitor (revoke.NewIntervalMonitor).
//   - agent.revocation.downstream-plane -> acknowledged (the KRL/CRL publication is the
//     downstream plane's concern; here it is a successful no-op so the outbox row marks
//     delivered, mirroring PCAS's pcas.rp-publish ack).
//
// INT-WIRE substrate. When the server has an out-of-process signer, this worker drives
// chain-bound issuance over that signer through GatedIssue: the control plane computes and
// signs a reachability verdict, the signer verifies the verdict and delegation chain
// inside the AN-4 boundary, then the signer mints and returns only public material. When
// the signer or its durable trust floor is absent, the same path fails closed rather than
// issuing an unverified credential. The reachability, cascade, executor, terminal, and
// evidence mechanisms all run for real against the live store/log/outbox the deps provide.
//
// It reuses the core store, its RLS-scoped transaction, the core event log, and the
// core outbox table; it forks none of them (AN-6). It holds no issuance key material; the
// per-job/aggregate evidence signer is a durable purpose-constrained key in the isolated
// AN-4 signer. The control plane holds only its remote handle and public key.
package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"trstctl.com/trstctl/internal/agentid/reach"

	agidapi "trstctl.com/trstctl/internal/agentid/api"
	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/agentid/revoke"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/editionseam"
	coreorch "trstctl.com/trstctl/internal/orchestrator"
)

// The AGID outbox destinations this worker drains. The two journey destinations mirror
// the constants internal/agentid/api enqueues under (same string value, duplicated to keep the
// API off the mechanism import graph, exactly as PCAS duplicates its destination). The
// cascade job destinations are re-exported from internal/agentid/revoke.
const (
	// IssuanceRequestDestination carries a staged chain-bound issuance request from the
	// AGID API. Its handler drives reach.NewEngine + broker.IssueChainBound.
	IssuanceRequestDestination = agidapi.IssuanceRequestDestination // "agentid.issue-chain-bound"
	// RevocationDirectiveDestination carries a staged revocation directive from the AGID
	// API. Its handler drives revoke.NewCascade.
	RevocationDirectiveDestination = agidapi.RevocationDirectiveDestination // "agentid.revoke-directive"
	// RevocationJobDestination is the per-descendant cascade job the cascade enqueues.
	// Its handler drives revoke.NewExecutor and then the terminal transition.
	RevocationJobDestination = revoke.DestinationRevocationJob // "agent.revocation.job"
	// DownstreamPlaneDestination is the downstream trust-plane revocation-entry
	// publication (KRL/CRL). Acknowledged here (the downstream plane consumes it).
	DownstreamPlaneDestination = revoke.DestinationDownstreamPlane // "agent.revocation.downstream-plane"
	// AttestationBindingDestination is the attestation-binding publish intent the
	// brokerstore recorder enqueues in the SAME transaction as every chain-bound
	// issuance (AN-6). Before this worker owned it, the row was undeliverable
	// (AUD-5): it burned all ten attempts against "unsupported first-party outbox
	// destination" and dead-lettered — one permanent dead-letter row plus ten
	// error-logged failures per issuance, forever.
	AttestationBindingDestination = delegation.AttestationBindingDestination // "agid.attestation.bound"
)

// NewLicensedOutboxFactory returns the AGID licensed-outbox factory (INT-04). The
// control-plane attach seam registers it on the server's outbox dispatcher, gated on the
// AGID (FeatureAgentDelegation) license, which makes the AGID mechanisms real production
// callers: an agentid.issue-chain-bound message enqueued by the API is drained here and
// driven through reach.NewEngine + broker.IssueChainBound; an agentid.revoke-directive
// message is driven through the cascade; the cascade's own jobs execute through the
// executor and converge to the terminal transition. It mirrors PCAS
// orchestrator.NewLicensedOutboxFactory exactly.
func NewLicensedOutboxFactory(options ...Option) editionseam.LicensedOutboxFactory {
	return func(d editionseam.LicensedOutboxDeps) (editionseam.LicensedOutboxHandler, error) {
		if d.Store == nil {
			return nil, errors.New("agentid outbox: nil store")
		}
		// Every process reopens the same evidence-only handle. An absent signer fails
		// closed instead of minting a self-authorizing local proof.
		evidenceSigner, err := revoke.BindEvidenceSigner(context.Background(), d.AGIDEvidenceCustody)
		if err != nil {
			return nil, fmt.Errorf("agentid outbox: %w", err)
		}
		h, err := newHandler(d, evidenceSigner)
		if err != nil {
			return nil, err
		}
		for _, option := range options {
			option(h)
		}
		return h, nil
	}
}

// Option adjusts the composed handler at attach time.
type Option func(*handler)

// WithReachCeilingPolicy replaces the default tenant-only reachability bound
// with the operator's per-class ceilings (C0053). A nil policy keeps the default.
func WithReachCeilingPolicy(policy *reach.CeilingPolicy) Option {
	return func(h *handler) {
		if policy != nil && h != nil && h.issue != nil {
			h.issue.policy = policy
		}
	}
}

// handler is the composed AGID licensed-outbox handler. It holds the live substrates the
// mechanisms run against (store, log, outbox, repo) and the control-plane evidence signer,
// and routes each AGID destination to the mechanism it drives.
type handler struct {
	deps    editionseam.LicensedOutboxDeps
	signer  crypto.Signer
	issue   *issuanceWorker
	cascade *cascadeWorker
}

// DeliverLicensed routes the AGID outbox destinations. It returns handled=false for a
// non-AGID destination so the composed (chained) handler can try the next edition's
// handler, exactly as the PCAS handler does.
func (h *handler) DeliverLicensed(ctx context.Context, m coreorch.Message) (bool, error) {
	switch m.Destination {
	case IssuanceRequestDestination: // agentid.issue-chain-bound
		return true, h.issue.deliver(ctx, m)
	case RevocationDirectiveDestination: // agentid.revoke-directive
		return true, h.cascade.deliverDirective(ctx, m)
	case RevocationJobDestination: // agent.revocation.job
		return true, h.cascade.deliverJob(ctx, m)
	case DownstreamPlaneDestination: // agent.revocation.downstream-plane
		// The revocation entry is already durable in the ledger (the executor recorded the
		// effect + signed evidence); downstream-plane KRL/CRL push is the downstream
		// plane's concern. A successful no-op marks the outbox row delivered, mirroring
		// PCAS's pcas.rp-publish ack.
		return true, nil
	case AttestationBindingDestination: // agid.attestation.bound
		// The attestation binding and its ledger facts are ALREADY durable when this
		// intent is drained: the recorder wrote the binding row in the same
		// transaction as the enqueue and appended the issuance facts on commit.
		// Acknowledging marks the publish intent delivered under its idempotency
		// key, exactly like the downstream-plane ack above; a future downstream
		// attestation-binding consumer hooks in here. Leaving the row unowned made
		// every chain-bound issuance dead-letter (AUD-5).
		return true, nil
	default:
		return false, nil
	}
}
