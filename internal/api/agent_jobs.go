// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"time"
)

// The agent job ledger's operations surface (epic A1).
//
// Once work is executed by agents rather than by the control plane, "is the
// fabric moving?" becomes an operational question with no other way to answer it.
// A queue that has stopped draining looks exactly like a quiet estate until
// something expires.
//
// This is shaped like the bulkhead surface it sits beside: process-wide counters
// and one age, never tenant identifiers, payloads or credentials. An operator has
// to be able to see the fabric is healthy without being handed anyone's data to
// see it.

// AgentJobQueue is per-kind claim health.
type AgentJobQueue struct {
	// Kind is the job kind (the outbox destination).
	Kind string `json:"kind"`
	// Enabled reports whether an operator has made this kind claimable. Disabled
	// queues can retain pending work; disabling claims does not drain the queue.
	Enabled bool `json:"enabled"`
	// Pending is work waiting for an agent to take it.
	Pending int `json:"pending"`
	// Claimed is work an agent holds right now.
	Claimed int `json:"claimed"`
	// OldestUnclaimedSeconds is how long the oldest waiting job has waited. This
	// is the number that says a fabric has stalled: depth alone cannot
	// distinguish a busy queue from a stuck one.
	OldestUnclaimedSeconds int `json:"oldest_unclaimed_seconds,omitempty"`
}

// AgentJobPosture is the served job-ledger health view.
type AgentJobPosture struct {
	// Served reports whether the agent channel is mounted at all. Without it the
	// queues below are meaningless rather than empty.
	Served bool `json:"served"`
	// ClaimableKinds are the kinds an operator has enabled. Empty means the
	// ledger is served and hands nothing out — the honest default until an
	// agent-side executor for a kind exists.
	ClaimableKinds []string        `json:"claimable_kinds"`
	GeneratedAt    time.Time       `json:"generated_at"`
	Queues         []AgentJobQueue `json:"queues"`
	// Redemptions is credential-custody health (epic A3): how many redeemed
	// credentials are held by relays right now, how many have ever been handed
	// out, and how long the oldest live one has been held. Counts and one age,
	// never a tenant, agent, reference name or value.
	Redemptions AgentJobRedemptions `json:"redemptions"`
	// Receipts is the signed-receipt ledger (epic A1): how many terminal reports
	// carried a signature this control plane could verify, and how many were
	// refused because it could not.
	Receipts AgentJobReceipts `json:"receipts"`
}

// AgentJobReceipts is the served receipt-verification view.
//
// Every terminal report must carry a signature the agent made with the key
// behind its channel certificate, so this is the number that says whether the
// fabric's evidence is intact — not whether jobs are succeeding.
type AgentJobReceipts struct {
	// Verified receipts checked out against the presenting certificate.
	Verified int `json:"verified"`
	// Rejected reports were refused. Non-zero is worth looking at even when the
	// queue is healthy: somebody's agent believes it did work this ledger will
	// not record, and until the cause is fixed that work is neither done nor
	// requeued in anyone's understanding.
	Rejected int `json:"rejected"`
	// LastRejectedReason distinguishes the two very different causes — a clock
	// that has drifted, and a signature that is not from the certificate on the
	// connection. A count alone cannot, and they need opposite responses.
	LastRejectedReason string     `json:"last_rejected_reason,omitempty"`
	LastRejectedAt     *time.Time `json:"last_rejected_at,omitempty"`
}

// AgentJobRedemptions is the served credential-custody view.
type AgentJobRedemptions struct {
	// Live credentials are held by some relay right now. Each one is material
	// outside the seal, so this is the number an operator watches.
	Live int `json:"live"`
	// Total is every redemption ever recorded.
	Total int `json:"total"`
	// OldestLiveSeconds is how long the oldest live redemption has been held. A
	// value past the maximum claim lease means a relay is holding material for a
	// claim that should have lapsed — the shape of a stuck attempt.
	OldestLiveSeconds int `json:"oldest_live_seconds,omitempty"`
}

// AgentJobPostureProvider reads live job-ledger health. It is evaluated at request
// time because API construction precedes agent-channel construction, and because
// the counters are only useful fresh.
type AgentJobPostureProvider func(ctx context.Context) (AgentJobPosture, error)

// WithAgentJobPosture wires the assembled job ledger into the always-registered
// operations route.
func WithAgentJobPosture(provider AgentJobPostureProvider) Option {
	return func(c *config) { c.agentJobPosture = provider }
}

func (a *API) getAgentJobPosture(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.tenant(r); !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.agentJobPosture == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "agent job ledger is not assembled"))
		return
	}
	posture, err := a.agentJobPosture(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	if tenantID, _ := a.tenant(r); !a.deploymentPostureVisible(r.Context(), tenantID) {
		// The ledger counts are deployment-wide; other tenants see only which
		// kinds are claimable (C0289).
		posture = AgentJobPosture{Served: posture.Served, ClaimableKinds: posture.ClaimableKinds, GeneratedAt: posture.GeneratedAt}
	}
	if posture.Queues == nil {
		posture.Queues = []AgentJobQueue{}
	}
	if posture.ClaimableKinds == nil {
		posture.ClaimableKinds = []string{}
	}
	if posture.GeneratedAt.IsZero() {
		posture.GeneratedAt = time.Now().UTC()
	}
	a.writeJSON(w, http.StatusOK, posture)
}
