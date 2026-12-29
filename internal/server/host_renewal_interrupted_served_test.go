// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"github.com/jackc/pgx/v5"

	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	agentrelay "trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/custody"
)

// lossyChannel loses the agent's final report: the host did its work, the control plane
// never hears of it.
type lossyChannel struct {
	*servedHostRelayChannel
	lost int
}

func (c *lossyChannel) ReportHostRenewResultWithCustody(_ context.Context, _ int64, _ int,
	_, _, _, _ string, _ custody.Record, _, _, _ string) (bool, error) {
	c.lost++
	return false, errors.New("the connection to the control plane was lost")
}

// passLosingReport is one agent pass whose report never arrives.
func (h *healingHost) passLosingReport(label string) *lossyChannel {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.t.Context(), 90*time.Second)
	defer cancel()
	profile := connector.LocalOpsConfig{AllowedRoots: []string{h.root},
		Actions: []connector.LocalAction{{LogicalName: "nginx", Command: regularHostCommand(h.t, h.reload), Timeout: 5 * time.Second}}}
	channel := &lossyChannel{servedHostRelayChannel: &servedHostRelayChannel{client: h.client, identity: h.identity}}
	if _, err := agentrelay.RunOnceWithSelfUpgradeAndHostRollback(ctx, channel, http.DefaultClient, profile, nil, nil, h.state, 1, 60); err != nil {
		h.t.Fatalf("%s: agent pass: %v", label, err)
	}
	return channel
}

// lapseLeases ends every lease an agent holds, as a control plane that restarted or a clock
// that jumped past the lease does, and returns the jobs to the queue.
func (h *healingHost) lapseLeases() {
	h.t.Helper()
	if err := h.store.WithTenant(h.t.Context(), h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(h.t.Context(), `UPDATE outbox SET claim_expires_at = now() - interval '1 minute', agent_next_attempt_at = now() - interval '1 second'
		  WHERE tenant_id = $1 AND destination = 'endpoint.renew' AND status = 'pending' AND claimed_by_agent_id IS NOT NULL`, h.tenant)
		return err
	}); err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.store.ReclaimExpiredAgentJobs(h.t.Context(), time.Now()); err != nil {
		h.t.Fatal(err)
	}
}

// runsEnded checks that no run of this identity is left reading "running" once the
// recovery worker has looked at the jobs.
func (h *healingHost) runsEnded(label string) {
	h.t.Helper()
	var cursor hostRotationRecoveryCursor
	for i := 0; i < 6; i++ {
		if err := h.srv.reconcileHostRotationResults(h.t.Context(), &cursor); err != nil {
			h.t.Fatalf("%s: %v", label, err)
		}
	}
	var open int
	if err := h.store.WithTenant(h.t.Context(), h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(h.t.Context(), `SELECT count(*) FROM lifecycle_rotation_runs r JOIN outbox j ON j.tenant_id = r.tenant_id
			AND j.idempotency_key = 'host-renew:renew:' || r.idempotency_key
			WHERE r.tenant_id = $1 AND r.identity_id = $2 AND r.status = 'running' AND j.status IN ('delivered', 'failed', 'cancelled')`,
			h.tenant, h.identityID).Scan(&open)
	}); err != nil {
		h.t.Fatal(err)
	}
	if open != 0 {
		h.t.Fatalf("%s: %d runs of ended jobs still read running", label, open)
	}
}

// A renewal that is interrupted anywhere ends with a valid certificate on the host and no
// person, and the key of what is in service is never lost.
func TestServedInterruptedHostRenewalsFinishWithoutAPerson(t *testing.T) {
	host := newHealingHost(t, "interrupted.test", "720h", nil)
	ctx := t.Context()
	current := host.issueFirst()

	// After the claim: the agent claimed the job and was gone; the lease passes.
	host.startRenewal("after-claim")
	claimed, err := host.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 1, LeaseSeconds: 60})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claim: %d jobs, %v", len(claimed.Jobs), err)
	}
	stale := claimed.Jobs[0]
	host.lapseLeases()
	current = host.healed("restart after the claim", current)
	host.runsEnded("after the claim")

	// A report of the first claim that comes after the lease, and after the job was
	// done, changes nothing.
	late := host.report(t, stale.JobID, stale.Attempt, transport.JobOutcomeFailed, "the machine woke up late", "")
	if _, err := host.client.ReportJobResult(ctx, late); err != nil {
		t.Logf("the late report is refused: %v", err)
	}
	if host.status() != "deployed" || host.served() != current {
		t.Fatalf("a late report changed the site: %s, serving %s", host.status(), host.served())
	}

	// After the signature, before the installation: the service refuses, the control plane
	// restarts, the service is repaired. The same job installs with its own key.
	host.reload = regularHostCommand(t, "/usr/bin/false")
	host.startRenewal("after-signature")
	if channel := host.pass("refused"); channel.lastOutcome != transport.JobOutcomeFailed {
		t.Fatalf("the refused install = %q", channel.lastOutcome)
	}
	if host.served() != current || host.pendingSlots() != 1 {
		t.Fatalf("serving %s with %d kept keys; want the current certificate and the signed key kept", host.served(), host.pendingSlots())
	}
	host.lapseLeases()
	host.reload = regularHostCommand(t, "/usr/bin/true")
	host.dueNow()
	current = host.healed("restart after the signature", current)
	host.runsEnded("after the signature")

	// After the installation the report is lost; the agent restarts between key and report
	// (a new ledger over the same folder); the lease passes.
	host.startRenewal("lost-report")
	if channel := host.passLosingReport("lost report"); channel.lost != 1 {
		t.Fatalf("%d reports lost, want 1", channel.lost)
	}
	installed := host.served()
	if installed == current || host.status() == "deployed" {
		t.Fatalf("the host did not install, or the control plane learned of it: serving %s, %s", installed, host.status())
	}
	if host.pendingSlots() != 1 {
		t.Fatalf("the key of the installed certificate was dropped before its report was accepted (%d kept)", host.pendingSlots())
	}
	state, err := agentrelay.NewHostRollbackStore(host.rollbackDir, host.tenant)
	if err != nil {
		t.Fatal(err)
	}
	host.state = state
	host.lapseLeases()
	host.dueNow()
	if channel := host.pass("restart between key and report"); channel.lastOutcome != transport.JobOutcomeVerified || !channel.lastAccepted {
		t.Fatalf("the resumed job = %q accepted %v %q", channel.lastOutcome, channel.lastAccepted, channel.lastDetail)
	}
	if host.status() != "deployed" || host.served() != installed || host.pendingSlots() != 0 {
		t.Fatalf("after the report: %s serving %s, %d kept keys; want deployed on the installed certificate", host.status(), host.served(), host.pendingSlots())
	}
	host.runsEnded("lost report")
	if host.serving().NotAfter.Before(time.Now()) {
		t.Fatal("the site ends with an expired certificate")
	}
}
