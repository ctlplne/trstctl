// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
)

// M0067: an agent job is a row of the outbox table every tenant shares, so its
// row ID counts every tenant's activity. An agent is handed the tenant's own
// scrambling of that number, signs it in its receipt and sends it back. The
// row ID itself, and another tenant's scrambling of it, name no job.
func TestM0067AgentSeesAndSendsTheTenantScrambledJobID(t *testing.T) {
	ctx := context.Background()
	h := agentJobHarness(t, "connector.deploy")
	seedClaimableJob(t, ctx, h, "connector.deploy", "deploy:m0067")
	var row int64
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id FROM outbox WHERE tenant_id = $1 AND idempotency_key = 'deploy:m0067'`, h.tenant).Scan(&row)
	}); err != nil {
		t.Fatal(err)
	}

	claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"connector.deploy"}, Limit: 1})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claim: %+v (err %v)", claimed, err)
	}
	job := claimed.Jobs[0]
	if job.JobID == row || job.JobID != agentWireJobID(h.tenant, row) || job.JobID < 1<<32 {
		t.Fatalf("claimed job ID %d for row %d, want the tenant's scrambled ID %d", job.JobID, row, agentWireJobID(h.tenant, row))
	}

	// A correctly signed receipt that names the row, or the ID another tenant
	// would be shown for it, is refused and leaves the job alone.
	const otherTenant = "99999999-9999-4999-8999-999999990067"
	for name, id := range map[string]int64{"the outbox row": row, "another tenant's ID": agentWireJobID(otherTenant, row)} {
		if got, err := h.client.ReportJobResult(ctx, h.report(t, id, job.Attempt, transport.JobOutcomeExecuted, "", "sha256:x")); err == nil {
			t.Fatalf("a receipt naming %s was accepted: %+v", name, got)
		}
	}
	assertJobNotCompleted(t, ctx, h, row)

	// The ID the agent was given completes the job, and the stored receipt is
	// the statement the agent signed: it names the scrambled ID, not the row.
	if got, err := h.client.ReportJobResult(ctx, h.report(t, job.JobID, job.Attempt, transport.JobOutcomeExecuted, "", "sha256:x")); err != nil || !got.Accepted {
		t.Fatalf("the agent's own job ID was refused: %+v, %v", got, err)
	}
	statement, signature := storedReceipt(t, ctx, h, "agent.job.executed", row)
	if len(signature) == 0 || !strings.Contains(statement, strconv.FormatInt(job.JobID, 10)) {
		t.Fatalf("stored receipt statement does not name the scrambled job ID %d: %q", job.JobID, statement)
	}
}
