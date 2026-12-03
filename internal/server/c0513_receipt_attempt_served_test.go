// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
)

// C0513: refusals naming an attempt other than the held claim generation are
// audited but never add ledger rows or move the operator's refused count.
func TestC0513RejectedReceiptForUnheldAttemptIsNotCounted(t *testing.T) {
	ctx := context.Background()
	h := agentJobHarness(t, "connector.deploy")
	seedClaimableJob(t, ctx, h, "connector.deploy", "deploy:c0513")
	claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"connector.deploy"}, Limit: 1})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claim: %d jobs (err %v)", len(claimed.Jobs), err)
	}
	job := claimed.Jobs[0]
	before, err := h.srv.agentJobPosture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for attempt := job.Attempt + 1; attempt < job.Attempt+6; attempt++ {
		if _, err := h.client.ReportJobResult(ctx, &transport.ReportJobResultRequest{
			JobID: job.JobID, Attempt: attempt, Outcome: transport.JobOutcomeExecuted,
		}); err == nil {
			t.Fatal("unsigned receipt accepted")
		}
	}
	after, err := h.srv.agentJobPosture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after.Receipts.Rejected != before.Receipts.Rejected {
		t.Fatalf("rejected count moved %d -> %d for attempts the agent never held", before.Receipts.Rejected, after.Receipts.Rejected)
	}
}
