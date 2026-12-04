// SPDX-License-Identifier: BUSL-1.1

package revoke_test

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/agentid/revoke"
)

// C0284: a credential recorded after the directive's watermark was read but
// before the directive committed still gets a revocation job from the enqueue
// itself, with no later job delivery needed. A zero-job directive is covered too.
func TestC0284CredentialInFlightAtWatermarkGetsFollowOnJob(t *testing.T) {
	h := newHarness(t, "c0284_race")
	ctx := context.Background()
	c := h.cascade(t)

	c.SetAfterWatermarkForTest(func() {
		h.seedChainCredential(t, tenantA, "c-late", "subj", "child-late", "subj", "cred-late")
	})
	res, err := c.EnqueueDirective(ctx, revoke.Directive{TenantID: tenantA, Subject: "subj", Reason: revoke.ReasonCompromise})
	if err != nil {
		t.Fatalf("EnqueueDirective: %v", err)
	}
	if len(res.Descendants) != 0 {
		t.Fatalf("watermark set = %v, want none (the credential was in flight)", res.Descendants)
	}
	jobs, err := h.repo.FetchRevocationJobs(ctx, tenantA, res.DirectiveID)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0].CredentialID != credID("cred-late") || !jobs[0].FollowOn {
		t.Fatalf("jobs = %+v, want one follow-on job for the in-flight credential", jobs)
	}
}
