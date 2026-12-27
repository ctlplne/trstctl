// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/policy"
)

// The review of an endpoint binding refuses what enrolling would refuse: without a bound
// certificate profile the policy denies issuance, and the review says so.
func TestEndpointBindingReviewTakesThePolicyDecisionOfEnrolling(t *testing.T) {
	engine, err := policy.New(policy.Config{Module: policy.BaseModule})
	if err != nil {
		t.Fatalf("compile base policy: %v", err)
	}
	a := &API{gate: MutationGate{Policy: engine}}
	ctx := context.WithValue(context.Background(), principalCtxKey, principalWith("bob", roleIssuer))
	err = a.refuseUnboundEndpointIssuance(ctx, gateTenant, "", orchestrator.ProfileApprovalRequirement{})
	refused, ok := err.(*apiError)
	if !ok || refused.status != http.StatusForbidden || !strings.Contains(refused.detail, "profile_name") {
		t.Fatalf("a review without a profile = %v, want the refusal that enrolling gives", err)
	}
	if err := a.refuseUnboundEndpointIssuance(ctx, gateTenant, "", orchestrator.ProfileApprovalRequirement{ProfileName: "tls-server"}); err != nil {
		t.Fatalf("a review with a profile = %v", err)
	}
}
