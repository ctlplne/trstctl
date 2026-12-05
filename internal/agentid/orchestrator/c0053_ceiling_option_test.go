// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"testing"

	"trstctl.com/trstctl/internal/agentid/reach"
)

// The attach-time option hands the operator's ceilings to the issuance worker;
// a nil policy keeps the worker's own default (C0053).
func TestReachCeilingOptionReplacesWorkerPolicyC0053(t *testing.T) {
	builtIn := reach.NewCeilingPolicy(nil).WithFallbackCeiling(reach.Ceiling{MaxTenantSpan: 1})
	h := &handler{issue: &issuanceWorker{policy: builtIn}}
	WithReachCeilingPolicy(nil)(h)
	if h.issue.policy != builtIn {
		t.Fatal("a nil policy replaced the default")
	}
	configured := reach.NewCeilingPolicy(map[string]reach.Ceiling{"reader": {MaxCardinality: 1, MaxTenantSpan: 1}})
	WithReachCeilingPolicy(configured)(h)
	if h.issue.policy != configured {
		t.Fatal("the configured policy was not applied")
	}
	if _, ok := h.issue.policy.Ceiling("writer"); ok {
		t.Fatal("an unlisted class still has a ceiling; it must be refused")
	}
}
