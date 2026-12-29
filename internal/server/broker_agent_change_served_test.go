// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"testing"
)

// An agent ID is given to another workload. The certificates of the former one end, and so does the
// access that was handed out under the ID, as a release or a withdrawal ends it.
func TestAGivenAwayAgentIDEndsTheAccessOfItsFormerWorkload(t *testing.T) {
	l := newAgentLab(t)
	h := l.h
	l.mustIssue("researcher", "researcher")
	x := a251Harness{t: t, h: h}
	bundler := seedScopedTokenSubject(t, h.store, h.tenant, "bundle-admin", "access:write", "access:read", "owners:read")
	own := seedScopedTokenSubject(t, h.store, h.tenant, "researcher", "access:bundle.run")
	bundle := x.bundle(bundler, "given-away-bundle", "read-owners", "owners:read")
	x.grant(bundler, "given-away-grant", bundle, "machine", "researcher")
	run := x.run(own, "given-away-run", map[string]any{"bundle_ids": []string{bundle}, "ttl_seconds": 1800})
	if code := x.status(http.MethodGet, "/api/v1/owners", run.Token); code != http.StatusOK {
		t.Fatalf("setup: the run of the agent reads owners = %d", code)
	}
	changed := l.call(http.MethodPut, "/api/v1/broker/agents/researcher", l.admin, map[string]any{
		"method": "k8s_sat", "subject": "ns/qa/sa/another", "issuer": l.issuer, "scopes": []string{"tool:invoices.read"},
	}, http.StatusOK)
	t.Logf("the ID now belongs to another workload: %s", changed)
	if code := x.status(http.MethodGet, "/api/v1/owners", run.Token); code == http.StatusOK {
		t.Error("the access that the former workload was given under the ID still works, and the answer does not say so")
	}
	l.call(http.MethodPost, "/api/v1/broker/agents/researcher/release", l.admin, map[string]any{"reason": "superseded"}, http.StatusOK)
	t.Logf("after a release the same access answers %d", x.status(http.MethodGet, "/api/v1/owners", run.Token))
}
