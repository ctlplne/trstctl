// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
)

// A caller that names no lifetime sends its fallback and says so. A profile that sets
// default_validity decides then; a profile that sets none leaves the fallback, and a caller that
// does not say so (an older one, or one that asked for the fallback itself) is never changed.
func TestFallbackLifetimeFollowsTheProfileDefaultOnlyWhenTheCallerAsked(t *testing.T) {
	withDefault := orchestrator.ProfileApprovalRequirement{DefaultValiditySet: true, EffectiveTTLSeconds: 90 * 86400}
	withoutDefault := orchestrator.ProfileApprovalRequirement{EffectiveTTLSeconds: 30 * 86400}
	for _, tc := range []struct {
		name        string
		query       string
		requirement orchestrator.ProfileApprovalRequirement
		want        int64
		wantErr     bool
	}{
		{name: "fallback and a profile default", query: "ttl_is_default=true", requirement: withDefault, want: 90 * 86400},
		{name: "fallback under a ceiling", query: "ttl_is_default=true&ttl_max_seconds=3600", requirement: withDefault, want: 3600},
		{name: "fallback and a profile with no default", query: "ttl_is_default=true", requirement: withoutDefault, want: 86400},
		{name: "a lifetime the caller asked for", query: "", requirement: withDefault, want: 86400},
		{name: "a ceiling that is not a number", query: "ttl_is_default=true&ttl_max_seconds=soon", requirement: withDefault, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/v1/ca/authorities/x/issue?"+tc.query, nil)
			got, err := fallbackLifetimeSeconds(r.URL.Query(), tc.requirement, 86400)
			if (err != nil) != tc.wantErr || (err == nil && got != tc.want) {
				t.Fatalf("lifetime %d, error %v; want %d, error %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}
