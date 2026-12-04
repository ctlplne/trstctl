// SPDX-License-Identifier: BUSL-1.1

package oauthgrant

import "testing"

// N0171: an app_id or principal that is a dot segment (or holds a control
// character) is refused before it can reach a provider API path.
func TestN0171DotSegmentIdentifiersAreRefused(t *testing.T) {
	base := Grant{Provider: "okta", AppID: "app-1", Resource: "r", Scopes: []string{"s"}}
	if _, err := normalizeGrant(base); err != nil {
		t.Fatalf("a plain grant was refused: %v", err)
	}
	for _, bad := range []string{".", "..", "a\nb", "a\x00b"} {
		g := base
		g.AppID = bad
		if _, err := normalizeGrant(g); err == nil {
			t.Errorf("app_id %q was accepted", bad)
		}
		g = base
		g.Principal = bad
		if _, err := normalizeGrant(g); err == nil {
			t.Errorf("principal %q was accepted", bad)
		}
	}
}
