// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestCTLogRunSaysWhatFailed(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"ctmonitor: GET /ct/v1/get-sth: unreachable", "no connection to the CT log"},
		{"ctmonitor: GET /ct/v1/get-sth: tls_failed", "not trusted (TLS failed)"},
		{"ctmonitor: GET /ct/v1/get-entries: http_status_404", "answered HTTP 404"},
		{"ctmonitor: malformed_response", "not like a CT log"},
		{"ctmonitor: GET /ct/v1/get-sth: dns_failed", "did not resolve"},
		{`ct_log "https://10.0.0.1": blocked by SSRF guard: outbound endpoint host is not public`, "address was refused"},
		{"drift plan is outside operator-approved roots", "drift plan is outside operator-approved roots"},
		{"service-account discovery requires accounts", "service-account discovery requires accounts"},
		{`providers[0].provider "hunter2" is not served; use okta`, "settings were refused"},
	} {
		got := DiscoveryRunDiagnostic(store.DiscoveryRun{
			Error: "1 of 1 CT logs failed: " + tc.raw, Targets: 1, Failed: 1,
			TargetResults: []store.DiscoveryTargetResult{{Kind: "ct_log", Target: "https://log.example", Status: "failed", Error: tc.raw}},
		})
		if !strings.Contains(got, tc.want) || strings.Contains(got, "REDACTED") || strings.Contains(got, "hunter2") {
			t.Errorf("diagnostic of %q = %q, want %q", tc.raw, got, tc.want)
		}
		stored := SanitizeDiscoveryRunError(tc.raw)
		if again := SanitizeDiscoveryRunError(stored); again != stored {
			t.Errorf("stored reason does not read back as itself: %q then %q", stored, again)
		}
	}
	if got := SanitizeDiscoveryRunError("ctmonitor: GET /ct/v1/get-sth: unreachable token=hunter2"); got != discoveryRunErrorWithheld {
		t.Errorf("a reason outside the closed set was shown: %q", got)
	}
}
