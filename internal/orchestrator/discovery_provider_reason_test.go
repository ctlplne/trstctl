// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/discovery/netscan"
	"trstctl.com/trstctl/internal/store"
)

type saidError struct{}

func (saidError) Error() string { return "awsiamkeys: ListUsers: status 403 (response body redacted)" }
func (saidError) HTTPStatusCode() int {
	return 403
}
func (saidError) ProviderReason() string {
	return "HTTP 403 AccessDenied: not authorized to perform: iam:ListUsers"
}

// A run that a provider refused says which right is missing, not only the status code.
func TestDiscoveryRunSummaryPassesOnTheProvidersReason(t *testing.T) {
	keys := DiscoveryDiagnosticAuthority{ProviderFailures: []netscan.ProviderFailure{{Ordinal: 1, Err: saidError{}}}}
	if got := keys.runSummary("every cloud access-key provider failed", nil); !strings.Contains(got, "iam:ListUsers") {
		t.Fatalf("key scan says %q", got)
	}
	certs := DiscoveryDiagnosticAuthority{ProviderReasons: map[string]string{"aws-acm": "HTTP 400 AccessDeniedException: not authorized to perform: acm:ListCertificates"}}
	got := certs.runSummary("all cloud certificate providers failed: aws-acm (HTTP 400 Bad Request)",
		[]store.DiscoveryTargetResult{{Kind: "cloud_provider", Target: "aws-acm", Status: "failed", Error: "HTTP 400 Bad Request"}})
	if !strings.Contains(got, "acm:ListCertificates") {
		t.Fatalf("certificate discovery says %q", got)
	}
}
