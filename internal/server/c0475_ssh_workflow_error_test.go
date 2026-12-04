// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
)

// C0475: the lower-level cause (driver, signer, event-log text) must stay out of
// the text the API writes into a 503 detail, yet remain reachable for errors.Is.
func TestC0475SSHWorkflowUnavailableHidesCause(t *testing.T) {
	cause := errors.New("pq: connection refused to 10.0.0.5:5432 SQLSTATE 08006")
	err := sshWorkflowUnavailable("the revocation list cannot be brought up to date", cause)
	if strings.Contains(err.Error(), "10.0.0.5") || strings.Contains(err.Error(), "SQLSTATE") {
		t.Fatalf("cause leaked into error text: %q", err)
	}
	if !errors.Is(err, api.ErrSSHWorkflowUnavailable) || !errors.Is(err, cause) {
		t.Fatalf("sentinel and cause must stay reachable: %v", err)
	}
	if got := strings.TrimPrefix(err.Error(), api.ErrSSHWorkflowUnavailable.Error()+": "); got != "the revocation list cannot be brought up to date" {
		t.Fatalf("detail = %q", got)
	}
}
