// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
)

// History keeps the phrase whole and the host's lines, bounded and redacted
// again here, whatever the agent sent.
func TestAgentHistoryKeepsBoundedHostDetail(t *testing.T) {
	sent := transport.RenewInstallFailedReload + "\nDetail from the host:\n1\n2\n3\n4\n5\npg_ctl: PGDATA unset\nAuthorization: Bearer abcdefgh12345678"
	got := (&agentService{}).agentDetailForHistory(t.Context(), "tenant", "agent",
		&transport.ReportJobResultRequest{JobID: 1, Outcome: transport.JobOutcomeFailed, Detail: sent})
	phrase, lines := transport.SplitHostDetail(got)
	if phrase != transport.RenewInstallFailedReload || len(lines) != 5 || lines[3] != "pg_ctl: PGDATA unset" {
		t.Fatalf("phrase=%q lines=%q", phrase, lines)
	}
	if strings.Contains(got, "abcdefgh12345678") {
		t.Fatalf("a token reached history: %q", got)
	}
}
