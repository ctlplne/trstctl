// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/discovery/netscan"
)

// M0062: a run whose scanner kept only its capped findings is partial and says
// so; a clean run still succeeds.
func TestM0062TruncatedSecretRepositoryRunIsPartial(t *testing.T) {
	full := netscan.Report{Targets: 5000, Discovered: 5000}
	if got := secretRepositoryRunStatus(full, true); got != "partial" {
		t.Fatalf("truncated run status = %q, want partial", got)
	}
	if msg := secretRepositoryRunMessage(full, true); !strings.Contains(msg, "5000") {
		t.Fatalf("truncated run message = %q", msg)
	}
	if got := secretRepositoryRunStatus(full, false); got != "succeeded" {
		t.Fatalf("clean run status = %q", got)
	}
	if got := secretRepositoryRunStatus(netscan.Report{Failed: 1}, false); got != "partial" {
		t.Fatalf("rejected finding status = %q", got)
	}
	if msg := secretRepositoryRunMessage(netscan.Report{}, false); !strings.Contains(msg, "no findings") {
		t.Fatalf("empty run message = %q", msg)
	}
	if secretRepositoryRunDeadline <= 0 {
		t.Fatal("no run deadline")
	}
}
