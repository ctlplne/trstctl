// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"bytes"
	"errors"
	"log"
	"strings"
	"testing"
)

// A report that the control plane does not take is a normal event of a busy
// renewal, so its log line says that nothing is wrong and what happens next.
func TestLogReportOutcomeSaysWhatHappensNext(t *testing.T) {
	var out bytes.Buffer
	before := log.Writer()
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(before) })
	job := Job{JobID: 7, Attempt: 2}
	logReportOutcome(job, OutcomeFailed, false, nil)
	logReportOutcome(job, OutcomeFailed, false, errors.New("context deadline exceeded"))
	logReportOutcome(job, OutcomeFailed, true, nil)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("log lines = %q, want one for each report that was not taken and none for an accepted one", lines)
	}
	if !strings.Contains(lines[0], "nothing is wrong") || !strings.Contains(lines[0], "offered again") {
		t.Errorf("lost claim: %q", lines[0])
	}
	if !strings.Contains(lines[1], "context deadline exceeded") || !strings.Contains(lines[1], "offered again") || strings.Contains(lines[1], "rejected") {
		t.Errorf("failed report: %q", lines[1])
	}
}
