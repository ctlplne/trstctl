// SPDX-License-Identifier: BUSL-1.1
package relay

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/windependents"
	"trstctl.com/trstctl/internal/servicedependents"
)

type censusFailingTaskReader struct{ err error }

func (r censusFailingTaskReader) Discover(context.Context, string) ([]windependents.Task, error) {
	return nil, r.err
}

// C0423: a task census that names its limit or its unattributable tasks reaches
// the report as that specific bounded reason, never as the generic failure.
func TestC0423TaskCensusFailureIsSpecificInTheReport(t *testing.T) {
	intent := hostInventoryIntent(t)
	sid := intent.Binding.Account.SID
	calls := 0
	for name, tc := range map[string]struct {
		err             error
		failure, detail string
	}{
		"limit": {&windependents.TaskCensusError{Reason: windependents.TaskCensusLimitExceeded, Limit: "tasks", Observed: 8193, Max: 8192},
			"limit_exceeded", "limit_tasks=8193 limit_tasks_max=8192"},
		"unattributable": {fmt.Errorf("wrapped: %w", &windependents.TaskCensusError{Reason: windependents.TaskCensusInvalidPath, Unclassified: map[string]int{windependents.TaskCensusInvalidPath: 2}}),
			"native_read_failed", "invalid_task_path=2"},
		"generic": {fmt.Errorf("private native text"), "native_read_failed", ""},
	} {
		readers := windowsInventoryReaders{services: inventoryServiceReader{sid, &calls}, tasks: censusFailingTaskReader{tc.err}, pools: inventoryPoolReader{sid, &calls, false}}
		report, err := collectWindowsInventory(t.Context(), intent, []string{sid}, readers)
		got := report.Coverage[1]
		if err != nil || report.Complete() || got.Family != "tasks" || got.Status != "unavailable" || got.Failure != tc.failure || got.Detail != tc.detail || len(report.Tasks) != 0 {
			t.Errorf("%s: err=%v coverage=%+v", name, err, got)
		}
	}
	bad := servicedependents.FamilyCoverage{Family: "tasks", Status: "unavailable", Failure: "native_read_failed", Detail: strings.Repeat("x", 300)}
	report, _ := collectWindowsInventory(t.Context(), intent, []string{sid}, windowsInventoryReaders{services: inventoryServiceReader{sid, &calls}, tasks: inventoryTaskReader{sid, &calls}, pools: inventoryPoolReader{sid, &calls, false}})
	report.Coverage[1] = bad
	report.Tasks = nil
	if err := report.Validate(intent); err == nil {
		t.Error("an unbounded coverage detail was accepted")
	}
}
