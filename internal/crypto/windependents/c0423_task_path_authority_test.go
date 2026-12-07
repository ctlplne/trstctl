// SPDX-License-Identifier: BUSL-1.1

package windependents

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// C0423: an unrepresentable task path no longer aborts the census when the
// task provably belongs to another account; every other case stays fail-closed.
func TestC0423UnrepresentableTaskPathIsSkippedOnlyForAnotherAccount(t *testing.T) {
	const selected, other = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"
	for name, tc := range map[string]struct {
		pathValid         bool
		account, selected string
		skip, fail        bool
	}{
		"valid path":                       {pathValid: true, account: other, selected: selected},
		"bad path, other account":          {account: other, selected: selected, skip: true},
		"bad path, selected account":       {account: selected, selected: selected, fail: true},
		"bad path, unread principal":       {account: "", selected: selected, fail: true},
		"bad path, exact-path read":        {account: other, selected: "", fail: true},
		"bad path, exact-path read no sid": {account: "", selected: "", fail: true},
	} {
		skip, err := taskPathAuthority(tc.pathValid, tc.account, tc.selected)
		if skip != tc.skip || (err != nil) != tc.fail {
			t.Errorf("%s: skip=%v err=%v, want skip=%v fail=%v", name, skip, err, tc.skip, tc.fail)
		}
	}
}

// C0423: the census reports the bound it crossed, and every task it could not
// attribute, with counts and fixed words only.
func TestC0423CensusErrorNamesLimitAndUnclassifiedCounts(t *testing.T) {
	var census taskCensus
	if census.result() != nil {
		t.Fatal("an empty census must be complete")
	}
	if census.classify(errors.New("com failure")) {
		t.Fatal("an unrelated native failure must abort, not be counted")
	}
	_, pathErr := taskPathAuthority(false, "", "S-1-5-21-1-2-3-1001")
	for _, err := range []error{pathErr, pathErr, &taskUnclassifiedError{reason: TaskCensusUnresolvablePrincipal, message: "x"}} {
		if !census.classify(fmt.Errorf("wrapped: %w", err)) {
			t.Fatal("per-task attribution failure was not counted")
		}
	}
	var failed *TaskCensusError
	if err := census.result(); !errors.As(err, &failed) || failed.Reason != TaskCensusInvalidPath || failed.Failure() != "native_read_failed" ||
		failed.Detail() != "invalid_task_path=2 unresolvable_principal=1" {
		t.Fatalf("unclassified census error = %v", err)
	}
	limit := census.limit("tasks", 8193, 8192)
	if limit.Failure() != "limit_exceeded" || limit.Detail() != "limit_tasks=8193 limit_tasks_max=8192 invalid_task_path=2 unresolvable_principal=1" {
		t.Fatalf("limit census error = %q", limit.Detail())
	}
	if strings.Contains(limit.Error(), `\`) {
		t.Fatal("census error must not carry a task path")
	}
}
