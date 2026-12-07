// SPDX-License-Identifier: BUSL-1.1
//go:build windows

package windependents

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"trstctl.com/trstctl/internal/crypto"
)

// c0423RegisterTask registers one never-run task whose only action is a fixed
// system binary, under principal (an account name or SID) with a password-less
// logon type, and returns the path the scheduler assigned. The task is deleted
// when the test ends.
func c0423RegisterTask(t *testing.T, ctx context.Context, name, principal string, logonType uint32) (string, error) {
	t.Helper()
	var path string
	err := withAutomation(ctx, func() error {
		scheduler, err := newLocalTaskScheduler(ctx)
		if err != nil {
			return err
		}
		defer scheduler.destroy()
		root, err := taskRoot(scheduler)
		if err != nil {
			return err
		}
		defer root.destroy()
		definition, err := scheduler.object("NewTask", 1, automationInteger(0))
		if err != nil {
			return err
		}
		defer definition.destroy()
		principalObject, err := definition.object("Principal", 2)
		if err != nil {
			return err
		}
		defer principalObject.destroy()
		user, err := newAutomationPublicString(principal)
		if err != nil {
			return err
		}
		defer func() { _ = user.destroy() }()
		if err := principalObject.set("UserId", user.variant()); err != nil {
			return err
		}
		if err := principalObject.set("LogonType", automationInteger(logonType)); err != nil {
			return err
		}
		settings, err := definition.object("Settings", 2)
		if err != nil {
			return err
		}
		defer settings.destroy()
		for _, property := range []string{"Enabled", "AllowDemandStart"} {
			if err := settings.set(property, automationNativeBool(true)); err != nil {
				return err
			}
		}
		actions, err := definition.object("Actions", 2)
		if err != nil {
			return err
		}
		defer actions.destroy()
		action, err := actions.object("Create", 1, automationInteger(0))
		if err != nil {
			return err
		}
		defer action.destroy()
		executable, err := newAutomationPublicString(`C:\Windows\System32\cmd.exe`)
		if err != nil {
			return err
		}
		defer func() { _ = executable.destroy() }()
		if err := action.set("Path", executable.variant()); err != nil {
			return err
		}
		taskName, err := newAutomationPublicString(name)
		if err != nil {
			return err
		}
		defer func() { _ = taskName.destroy() }()
		task, err := root.object("RegisterTaskDefinition", 1, taskName.variant(), automationVariant{VT: 9, Value: definition.pointer}, automationInteger(2|32), user.variant(), automationVariant{}, automationInteger(logonType), automationVariant{})
		if err != nil {
			return err
		}
		defer task.destroy()
		path, err = task.publicText("Path")
		return err
	})
	if err != nil {
		return "", err
	}
	t.Cleanup(func() {
		if c0423Deleted[path] {
			return
		}
		bounded, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := c0423RemoveTask(bounded, path); err != nil {
			t.Error("exact owned census task cleanup failed")
		}
	})
	return path, nil
}

// c0423Deleted names the tasks a test removed itself, so cleanup skips them.
var c0423Deleted = map[string]bool{}

// c0423RemoveTask deletes one task this test registered, by its exact path.
func c0423RemoveTask(ctx context.Context, path string) error {
	return withAutomation(ctx, func() error {
		scheduler, err := newLocalTaskScheduler(ctx)
		if err != nil {
			return err
		}
		defer scheduler.destroy()
		root, err := taskRoot(scheduler)
		if err != nil {
			return err
		}
		defer root.destroy()
		name, err := newAutomationPublicString(path)
		if err != nil {
			return err
		}
		defer func() { _ = name.destroy() }()
		value, err := root.call("DeleteTask", 1, name.variant(), automationInteger(0))
		value.destroy()
		return err
	})
}

// c0423DeleteTask removes a registered task mid-test and fails the test if it
// cannot, because a later step depends on the task being gone.
func c0423DeleteTask(t *testing.T, ctx context.Context, path string) {
	t.Helper()
	if err := c0423RemoveTask(ctx, path); err != nil {
		t.Fatal("an owned census task could not be removed mid-test")
	}
	c0423Deleted[path] = true
}

// c0423WithLimits runs fn with tighter census bounds and restores them.
func c0423WithLimits(limits taskCensusLimits, fn func()) {
	saved := defaultTaskCensusLimits
	defaultTaskCensusLimits = limits
	defer func() { defaultTaskCensusLimits = saved }()
	fn()
}

func c0423Census(t *testing.T, err error) *TaskCensusError {
	t.Helper()
	var census *TaskCensusError
	if !errors.As(err, &census) {
		t.Fatalf("census error is not a TaskCensusError: %v", err)
	}
	return census
}

// TestNativeWindowsTaskCensusC0423 runs the real Task Scheduler COM walk against
// tasks it creates: one owned by the runner's user and one by SYSTEM, each with a
// representable path and, where the scheduler accepts such a name, a path that
// validTaskPath refuses. It asserts the authority decision (another account's odd
// task is skipped, the selected account's own odd task fails closed), the census
// bounds (limit_exceeded with the crossed limit and counts) and that the specific
// reason, not a generic failure, reaches the caller.
func TestNativeWindowsTaskCensusC0423(t *testing.T) {
	if os.Getenv("TRSTCTL_C0423_WINDOWS_TASKS") != "1" {
		t.Skip("native scheduled-task census lab not requested")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		t.Fatal("runner token unavailable")
	}
	user, err := token.GetTokenUser()
	_ = token.Close()
	if err != nil {
		t.Fatal("runner identity unavailable")
	}
	runnerSID, systemSID := user.User.Sid.String(), "S-1-5-18"
	if runnerSID == systemSID {
		t.Fatal("the lab must run as an ordinary runner user, not SYSTEM, to tell the two principals apart")
	}
	random, err := crypto.RandomBytes(4)
	if err != nil {
		t.Fatal(err)
	}
	base := "trstctl-c0423-" + hex.EncodeToString(random)
	adapter, err := NewTasks(TaskExecutionPolicy{})
	if err != nil {
		t.Fatal(err)
	}

	runnerPath, err := c0423RegisterTask(t, ctx, base+"-runner", runnerSID, 3)
	if err != nil {
		t.Fatalf("the runner user's own task could not be created: %v", err)
	}
	systemPath, err := c0423RegisterTask(t, ctx, base+"-system", "SYSTEM", 5)
	if err != nil {
		t.Fatalf("the SYSTEM task could not be created (the runner must be an administrator): %v", err)
	}
	// An unrepresentable name, under each principal. The Task Scheduler's own name
	// rules decide whether it can exist at all; try the shapes validTaskPath refuses.
	oddNames := []string{base + "-odd ", " " + base + "-odd", base + "-odd\t", base + "-" + strings.Repeat("o", 300)}
	register := func(suffix, principal string, logon uint32) string {
		for _, odd := range oddNames {
			if path, err := c0423RegisterTask(t, ctx, strings.Replace(odd, "-odd", "-odd"+suffix, 1), principal, logon); err == nil {
				if validTaskPath(path) {
					t.Logf("scheduler normalized %q into a representable path; not an unrepresentable fixture", odd)
					continue
				}
				return path
			}
		}
		return ""
	}
	systemOdd := register("s", "SYSTEM", 5)
	unrepresentable := systemOdd != ""
	if !unrepresentable {
		t.Log("the Task Scheduler refused every unrepresentable task name; authority branches for odd paths are not exercised on this runner")
	}

	// 1. Selected = the runner's user. SYSTEM's tasks, including its unrepresentable
	// one, belong to another SID: they are skipped and cannot abort the census.
	found, err := adapter.Discover(ctx, runnerSID)
	if err != nil {
		t.Fatalf("a task of another account blocked the census: %v", err)
	}
	var sawRunner bool
	for _, task := range found {
		if task.AccountSID != runnerSID {
			t.Fatalf("census returned a task of another account: %s", task.AccountSID)
		}
		sawRunner = sawRunner || task.Path == runnerPath
		if task.Path == systemPath || (unrepresentable && task.Path == systemOdd) {
			t.Fatal("census returned a SYSTEM task for the runner's account")
		}
	}
	if !sawRunner {
		t.Fatal("census lost the runner's own task")
	}

	// 2. The selected account's own unrepresentable task: fail closed, with the
	// specific reason and a count, not the generic failure. The census selects
	// only ordinary account SIDs (SYSTEM is refused before any walk), so the odd
	// task is registered under the runner's user, after step 1 has shown the
	// walk succeeds without it.
	if runnerOdd := register("r", runnerSID, 3); runnerOdd != "" {
		found, err = adapter.Discover(ctx, runnerSID)
		census := c0423Census(t, err)
		if found != nil || census.Unclassified[TaskCensusInvalidPath] < 1 || census.Failure() != "native_read_failed" || !strings.Contains(census.Detail(), TaskCensusInvalidPath+"=") {
			t.Fatalf("the selected account's unrepresentable task did not fail closed with its reason: %v", err)
		}
		c0423DeleteTask(t, ctx, runnerOdd)
	} else {
		t.Log("the Task Scheduler refused every unrepresentable task name for the runner's user; the fail-closed branch is not exercised on this runner")
	}
	if _, err := adapter.Discover(ctx, systemSID); err == nil {
		t.Fatal("the census accepted SYSTEM as a selected account")
	}

	// 3. Bounds, on the real walk: each bound names its limit and how far over.
	for name, tc := range map[string]struct {
		limits taskCensusLimits
		limit  string
		max    int
	}{
		"tasks":    {taskCensusLimits{tasks: 1, folders: 512, depth: 16, folderChildren: 512, selected: 256}, "tasks", 1},
		"folders":  {taskCensusLimits{tasks: 8192, folders: 0, depth: 16, folderChildren: 512, selected: 256}, "folders", 0},
		"selected": {taskCensusLimits{tasks: 8192, folders: 512, depth: 16, folderChildren: 512, selected: 0}, "selected", 0},
		"children": {taskCensusLimits{tasks: 8192, folders: 512, depth: 16, folderChildren: 0, selected: 256}, "folder_children", 0},
	} {
		c0423WithLimits(tc.limits, func() {
			found, err := adapter.Discover(ctx, runnerSID)
			census := c0423Census(t, err)
			if found != nil || census.Reason != TaskCensusLimitExceeded || census.Failure() != "limit_exceeded" || census.Limit != tc.limit || census.Max != tc.max || census.Observed <= census.Max {
				t.Errorf("%s bound: reason=%q limit=%q observed=%d max=%d err=%v", name, census.Reason, census.Limit, census.Observed, census.Max, err)
			}
			if !strings.Contains(census.Detail(), "limit_"+tc.limit+"=") {
				t.Errorf("%s bound: detail %q does not name the limit", name, census.Detail())
			}
		})
	}
	// The bounds are per call: the next census is whole again.
	if _, err := adapter.Discover(ctx, runnerSID); err != nil {
		t.Fatalf("a crossed bound leaked into the next census: %v", err)
	}

	// 4. Selected = the runner's user and the runner's own task is unrepresentable:
	// fail closed as well (last, because it leaves this account's census red until
	// the task is deleted at the end of the test).
	runnerOdd := register("r", runnerSID, 3)
	if runnerOdd != "" {
		_, err = adapter.Discover(ctx, runnerSID)
		if census := c0423Census(t, err); census.Unclassified[TaskCensusInvalidPath] < 1 {
			t.Fatalf("the runner's own unrepresentable task did not fail closed: %v", err)
		}
	}
	t.Logf("C0423_WINDOWS_TASK_CENSUS_OK: native COM census, other-account skip, selected-account fail-closed, bounds and specific reasons; unrepresentable_fixture=%t runner_odd_fixture=%t", unrepresentable, runnerOdd != "")
}
