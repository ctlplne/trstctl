// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
)

// deployFailureLogFile is the relay's failure log beside --key when
// --deploy-failure-log is not set (A192).
const deployFailureLogFile = "deploy-failures.jsonl"

// deployFailureLogPath is where this relay keeps its newest failed deploys.
func deployFailureLogPath(flagValue, keyPath string) string {
	if path := strings.TrimSpace(flagValue); path != "" {
		return path
	}
	return filepath.Join(filepath.Dir(keyPath), deployFailureLogFile)
}

// printDeployFailures writes the relay's failure log for an operator on this
// host: when, which job and attempt, which connector and target, the step that
// failed and the scrubbed reason, oldest first.
func printDeployFailures(w io.Writer, path string) error {
	entries, err := relay.ReadExistingDeployFailures(path)
	if errors.Is(err, os.ErrNotExist) {
		_, err = fmt.Fprintf(w, "Deployment history unavailable. Log not found at %s. Check this relay's --key directory or its --deploy-failure-log path. A missing log cannot confirm that there were no failed deploys.\n", path)
		return err
	}
	if err != nil {
		return fmt.Errorf("read deploy failure log %s: %w", path, err)
	}
	if len(entries) == 0 {
		_, err := fmt.Fprintf(w, "The local history at %s is empty. There are no failed deploys recorded for this relay here. Check the job and attempt on the relay that handled it.\n", path)
		return err
	}
	for _, e := range entries {
		what := "deploy"
		if e.Connector != "" {
			what = e.Connector + " deploy to " + e.Target
		}
		if _, err := fmt.Fprintf(w, "%s job %d attempt %d: %s failed at the %s step: %s\n",
			e.At.UTC().Format(time.RFC3339), e.JobID, e.Attempt, what, e.Step, e.Reason); err != nil {
			return err
		}
		if e.Output != "" {
			if _, err := fmt.Fprintf(w, "    %s\n", strings.ReplaceAll(e.Output, "\n", "\n    ")); err != nil {
				return err
			}
		}
	}
	return nil
}
