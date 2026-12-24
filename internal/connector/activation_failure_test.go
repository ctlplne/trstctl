// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestActivationHintKeepsOnlyKnownCategories(t *testing.T) {
	original := errors.New("exit status 17")
	for _, tc := range []struct{ input, want string }{
		{"Permission denied", "permission denied"},
		{"permission denied", "permission denied"},
		{"Access is denied", "permission denied"},
		{"No such file or directory", "missing file"},
		{"cannot find the file", "missing file"},
		{"Address already in use", "listening address"},
		{"address already in use", "listening address"},
		{"Syntax error", "syntax error"},
		{"syntax error", "syntax error"},
		{"unknown directive", "syntax error"},
		{"unrecognized condition", ""},
	} {
		err := fmt.Errorf("reload: %w", &activationFailure{cause: original, hint: activationHint([]byte(tc.input + " private-local-detail"))})
		hint := LocalActivationHint(err)
		if !errors.Is(err, original) || strings.Contains(err.Error()+hint, "private-local-detail") || !strings.Contains(hint, tc.want) || (tc.want == "" && hint != "") {
			t.Fatalf("unexpected diagnostic %q for %q", hint, tc.input)
		}
	}
	if LocalActivationHint(errors.New("Permission denied")) != "" {
		t.Fatal("inferred a command diagnostic from an unrelated error")
	}
}

func TestActivationDiagnosticStaysOnThisHostAndThisAttempt(t *testing.T) {
	cause := errors.New("exit status 17")
	failed := &activationFailure{cause: cause, hint: "permission denied"}
	guest := errors.New("service reload failed")
	batch := &sandbox{activation: failed}
	err := batch.withLocalDiagnostic(guest)
	if err.Error() != guest.Error() || !errors.Is(err, guest) || !errors.Is(err, cause) || LocalActivationHint(err) != failed.hint {
		t.Fatal("lost host diagnostic or changed connector result")
	}
	if batch.withLocalDiagnostic(nil) != nil || batch.withLocalDiagnostic(failed) != failed {
		t.Fatal("changed successful or native connector result")
	}
	if (&sandbox{}).withLocalDiagnostic(guest) != guest {
		t.Fatal("diagnostic leaked between deployments")
	}
}

// The output of a failed action stays available to the host's own log, and only through
// LocalActivationOutput.
func TestLocalActivationOutputKeepsTheFailedActionsOutput(t *testing.T) {
	err := &activationFailure{cause: errors.New("exit status 1"), output: "invalid PID number\n"}
	if got := LocalActivationOutput(fmt.Errorf("wrapped: %w", err)); got != "invalid PID number\n" {
		t.Fatalf("output = %q", got)
	}
	if strings.Contains(err.Error(), "invalid PID") {
		t.Fatalf("the error text carries the output: %q", err.Error())
	}
}
