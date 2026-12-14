// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"bytes"
	"errors"
	"fmt"
)

// Only a fixed category leaves the command's bounded, wiped output buffer.
// Keep the original exit status in the error chain, never the output itself.
type activationFailure struct {
	cause error
	hint  string
}

func (e *activationFailure) Error() string {
	return fmt.Sprintf("connector: activation failed: %v (bounded output redacted)", e.cause)
}

func (e *activationFailure) Unwrap() error { return e.cause }

// LocalActivationHint returns a local diagnostic only. A tool's message is
// a clue, never a decision about authorization, recovery or the live service.
func LocalActivationHint(err error) string {
	var failure *activationFailure
	if errors.As(err, &failure) {
		return failure.hint
	}
	return ""
}

func activationHint(b []byte) string {
	switch {
	case bytes.Contains(b, []byte("Permission denied")), bytes.Contains(b, []byte("permission denied")), bytes.Contains(b, []byte("Access is denied")):
		return "The service action reported permission denied."
	case bytes.Contains(b, []byte("No such file or directory")), bytes.Contains(b, []byte("cannot find the file")):
		return "The service action reported a missing file or directory."
	case bytes.Contains(b, []byte("Address already in use")), bytes.Contains(b, []byte("address already in use")):
		return "The service action reported that the listening address was in use."
	case bytes.Contains(b, []byte("Syntax error")), bytes.Contains(b, []byte("syntax error")), bytes.Contains(b, []byte("unknown directive")):
		return "The service action reported a configuration syntax error."
	}
	return ""
}

// Only return the host's actual failure with the result of the same deployment.
// Preserve the connector's text and original error chain. No diagnostic is
// inferred from guest-provided error text, or carried across a successful retry.
type deploymentFailure struct {
	error
	action *activationFailure
}

func (e *deploymentFailure) Unwrap() []error { return []error{e.error, e.action} }

func (s *sandbox) withLocalDiagnostic(err error) error {
	if err == nil || s.activation == nil || errors.Is(err, s.activation) {
		return err
	}
	return &deploymentFailure{error: err, action: s.activation}
}
