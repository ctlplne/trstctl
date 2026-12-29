// SPDX-License-Identifier: BUSL-1.1

package connector

import "errors"

// TargetConfigError is a saved target configuration its connector refuses
// before it contacts anything. Its text names fields and rules, never a
// credential, so a delivery receipt may carry it.
type TargetConfigError struct{ cause error }

func (e *TargetConfigError) Error() string { return e.cause.Error() }
func (e *TargetConfigError) Unwrap() error { return e.cause }

// RefuseTargetConfig marks err as a refused target configuration.
func RefuseTargetConfig(err error) error {
	if err == nil {
		return nil
	}
	return &TargetConfigError{cause: err}
}

// RefusedTargetConfig returns the refusal err carries, if it carries one.
func RefusedTargetConfig(err error) (string, bool) {
	var refused *TargetConfigError
	if !errors.As(err, &refused) {
		return "", false
	}
	return refused.Error(), true
}
