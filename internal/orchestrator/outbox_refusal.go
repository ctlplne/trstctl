// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import "errors"

// refusedError carries what the receiver answered. The row keeps it with a count, so the
// job that waits can say why.
type refusedError struct {
	cause  error
	reason string
}

func (e *refusedError) Error() string { return e.cause.Error() }
func (e *refusedError) Unwrap() error { return e.cause }

// Destroy passes on to a cause that holds bytes to erase.
func (e *refusedError) Destroy() { destroyDeliveryError(e.cause) }

// Refused attaches the receiver's reason to a failed delivery. The caller cleans the reason:
// it is stored and shown.
func Refused(err error, reason string) error {
	if err == nil || reason == "" {
		return err
	}
	return &refusedError{cause: err, reason: reason}
}

func refusalOf(err error) string {
	var refused *refusedError
	if errors.As(err, &refused) {
		return refused.reason
	}
	return ""
}
