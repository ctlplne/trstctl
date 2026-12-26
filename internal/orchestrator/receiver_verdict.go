// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"errors"
	"time"
)

// A failed delivery says something either about its own command (a name the CA
// refuses, a record that cannot be validated, a certificate the rule refuses) or
// about the receiver (no connection, a server error, a refused credential). Only
// the second may open a circuit, because a circuit holds back every other
// command in the lane.
type commandFailure struct {
	cause    error
	answered bool
}

func (f *commandFailure) Error() string { return f.cause.Error() }
func (f *commandFailure) Unwrap() error { return f.cause }

// Destroy passes on to a cause that holds bytes to erase.
func (f *commandFailure) Destroy() { destroyDeliveryError(f.cause) }

// CommandFailure marks err as a failure of this command alone. answered says
// that the receiver replied, which also shows that it works.
func CommandFailure(err error, answered bool) error {
	if err == nil {
		return nil
	}
	return &commandFailure{cause: err, answered: answered}
}

// commandFailureOf reports the mark.
func commandFailureOf(err error) (answered, marked bool) {
	var failure *commandFailure
	if errors.As(err, &failure) {
		return failure.answered, true
	}
	return false, false
}

// freshFirstDestinations take, within one lane, the command that has failed
// least before the oldest one: an order that keeps failing must not keep a new
// renewal waiting. Other destinations keep their order of arrival.
var freshFirstDestinations = []string{"external-ca.issue", "acme.dns01.present", "acme.dns01.cleanup"}

// UrgentAt is a queue position ahead of ordinary work for a command whose
// result is needed by deadline: due at once, and among urgent commands the
// nearest deadline first. A zero deadline is ordinary work.
func UrgentAt(deadline time.Time) time.Time {
	if deadline.IsZero() {
		return time.Time{}
	}
	return deadline.UTC().AddDate(-100, 0, 0)
}
