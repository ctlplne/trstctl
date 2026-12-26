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

// keepTryingFor is how long a command marked by KeepTrying is retried.
const keepTryingFor = 14 * 24 * time.Hour

type keepTrying struct{ cause error }

func (k *keepTrying) Error() string { return k.cause.Error() }
func (k *keepTrying) Unwrap() error { return k.cause }

// Destroy passes on to a cause that holds bytes to erase.
func (k *keepTrying) Destroy() { destroyDeliveryError(k.cause) }

// KeepTrying marks work that stays owed until it succeeds: a validation record
// in somebody's zone, or a certificate that a CA has not revoked. Its retries
// outlast the ordinary budget, so repairing the cause finishes it.
func KeepTrying(err error) error {
	if err == nil {
		return nil
	}
	return &keepTrying{cause: err}
}

func keepsTrying(err error) bool {
	var keep *keepTrying
	return errors.As(err, &keep)
}

type deliveryAnswer struct {
	cause error
	text  string
}

func (d *deliveryAnswer) Error() string { return d.cause.Error() }
func (d *deliveryAnswer) Unwrap() error { return d.cause }

// Destroy passes on to a cause that holds bytes to erase.
func (d *deliveryAnswer) Destroy() { destroyDeliveryError(d.cause) }

// WithAnswer keeps, with a failed delivery, what the receiver said. The caller
// has already removed everything that was sent to it: the sentence is stored and
// shown.
func WithAnswer(err error, text string) error {
	if err == nil || text == "" {
		return err
	}
	return &deliveryAnswer{cause: err, text: text}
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
