// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"errors"
	"time"
)

// TargetWaitClass is what a waiting delivery keeps in last_error.
const TargetWaitClass = "delivery_waits_for_target"

// targetWaitError marks a delivery that stays owed: the target refused or did not take it, and
// trying again later is safe. Like an outage of our own, it does not use up the retry budget,
// because that budget ends work which a person has to repeat by hand, and a certificate that a
// site still needs must not depend on somebody noticing.
type targetWaitError struct {
	cause  error
	resume time.Time
}

func (e *targetWaitError) Error() string { return e.cause.Error() }
func (e *targetWaitError) Unwrap() error { return e.cause }

// Destroy passes on to a cause that holds bytes to erase.
func (e *targetWaitError) Destroy() { destroyDeliveryError(e.cause) }

// WaitForTarget keeps a failed delivery queued until resume. The handler decides for how long
// the delivery is wanted; it returns success when it is not.
func WaitForTarget(err error, resume time.Time) error {
	if err == nil {
		return nil
	}
	return &targetWaitError{cause: err, resume: resume.UTC()}
}

func targetWaitOf(err error) (time.Time, bool) {
	var wait *targetWaitError
	if errors.As(err, &wait) {
		return wait.resume, true
	}
	return time.Time{}, false
}
