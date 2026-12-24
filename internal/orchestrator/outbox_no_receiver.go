// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// NoReceiverLifetime is how long a notice waits for a notification channel. A new
// installation can take a few days to set up its channels, so the wait is two weeks.
// After it the notice ends as failed with the class store.NotificationNoChannelExpired,
// and a person can still queue it again once a channel exists.
const NoReceiverLifetime = 14 * 24 * time.Hour

// noReceiverRecheck is how often a waiting notice looks again. Adding a channel wakes
// it at once, so this only covers a channel added through another replica's write
// that was missed.
const noReceiverRecheck = 10 * time.Minute

// noReceiverWaitError marks a notice that has no receiver yet. Nothing failed: no
// channel exists to refuse it, so the attempt is not counted and the notice waits.
type noReceiverWaitError struct{ cause error }

func (e *noReceiverWaitError) Error() string { return e.cause.Error() }
func (e *noReceiverWaitError) Unwrap() error { return e.cause }

// WaitForReceiver marks err, the answer that a notice has no channel to go to, as a
// wait instead of a failure.
func WaitForReceiver(err error) error {
	if err == nil || isReceiverWait(err) {
		return err
	}
	return &noReceiverWaitError{cause: err}
}

func isReceiverWait(err error) bool {
	var wait *noReceiverWaitError
	return errors.As(err, &wait)
}

// noReceiverExpiredError ends a notice that waited the whole of NoReceiverLifetime.
type noReceiverExpiredError struct{}

func (noReceiverExpiredError) Error() string {
	return "notification: no channel was added within 14 days; add a channel and queue the notice again"
}
func (noReceiverExpiredError) SafeDeliveryClass() string { return store.NotificationNoChannelExpired }

// expireNoReceiverWait turns a wait that has lasted too long into its end.
func expireNoReceiverWait(err error, queuedAt, now time.Time) error {
	if isReceiverWait(err) && !queuedAt.IsZero() && now.Sub(queuedAt) >= NoReceiverLifetime {
		return DefiniteNoEffect(noReceiverExpiredError{})
	}
	return err
}

// WakeNoReceiverWaits makes the notices that wait for a channel due now. A control plane
// that starts with a channel in its settings calls it; a channel that is saved in the
// console wakes the notices of its tenant itself.
func (o *Outbox) WakeNoReceiverWaits(ctx context.Context) error {
	_, err := o.store.ExecSystem(ctx,
		//trstctl:system-query — cross-tenant by design: a channel in the process settings serves every tenant, so the waiting notices of all of them are due
		`UPDATE outbox SET next_attempt_at = now()
		  WHERE status = 'pending' AND last_error = $1 AND destination LIKE 'notification.%' AND next_attempt_at > now()`,
		"notification_receiver_not_configured")
	return err
}
