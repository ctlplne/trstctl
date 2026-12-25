// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/dbdsn"
	"trstctl.com/trstctl/internal/store"
)

// staticRotationCauseError carries one closed delivery class beside the
// provider's own error. The outbox stores and logs the class only; the
// provider's text can carry a credential.
type staticRotationCauseError struct {
	class string
	err   error
}

func (e *staticRotationCauseError) Error() string             { return e.err.Error() }
func (e *staticRotationCauseError) Unwrap() error             { return e.err }
func (e *staticRotationCauseError) SafeDeliveryClass() string { return e.class }

// withStaticRotationCause tags the error of a call to the target with why the target
// stopped the attempt, when its typed error says so. Anything it cannot place stays
// untagged. The control plane's own database speaks PostgreSQL too, so its errors must not
// come here.
func withStaticRotationCause(err error) error {
	if err == nil {
		return nil
	}
	var tagged *staticRotationCauseError
	if errors.As(err, &tagged) {
		return err
	}
	if class := staticRotationClassOf(err); class != "" {
		return &staticRotationCauseError{class: class, err: err}
	}
	return err
}

func staticRotationClassOf(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch {
		case strings.HasPrefix(pgErr.Code, "28"):
			return store.StaticRotationClassRefusedSignIn
		case strings.HasPrefix(pgErr.Code, "42"), strings.HasPrefix(pgErr.Code, "0L"), strings.HasPrefix(pgErr.Code, "0P"):
			return store.StaticRotationClassRefusedChange
		}
		return ""
	}
	if crypto.IsCertificateTrustFailure(err) || errors.Is(err, dbdsn.ErrTrust) {
		return store.StaticRotationClassUntrusted
	}
	var connectErr *pgconn.ConnectError
	var netErr net.Error
	if errors.As(err, &connectErr) || (errors.As(err, &netErr) && !errors.Is(err, context.Canceled)) {
		return store.StaticRotationClassUnreachable
	}
	return ""
}

// staticRotationDeliveryState reads the attempt count, the next attempt and
// the closed cause of the last attempt of a command's delivery.
func (a *API) staticRotationDeliveryState(ctx context.Context, cmd store.SecretStaticRotationCommand, view *secretStaticRotationView) error {
	if cmd.OutboxID <= 0 {
		return nil
	}
	attempt, err := a.store.GetOutboxAttemptByKey(ctx, cmd.TenantID, store.SecretStaticRotationDestination,
		store.SecretStaticRotationOutboxIdempotencyKey(cmd.TenantEpoch, cmd.ID))
	if err != nil {
		if store.IsNotFound(err) {
			return nil
		}
		return err
	}
	cause := store.StaticRotationCauseOfClass(attempt.LastError)
	// A wait for a review spends no attempt, so a cause can stand with none counted.
	if attempt.ID != cmd.OutboxID || (attempt.Attempts == 0 && cause == "") {
		return nil
	}
	if cmd.Terminal() && cause == "" {
		return nil
	}
	view.Attempts = attempt.Attempts
	view.LastFailureCause = cause
	if !cmd.Terminal() && attempt.Status == "pending" && !attempt.NextAttemptAt.IsZero() {
		next := attempt.NextAttemptAt.UTC()
		view.NextAttemptAt = &next
	}
	return nil
}

// TagTargetCause marks an error of a call to a target with why the target
// stopped the attempt, so that the delivery keeps the closed cause and not the
// target's own text. The leases that a provider issues use it too.
func TagTargetCause(err error) error { return withStaticRotationCause(err) }
