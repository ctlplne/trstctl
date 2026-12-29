// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	trstcrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// ownOutageRecheck is how long a lane waits before it tries a system of this installation
// again. The systems are near and a refused call to them is cheap, so it is much shorter
// than the pause for a receiver that keeps failing.
const ownOutageRecheck = 5 * time.Second

// ownOutageError marks a delivery that ended because a system of this installation, the
// signer or the event log, did not answer. Nothing was decided about the work and no
// receiver refused it, so the attempt is kept out of the retry budget: that budget ends
// work a receiver keeps refusing, and an outage of ours lasts as long as it lasts. The
// attempt number still counts up, because a handler tells a first delivery, which has
// nothing to recover, from a repeated one by it.
type ownOutageError struct {
	class string
	cause error
}

func (e *ownOutageError) Error() string { return e.cause.Error() }
func (e *ownOutageError) Unwrap() error { return e.cause }

// WaitForOwnSystems marks err as an outage of the signer or the event log when it is one,
// and returns every other error unchanged. The outbox does this for each destination
// declared with WithCallBoundedDestinations. A handler that talks to a receiver may do it
// only for a failure that came before it sent anything: marked work is tried again for as
// long as the outage lasts.
func WaitForOwnSystems(err error) error {
	class := ""
	switch {
	case err == nil || IsDeliveryDeferred(err) || IsDefiniteNoEffect(err) || isOwnOutage(err):
		return err
	case errors.Is(err, trstcrypto.ErrSignerUnavailable):
		class = SignerUnavailableClass
	case errors.Is(err, events.ErrPublish) && !errors.Is(err, events.ErrAppendPositionChanged):
		class = EventLogUnavailableClass
	case errors.Is(err, store.ErrRestoreInProgress):
		class = EventLogUnavailableClass // no event is taken until the restore has ended
	default:
		return err
	}
	return &ownOutageError{class: class, cause: err}
}

// The classes a waiting row keeps in last_error, and an identity shows while it waits.
const (
	SignerUnavailableClass   = store.SignerUnavailableClass
	EventLogUnavailableClass = store.EventLogUnavailableClass
)

func ownOutageClass(err error) string {
	var outage *ownOutageError
	if errors.As(err, &outage) {
		return outage.class
	}
	return ""
}

func isOwnOutage(err error) bool { return ownOutageClass(err) != "" }

// ownDeliveryCause names what failed when a delivery did not get as far as its receiver:
// the signer, PostgreSQL or the event log. The class alone calls that a failed external
// delivery and sends an operator to the wrong system. It looks at typed errors only, and
// of a database's answer it takes nothing but a well-formed error code.
func ownDeliveryCause(err error) string {
	var refused *pgconn.PgError
	var unreachable *pgconn.ConnectError
	switch {
	case errors.Is(err, trstcrypto.ErrSignerUnavailable):
		return "the signer did not answer"
	case errors.Is(err, store.ErrCertificateRecordingRebuildRequired):
		return "the certificate records need a rebuild of the read model"
	case errors.As(err, &refused):
		if len(refused.Code) != 5 || strings.Trim(refused.Code, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
			return "PostgreSQL refused a statement"
		}
		return "PostgreSQL refused a statement: SQLSTATE " + refused.Code
	case errors.As(err, &unreachable):
		return "PostgreSQL is unreachable"
	case errors.Is(err, events.ErrStorageFull):
		return "the event log is full"
	case errors.Is(err, events.ErrPublish):
		return "the event log did not confirm an event"
	case errors.Is(err, store.ErrRestoreInProgress):
		return "a restore is running, and no event is taken until it has ended"
	}
	return ""
}
