// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// The transaction that an event is published under always takes the same locks after its
// setup: the shared side of the history barrier, so that the log is not cut over under it,
// and the key-state commit lock with the marker that proves its owner. It takes them in the
// round trip of its BEGIN. Both are given without waiting or not at all: the barrier is
// tried, and whoever wants the commit lock for itself needs the admission first that this
// transaction already shares.

// eventTxKind is the value under eventProjectionTxContextKey.
type eventTxKind uint8

const (
	// eventTxOfProducer is WithTenantEvent's: the producer's own rows and its events.
	eventTxOfProducer eventTxKind = iota + 1
	// eventTxOfPublication is WithTenantEventProjection's, whose caller already reads the
	// history under a lock of its session.
	eventTxOfPublication
	// eventTxOfReplay uses the ordinary RLS role for a previously published
	// event. It always keeps the tenant transaction's normal commit flush.
	eventTxOfReplay
)

// eventTxOpening is what a transaction holds from its BEGIN on.
type eventTxOpening struct {
	history bool
	// marker is the key-state owner's, set and not yet bound (BindKeyStateOwnerTx), under
	// this admission.
	marker    string
	admission *keyStateAdmissionGrant
}

// eventTxOpeningSQL returns what follows the setup of an event's transaction, or nothing for
// every other one.
func (s *Store) eventTxOpeningSQL(ctx context.Context) (string, eventTxOpening) {
	kind, _ := ctx.Value(eventProjectionTxContextKey{}).(eventTxKind)
	if kind == 0 {
		return "", eventTxOpening{}
	}
	grant, err := s.admissionFor(ctx)
	if err != nil || grant == nil || grant.mode != KeyStateShared {
		return "", eventTxOpening{}
	}
	opening := eventTxOpening{marker: uuid.NewString(), admission: grant}
	// Numbers and a UUID of our own: nothing here needs quoting.
	sql := fmt.Sprintf("; SELECT pg_advisory_xact_lock_shared(%d); %s; SELECT set_config('trstctl.key_state_owner', '%s', true)",
		keyStateCommitLockKey, admissionProofSQL(grant.witness), opening.marker)
	if kind == eventTxOfProducer {
		opening.history = true
		sql = fmt.Sprintf("; SELECT 1 / CASE WHEN pg_try_advisory_xact_lock_shared(%d) THEN 1 ELSE 0 END", HistoryRewriteBarrierAdvisoryLockKey) + sql
	}
	return sql, opening
}

// eventTxNotOpened reports that the BEGIN failed only because something of the opening could
// not be had. The transaction then begins without it and learns step by step what that is.
func eventTxNotOpened(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "22012"
}
