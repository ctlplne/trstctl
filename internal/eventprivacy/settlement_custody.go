// SPDX-License-Identifier: BUSL-1.1

package eventprivacy

import (
	"context"
	"errors"
	"time"

	"trstctl.com/trstctl/internal/eventprotect"
)

type custodyFence interface {
	WithCustodyFence(context.Context, eventprotect.KeyRef, func(context.Context) error) error
}

// The projection already holds a history view and may own a SQL transaction.
// Give a concurrent custody reader the same short acquisition window used for
// a history read inside a tenant transaction. An unresolved conflict returns
// to the dispatcher. Never retry after the verifier entered independent custody.
const settlementCustodyWait = 200 * time.Millisecond

func withSettlementCustody(ctx context.Context, custody custodyFence, ref eventprotect.KeyRef, visit func(context.Context) error) error {
	deadline := time.Now().Add(settlementCustodyWait)
	var busy error
	for busy == nil || time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return context.Cause(ctx)
		}
		entered := false
		err := custody.WithCustodyFence(ctx, ref, func(fenced context.Context) error {
			entered = true
			return visit(fenced)
		})
		if entered || !errors.Is(err, eventprotect.ErrTenantAdmissionInUse) {
			return err
		}
		busy = err
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(min(20*time.Millisecond, time.Until(deadline))):
		}
	}
	return busy
}
