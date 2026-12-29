// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/store"
)

// A durable command runs without a transaction, so identical requests are told apart from a
// retry of a dead one by a lease on the key's row. The attempt at work renews it. A second
// request waits, holding no connection between looks, for as long as pendingClaimWait, and
// takes the command over only after the lease has run out.
const (
	durableLease     = 15 * time.Second
	durableHeartbeat = 3 * time.Second
)

// durableClaim is what a caller found on a durable key: the recorded result of the command,
// or the right to run it.
type durableClaim struct {
	completed bool
	codec     string
	result    []byte

	holder string
	// fresh means that this caller created the row; otherwise an earlier attempt, which has
	// ended, may have left a part of the command done.
	fresh bool
}

type resumedCommandKey struct{}

type heldDurableKey struct{}

// ResumesCommand holds inside the callback of a durable command that an earlier attempt
// with the same key and the same request began and did not record. The callback then has
// to look for what that attempt already did before it does it again.
func ResumesCommand(ctx context.Context) bool {
	resumed, _ := ctx.Value(resumedCommandKey{}).(bool)
	return resumed
}

// holdsDurableKey holds inside a callback that already runs under the key's lease.
func holdsDurableKey(ctx context.Context, tenantID, key string) bool {
	held, _ := ctx.Value(heldDurableKey{}).(string)
	return held == tenantID+"\x00"+key
}

// claimDurableKey returns the recorded result of the command of key, or the lease to run it.
// It waits for an attempt that is at work, and answers ErrInProgress when that attempt is
// still at work at the end of the wait. create says that this caller may bind a new key.
func (i *Idempotency) claimDurableKey(ctx context.Context, tenantID, key, binding string, create bool) (durableClaim, error) {
	holder := uuid.NewString()
	deadline := time.Now().Add(pendingClaimWait)
	backoff := 25 * time.Millisecond
	for {
		if create {
			tag, err := i.store.ExecTenant(ctx, tenantID,
				`INSERT INTO idempotency_keys (tenant_id, key, status, request_binding, lease_holder, lease_expires_at)
				 VALUES ($1, $2, 'bound', $3, $4, clock_timestamp() + $5::interval)
				 ON CONFLICT (tenant_id, key) DO NOTHING`,
				tenantID, key, binding, holder, durableLease.String())
			if err != nil {
				return durableClaim{}, fmt.Errorf("orchestrator: bind durable key: %w", err)
			}
			if tag.RowsAffected() == 1 {
				return durableClaim{holder: holder, fresh: true}, nil
			}
		}
		claim, busy, err := i.lookDurableKey(store.WithBookkeepingPool(ctx), tenantID, key, binding, holder)
		switch {
		case err == nil && !busy:
			return claim, nil
		case errors.Is(err, pgx.ErrNoRows) && create:
			// The attempt before this one gave the key back; bind it again.
			continue
		case err != nil:
			return durableClaim{}, err
		}
		if time.Now().After(deadline) {
			return durableClaim{}, ErrInProgress
		}
		select {
		case <-ctx.Done():
			return durableClaim{}, ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 500*time.Millisecond {
			backoff *= 2
		}
	}
}

// lookDurableKey reads an existing durable key once, and takes its lease when nobody holds
// it. busy means that another attempt holds it.
func (i *Idempotency) lookDurableKey(ctx context.Context, tenantID, key, binding, holder string) (claim durableClaim, busy bool, err error) {
	err = i.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		claim, busy = durableClaim{}, false
		var status, storedBinding string
		if err := tx.QueryRow(ctx,
			`SELECT status, request_binding FROM idempotency_keys WHERE tenant_id = $1 AND key = $2`,
			tenantID, key).Scan(&status, &storedBinding); err != nil {
			return fmt.Errorf("orchestrator: load bound durable key: %w", err)
		}
		if !idempotencyBindingEqual(storedBinding, binding) {
			return ErrIdempotencyConflict
		}
		switch status {
		case "completed":
			claim.completed = true
			if err := tx.QueryRow(ctx,
				`SELECT result_codec, result FROM idempotency_keys
				  WHERE tenant_id = $1 AND key = $2 AND request_binding = $3`,
				tenantID, key, binding).Scan(&claim.codec, &claim.result); err != nil {
				return fmt.Errorf("orchestrator: load bound durable result: %w", err)
			}
			return nil
		case "bound":
			tag, err := tx.Exec(ctx,
				`UPDATE idempotency_keys
				    SET lease_holder = $4, lease_expires_at = clock_timestamp() + $5::interval
				  WHERE tenant_id = $1 AND key = $2 AND request_binding = $3 AND status = 'bound'
				    AND (lease_expires_at IS NULL OR lease_expires_at < clock_timestamp())`,
				tenantID, key, binding, holder, durableLease.String())
			if err != nil {
				return fmt.Errorf("orchestrator: take over durable key: %w", err)
			}
			claim.holder, busy = holder, tag.RowsAffected() != 1
			return nil
		case "indeterminate":
			return ErrEffectIndeterminate
		default:
			return ErrInProgress
		}
	})
	if err != nil {
		secret.Wipe(claim.result)
		return durableClaim{}, false, err
	}
	return claim, busy, nil
}

// runDurableClaim runs fn under the lease of claim. It renews the lease while fn runs, and
// gives the lease back when it returns, so that after a failure the next request runs the
// command without waiting.
func (i *Idempotency) runDurableClaim(ctx context.Context, tenantID, key string, claim durableClaim,
	fn func(context.Context) ([]byte, error), finish func([]byte, error) ([]byte, error)) ([]byte, error) {
	leaseCtx := store.WithBookkeepingPool(context.WithoutCancel(ctx))
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(durableHeartbeat)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				i.renewDurableLease(leaseCtx, tenantID, key, claim.holder)
			}
		}
	}()
	recorded := false
	defer func() {
		close(stop)
		<-stopped
		// A recorded command has no bound row left to release.
		if !recorded {
			i.releaseDurableLease(leaseCtx, tenantID, key, claim.holder)
		}
	}()
	run := context.WithValue(ctx, heldDurableKey{}, tenantID+"\x00"+key)
	run = context.WithValue(run, resumedCommandKey{}, !claim.fresh)
	out, err := finish(fn(run))
	recorded = err == nil
	return out, err
}

// renewDurableLease is best effort: a renewal that fails is tried again at the next beat, and
// a lease that runs out only lets an identical request run the same command, which the
// command's receiver collapses.
func (i *Idempotency) renewDurableLease(ctx context.Context, tenantID, key, holder string) {
	ctx, cancel := context.WithTimeout(ctx, durableHeartbeat)
	defer cancel()
	_, _ = i.store.ExecTenant(ctx, tenantID,
		`UPDATE idempotency_keys SET lease_expires_at = clock_timestamp() + $4::interval
		  WHERE tenant_id = $1 AND key = $2 AND lease_holder = $3 AND status = 'bound'`,
		tenantID, key, holder, durableLease.String())
}

// releaseDurableLease is best effort too: a lease that could not be given back runs out.
func (i *Idempotency) releaseDurableLease(ctx context.Context, tenantID, key, holder string) {
	ctx, cancel := context.WithTimeout(ctx, durableHeartbeat)
	defer cancel()
	_, _ = i.store.ExecTenant(ctx, tenantID,
		`UPDATE idempotency_keys SET lease_holder = NULL, lease_expires_at = NULL
		  WHERE tenant_id = $1 AND key = $2 AND lease_holder = $3 AND status = 'bound'`,
		tenantID, key, holder)
}
