// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// Some effects prepare for a long time before the one step that cannot be taken
// twice. Until that step the claim carries the mark of the attempt that holds
// it, in the result column that stays empty while a claim is pending. A worker
// that dies while the mark is there did nothing that has to be reconciled, so
// the next delivery takes the claim over (see recoverUnsentDeliveries). A
// release that does not know the mark sees an ordinary pending claim and never
// repeats the effect.
const unsentMark = "unsent:"

// errAttemptSuperseded means another delivery has taken the effect over.
var errAttemptSuperseded = errors.New("orchestrator: a later delivery attempt holds this effect")

// recoverUnsentDeliveries gives back the rows whose worker let its lease run out
// before the step that cannot be taken twice: the attempt is not spent, and its
// receiver token goes, so nothing waits for a person. It runs before the general
// lease recovery, in the same transaction.
//
//trstctl:system-query — cross-tenant by design: lease recovery serves every tenant's rows, and joins each row to its own tenant's claim.
const recoverUnsentDeliveries = `UPDATE outbox o
   SET status = 'pending', worker_id = NULL, lease_until = NULL,
       attempts = GREATEST(o.attempts - 1, 0),
       receiver_pending_ids = array_remove(o.receiver_pending_ids, convert_from(substring(i.result from 8), 'UTF8')::uuid)
  FROM idempotency_keys i
 WHERE o.status = 'processing' AND o.lease_until <= $1
   AND o.destination = ANY($2::text[])
   AND i.tenant_id = o.tenant_id AND i.key = o.destination || ':' || o.idempotency_key
   AND i.status = 'pending' AND i.request_binding = ''
   AND substring(i.result from 1 for 7) = convert_to('unsent:', 'UTF8')`

// DoResumableEffect is DoAtMostOnceEffect for an effect of the outbox row m
// whose preparation changes nothing that cannot be repeated. fn calls begin,
// which records durably that the effect starts, before the step that must not
// be taken twice, and stops if begin fails. An error that fn returns before
// begin keeps the claim as DoAtMostOnceEffect does; only a delivery that ended
// without saying anything is taken up again. key must be m.Destination, a colon
// and m.IdempotencyKey.
func (i *Idempotency) DoResumableEffect(ctx context.Context, m Message, key string,
	fn func(ctx context.Context, begin func(context.Context) error) ([]byte, error),
) ([]byte, error) {
	if i == nil || i.memory != nil || i.store == nil || m.ReceiverAttemptID == "" || key != m.Destination+":"+m.IdempotencyKey {
		return i.DoAtMostOnceEffect(ctx, m.TenantID, key, func(ctx context.Context) ([]byte, error) {
			return fn(ctx, func(context.Context) error { return nil })
		})
	}
	claim := &effectClaim{mark: []byte(unsentMark + m.ReceiverAttemptID)}
	begin := func(ctx context.Context) error {
		if claim.begun {
			return nil
		}
		if err := i.beginEffect(ctx, m, key, claim.mark); err != nil {
			return err
		}
		claim.begun = true
		return nil
	}
	return i.doAtMostOnce(ctx, m.TenantID, key, claim, func(ctx context.Context) ([]byte, error) {
		return fn(ctx, begin)
	})
}

// effectClaim is the mark of a resumable effect's claim.
type effectClaim struct {
	mark  []byte
	begun bool
}

// held is what the claim's result column holds while this attempt owns it.
func (c *effectClaim) held() []byte {
	if c == nil || c.begun {
		return nil
	}
	return c.mark
}

// beginEffect removes the mark, only while this attempt still holds the row.
// The row lock orders it against lease recovery.
func (i *Idempotency) beginEffect(ctx context.Context, m Message, key string, mark []byte) error {
	return i.store.WithTenant(store.FlushHere(ctx), m.TenantID, func(tx pgx.Tx) error {
		var held int
		err := tx.QueryRow(ctx, `SELECT 1 FROM outbox
			 WHERE tenant_id = $1 AND id = $2 AND status = 'processing' AND $3::uuid = ANY(receiver_pending_ids)
			   FOR UPDATE`, m.TenantID, m.ID, strings.TrimPrefix(string(mark), unsentMark)).Scan(&held)
		if errors.Is(err, pgx.ErrNoRows) {
			return errAttemptSuperseded
		}
		if err != nil {
			return fmt.Errorf("orchestrator: hold the delivery of an effect: %w", err)
		}
		tag, err := tx.Exec(ctx, `UPDATE idempotency_keys SET result = NULL
			 WHERE tenant_id = $1 AND key = $2 AND status = 'pending' AND request_binding = '' AND result = $3`,
			m.TenantID, key, mark)
		if err != nil {
			return fmt.Errorf("orchestrator: record that an effect begins: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return errAttemptSuperseded
		}
		return nil
	})
}

// takeOverUnsent gives a claim that never began to this attempt.
func takeOverUnsent(ctx context.Context, tx pgx.Tx, tenantID, key string, mark []byte) (bool, error) {
	tag, err := tx.Exec(ctx, `UPDATE idempotency_keys SET result = $3, created_at = now()
		 WHERE tenant_id = $1 AND key = $2 AND status = 'pending' AND request_binding = ''
		   AND substring(result from 1 for 7) = convert_to('unsent:', 'UTF8')`, tenantID, key, mark)
	if err != nil {
		return false, fmt.Errorf("orchestrator: take over an effect that never began: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// settleFailedClaim releases the claim of an attempt that provably changed
// nothing, or keeps it as an ordinary pending claim. Either way it touches the
// claim only while this attempt owns it.
func (i *Idempotency) settleFailedClaim(ctx context.Context, tenantID, key string, claim *effectClaim, release bool) error {
	statement := `UPDATE idempotency_keys SET result = NULL
		 WHERE tenant_id = $1 AND key = $2 AND status = 'pending' AND request_binding = '' AND result IS NOT DISTINCT FROM $3`
	if release {
		statement = `DELETE FROM idempotency_keys
		 WHERE tenant_id = $1 AND key = $2 AND status = 'pending' AND request_binding = '' AND result IS NOT DISTINCT FROM $3`
	}
	ctx = store.WithBookkeepingPool(context.WithoutCancel(ctx))
	return i.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, statement, tenantID, key, claim.held()); err != nil {
			return fmt.Errorf("orchestrator: settle an effect claim: %w", err)
		}
		return nil
	})
}
