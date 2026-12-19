// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

var ErrSecretDeliveryClaim = errors.New("this consumer label is assigned to a different reporter for this secret")

// LockSecretDeliveryLabelTx serializes a consumer's first report with other
// reports and with activation of a reviewed replacement. There may be no
// delivery row to lock yet. Take this lock before locking a cloud plan.
func (s *Store) LockSecretDeliveryLabelTx(ctx context.Context, tx pgx.Tx, tenantID, consumer string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "secret-delivery-label:"+tenantID+":"+consumer)
	return err
}

// CheckSecretDeliveryClaimTx must run under the consumer lock through append
// and projection. One disallowed item rejects the entire report. Writers may
// report on behalf of an ordinary consumer but cannot replace the identity
// fixed by an active, reviewed change.
func (s *Store) CheckSecretDeliveryClaimTx(ctx context.Context, tx pgx.Tx, tenantID, consumer, subject string, names []string, writer bool) error {
	if consumer == "" || subject == "" || len(names) == 0 {
		return ErrSecretDeliveryClaim
	}
	var conflict bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM cloud_machine_changes WHERE tenant_id=$1
 AND state IN ('queued','preparing_replacement','waiting_adoption')
 AND intent->>'action'='replace_key' AND intent->>'consumer'=$2
 AND intent->>'replacement_role'=ANY($3::text[])
 AND intent->>'consumer_subject' IS DISTINCT FROM $4
 ) OR (NOT $5::boolean AND EXISTS (
 SELECT 1 FROM secret_deliveries WHERE tenant_id=$1 AND consumer=$2
 AND name=ANY($3::text[]) AND reported_by<>'' AND reported_by<>$4
 ))`, tenantID, consumer, names, subject, writer).Scan(&conflict)
	if err != nil {
		return err
	}
	if conflict {
		return ErrSecretDeliveryClaim
	}
	return nil
}
