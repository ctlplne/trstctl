// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// IdentityInitialIssuanceRead is the question that IdentityInitialIssuance asks (WithUpcomingReads).
func IdentityInitialIssuanceRead(tenantID, identityID string) TenantRead {
	return TenantRead{sql: initialIssuanceSQL, args: []any{tenantID, identityID}}
}

// IdentityInitialIssuance locates the accepted issuance event in bounded,
// tenant-scoped history. The caller must verify the original event envelope;
// the projection is an index, not authority to choose a certificate policy.
func (s *Store) IdentityInitialIssuance(ctx context.Context, tenantID, identityID string) (IdentityTransition, bool, error) {
	var transitions []IdentityTransition
	err := s.tenantQuery(ctx, tenantID, initialIssuanceSQL, []any{tenantID, identityID}, func(rows pgx.Rows) error {
		var err error
		transitions, err = readInitialIssuance(rows, identityID)
		return err
	})
	return singleInitialIssuance(identityID, transitions, err)
}

const initialIssuanceSQL = `SELECT seq, idempotency_key FROM identity_transitions
		 WHERE tenant_id=$1 AND identity_id=$2 AND event_type='identity.issued'
		 AND from_state='requested' AND to_state='issued' ORDER BY seq LIMIT 2`

func (rdr ProfileReaderTx) IdentityInitialIssuance(ctx context.Context, tenantID, identityID string) (IdentityTransition, bool, error) {
	rows, err := rdr.Tx.Query(ctx, initialIssuanceSQL, tenantID, identityID)
	if err != nil {
		return IdentityTransition{}, false, err
	}
	transitions, err := readInitialIssuance(rows, identityID)
	return singleInitialIssuance(identityID, transitions, err)
}

func readInitialIssuance(rows pgx.Rows, identityID string) ([]IdentityTransition, error) {
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (IdentityTransition, error) {
		item := IdentityTransition{IdentityID: identityID}
		err := row.Scan(&item.Seq, &item.IdempotencyKey)
		return item, err
	})
}

func singleInitialIssuance(identityID string, transitions []IdentityTransition, err error) (IdentityTransition, bool, error) {
	if err != nil || len(transitions) == 0 {
		return IdentityTransition{}, false, err
	}
	if len(transitions) > 1 {
		return IdentityTransition{}, false, fmt.Errorf("store: identity %s has ambiguous initial issuance history", identityID)
	}
	return transitions[0], true, nil
}
