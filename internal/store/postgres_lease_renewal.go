// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

const PostgresRenewalDestination = "dynsecret.renew.postgresql"

// PostgresRenewalCommand contains only a reference to the durable operation.
// Its immutable response freezes the previous and requested deadlines. Old
// events have no postgres_renewal_from and never enqueue a new external call.
type PostgresRenewalCommand struct {
	TenantEpoch string `json:"tenant_epoch"`
	OperationID string `json:"operation_id"`
}

func (c PostgresRenewalCommand) Key() string {
	return PostgresRenewalDestination + ":" + c.TenantEpoch + ":" + c.OperationID
}

func enqueuePostgresRenewalTx(ctx context.Context, tx pgx.Tx, op DynamicSecretOperation) error {
	var grant struct {
		LeaseID  string    `json:"lease_id"`
		Provider string    `json:"provider"`
		From     time.Time `json:"postgres_renewal_from"`
		Until    time.Time `json:"expires_at"`
		Ceiling  time.Time `json:"hard_expires_at"`
	}
	if op.Action != "renew" || json.Unmarshal(op.Response, &grant) != nil || grant.LeaseID != op.LeaseID ||
		grant.Provider == "" || grant.From.IsZero() || !grant.Until.After(grant.From) || grant.Until.After(grant.Ceiling) {
		return errors.New("store: invalid PostgreSQL lease renewal")
	}
	command := PostgresRenewalCommand{TenantEpoch: op.TenantEpoch, OperationID: op.OperationID}
	payload, err := json.Marshal(command)
	if err != nil {
		return err
	}
	_, err = ensureSecretIntegrationOutboxTx(ctx, tx, op.TenantID, PostgresRenewalDestination,
		"dynsecret.provider:"+grant.Provider, command.Key(), payload)
	return err
}

// ApplyPostgresRenewalUnconfirmedTx ends this request without advancing the
// lease. A terminal result says only that the provider change was unconfirmed.
func (s *Store) ApplyPostgresRenewalUnconfirmedTx(ctx context.Context, tx pgx.Tx, tenantID, epoch, operationID, binding, leaseID string, at time.Time) error {
	if tenantID == "" || epoch == "" || operationID == "" || binding == "" || leaseID == "" || at.IsZero() {
		return errors.New("store: incomplete PostgreSQL renewal outcome")
	}
	if err := s.ValidateDynamicSecretTenantEpochTx(ctx, tx, tenantID, epoch); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE dynamic_secret_operations
		SET status='failed', last_error='PostgreSQL renewal unconfirmed', updated_at=GREATEST(updated_at,$6)
		WHERE tenant_id=$1 AND tenant_epoch=$2 AND operation_id=$3 AND request_binding=$4
		AND action='renew' AND lease_id=$5 AND status IN ('pending','failed')
		AND response ? 'postgres_renewal_from'`, tenantID, epoch, operationID, binding, leaseID, at)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}
