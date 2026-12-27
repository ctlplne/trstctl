// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/tenantview"
)

// ErrTenantOutcomeUncertain is the refusal for a delivery whose outcome is
// unknown. It is not busy work: nothing is running that will finish, and the
// refusal never clears by retrying. The receiver may still be acting on an
// attempt whose result was lost, and neither lease expiry nor a later attempt's
// success proves otherwise. The error value also matches ErrTenantServiceBusy
// for the existing lifecycle gates, so a caller that retries busy work must
// check this sentinel first.
var ErrTenantOutcomeUncertain = errors.New("a delivery outcome is uncertain")

// UncertainOutcomeError names the outbox row that keeps a tenant lifecycle
// change refused.
type UncertainOutcomeError struct {
	OutboxID int64
	// Ref is the tenant's masked reference for the row, the one the listing
	// route and the release action take.
	Ref         int64
	Destination string
	Status      string
	Attempts    int
	Pending     int
	Age         time.Duration
}

func (e *UncertainOutcomeError) Error() string {
	return fmt.Sprintf("%s: delivery %d (%s, %s) was queued %s ago and has %d delivery attempt(s) whose outcome is unknown; "+
		"the receiver may still be acting on them. This is not running work: it will not clear by itself, "+
		"and retrying the request will not help. A tenant administrator must review it with GET /api/v1/uncertain-deliveries "+
		"and release it with POST /api/v1/uncertain-deliveries/%d/release (trstctl-cli uncertain-deliveries release %d); "+
		"the release follows the tenant's approval rule, and a provider may request it only if the customer allows the release class. "+
		"Until then the customer cannot be suspended, erased or restored in place",
		ErrTenantOutcomeUncertain.Error(), e.Ref, e.Destination, e.Status, e.Age.Round(time.Second), e.Pending, e.Ref, e.Ref)
}

// Is keeps the refusal matching ErrTenantServiceBusy, which every lifecycle
// gate and its pinned tests already use; callers that must tell the two apart
// check ErrTenantOutcomeUncertain first.
func (e *UncertainOutcomeError) Is(target error) bool {
	return target == ErrTenantOutcomeUncertain || target == ErrTenantServiceBusy
}

// RequireTenantAgentWorkQuiescent checks durable agent claims and control-plane
// receiver attempts after the caller excludes new work with the service barrier.
// Remote work can continue after its RPC, lease or process session has ended.
func (s *Store) RequireTenantAgentWorkQuiescent(ctx context.Context, tenantID string) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return s.RequireTenantAgentWorkQuiescentTx(ctx, tx, tenantID)
	})
}

// runningDeliverySQL picks out a delivery that a worker holds right now. Its one
// receiver token is work in progress, not an unknown outcome: such a delivery
// may wait for hours for a DNS record before it asks its receiver.
const runningDeliverySQL = `(status = 'processing' AND lease_until > now() AND cardinality(receiver_pending_ids) = 1)`

// RequireTenantAgentWorkQuiescentTx refuses until every issued attempt has a
// verified terminal receipt. Expiry/reclamation and a later attempt's success
// do not prove that an earlier executor stopped. The outbox retention sweep
// preserves rows with missing receipts so this check cannot age into a pass.
func (s *Store) RequireTenantAgentWorkQuiescentTx(ctx context.Context, tx pgx.Tx, tenantID string) error {
	var id int64
	var destination string
	var pending int
	var status string
	var attempts int
	var age time.Duration
	var running bool
	err := tx.QueryRow(ctx, `SELECT id, destination, status, attempts, cardinality(receiver_pending_ids), now()-created_at, `+runningDeliverySQL+` FROM outbox
		WHERE tenant_id=$1 AND cardinality(receiver_pending_ids)>0 ORDER BY `+runningDeliverySQL+`, id LIMIT 1`, tenantID).Scan(&id, &destination, &status, &attempts, &pending, &age, &running)
	if err != nil && err != pgx.ErrNoRows {
		return fmt.Errorf("store: inspect unresolved control-plane deliveries: %w", err)
	}
	if err == nil && running {
		return fmt.Errorf("%w: a delivery to %s is running", ErrTenantServiceBusy, destination)
	}
	if err == nil {
		return &UncertainOutcomeError{OutboxID: id, Ref: tenantview.MaskID(tenantID, tenantview.OutboxID, id), Destination: destination, Status: status, Attempts: attempts, Pending: pending, Age: age}
	}
	var unresolved bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM outbox AS queued WHERE queued.tenant_id=$1
		AND NOT `+AgentAttemptsResolvedSQL("queued")+`)`, tenantID).Scan(&unresolved); err != nil {
		return fmt.Errorf("store: inspect unresolved remote agent work: %w", err)
	}
	if unresolved {
		return fmt.Errorf("%w: remote agent attempts still lack verified terminal receipts or an operator release. "+
			"If the agent will report, retry once it has; if it is gone, an administrator can list them with GET /api/v1/uncertain-deliveries "+
			"and abandon each attempt with POST /api/v1/uncertain-deliveries/{ref}/release (trstctl-cli uncertain-deliveries release)", ErrTenantServiceBusy)
	}
	return nil
}
