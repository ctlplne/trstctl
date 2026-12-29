// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const dynamicSecretCleanupDestination = store.DynamicSecretCleanupDestination

const (
	// dynamicSecretCleanupRetry is how long a cleanup waits for a target that
	// did not answer before it asks again.
	dynamicSecretCleanupRetry = 30 * time.Second
	// dynamicSecretCleanupGrace is how long past a lease's end date the
	// removal keeps trying. After the end date the target refuses the login
	// itself; the removal only tidies up.
	dynamicSecretCleanupGrace = 24 * time.Hour
)

// leaseLeftoverProvider is a provider that can name the login a failed lease
// may have left at its target.
type leaseLeftoverProvider interface {
	LeaseLeftoverRef(context.Context, dynsecret.GenerateRequest) (string, error)
}

// queueLeftoverCleanup asks for the removal of what a lease that ended in
// failure may have left at its target. A failure that is proven to have changed
// nothing needs none. It runs before the failure is recorded, so a stop in
// between repeats it and never skips it.
func (d *secretIntegrationOutboxDispatcher) queueLeftoverCleanup(ctx context.Context, tenantID string, record store.DynamicSecretLease, cause error) error {
	if cause != nil && orchestrator.IsDefiniteNoEffect(cause) {
		return nil
	}
	return d.store.EnqueueDynamicSecretCleanup(ctx, tenantID, store.DynamicSecretCleanupCommand{
		TenantEpoch: record.TenantEpoch, LeaseID: record.ID, Provider: record.Provider, HardExpiresAt: record.HardExpiresAt,
	})
}

// cleanupDynamicSecretLeftover removes the login a failed lease may have left
// at its target, as soon as the target answers, and records whether it is gone
// or still waits. It never touches a lease that is not failed: an active
// credential is not its to remove.
func (d *secretIntegrationOutboxDispatcher) cleanupDynamicSecretLeftover(ctx context.Context, m orchestrator.Message) error {
	var command store.DynamicSecretCleanupCommand
	if err := json.Unmarshal(m.Payload, &command); err != nil || command.TenantEpoch == "" || command.LeaseID == "" || command.Provider == "" {
		return errors.New("server: dynamic-secret cleanup payload is invalid")
	}
	if m.IdempotencyKey != store.DynamicSecretCleanupOutboxIdempotencyKey(command.TenantEpoch, command.LeaseID) {
		return errors.New("server: dynamic-secret cleanup outbox identity is mismatched")
	}
	record, err := d.store.GetDynamicSecretLease(ctx, m.TenantID, command.LeaseID)
	if store.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if record.TenantEpoch != command.TenantEpoch || record.Provider != command.Provider {
		return nil
	}
	switch record.State {
	case store.DynamicSecretLeaseFailed:
	case store.DynamicSecretLeasePending:
		return orchestrator.DeferDelivery(errors.New("server: the lease has not ended yet"))
	default:
		return nil
	}
	for _, candidate := range d.dynamicProvidersForTenant(m.TenantID) {
		if candidate.Name() != command.Provider {
			continue
		}
		namer, ok := candidate.(leaseLeftoverProvider)
		if !ok {
			return nil
		}
		ref, err := namer.LeaseLeftoverRef(ctx, dynsecret.GenerateRequest{Role: record.Role, LeaseID: record.ID, TenantEpoch: record.TenantEpoch})
		if err != nil {
			return err
		}
		if ref == "" {
			return nil
		}
		if err := candidate.Revoke(ctx, ref); err != nil {
			if recordErr := d.recordCleanup(ctx, m.TenantID, record, projections.PAMTargetCleanupWaiting); recordErr != nil {
				return recordErr
			}
			if time.Now().After(command.HardExpiresAt.Add(dynamicSecretCleanupGrace)) {
				return err
			}
			return orchestrator.DeferDeliveryUntil(err, time.Now().Add(dynamicSecretCleanupRetry))
		}
		return d.recordCleanup(ctx, m.TenantID, record, projections.PAMTargetCleanupRemoved)
	}
	return errors.New("server: dynamic-secret provider is not configured for tenant")
}

// recordCleanup puts the state of a privileged-access lease's cleanup in the
// record of the session it was for. A lease no session asked for has no such
// record; its outbox entry is the only trace.
func (d *secretIntegrationOutboxDispatcher) recordCleanup(ctx context.Context, tenantID string, record store.DynamicSecretLease, status string) error {
	_, key, ok := strings.Cut(strings.TrimPrefix(record.IdempotencyKey, "pam-"), ":")
	if !strings.HasPrefix(record.IdempotencyKey, "pam-") || !ok || key == "" {
		return nil
	}
	eventID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("trstctl-pam-target-cleanup\x00"+tenantID+"\x00"+record.ID+"\x00"+status)).String()
	return d.appendAndProjectID(ctx, eventID, tenantID, projections.EventPAMSessionTargetCleanup,
		projections.PAMSessionTargetCleanup{ID: pamSessionID(tenantID, key), LeaseID: record.ID, Status: status})
}
