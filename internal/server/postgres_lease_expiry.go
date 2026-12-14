// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func (l *durableDynamicSecretLifecycle) postgresLease(record store.DynamicSecretLease) bool {
	typed, ok := l.providers[record.Provider].(interface{ DynamicSecretProviderType() string })
	return ok && typed.DynamicSecretProviderType() == "postgresql" && record.Role != dynsecret.DecoyRole
}

// A renewal receipt describes the requested grant. It becomes a result only
// after the outbox worker confirms it and publishes both events.
func (l *durableDynamicSecretLifecycle) waitForPostgresRenewal(ctx context.Context, op store.DynamicSecretOperation, result dynsecret.Lease) (dynsecret.Lease, error) {
	ctx, cancel := context.WithTimeout(ctx, dynamicSecretIssueWaitLimit)
	defer cancel()
	tick := time.NewTicker(dynamicSecretIssuePollInterval)
	defer tick.Stop()
	l.wake()
	for {
		current, err := l.store.GetDynamicSecretOperation(ctx, l.tenantID, op.OperationID)
		if err != nil {
			return dynsecret.Lease{}, err
		}
		if current.TenantEpoch != op.TenantEpoch || !dynamicSecretOperationMatches(current, op.OperationID, op.IdempotencyKey, op.RequestBinding, "renew", op.LeaseID) {
			return dynsecret.Lease{}, dynamicSecretIdempotencyConflict()
		}
		switch current.Status {
		case store.DynamicSecretOperationCompleted:
			return result, nil
		case store.DynamicSecretOperationPending:
		default:
			return dynsecret.Lease{}, dynsecret.ErrRenewalUnconfirmed
		}
		select {
		case <-ctx.Done():
			return dynsecret.Lease{}, ctx.Err()
		case <-tick.C:
		}
	}
}

func (d *secretIntegrationOutboxDispatcher) renewPostgresLease(ctx context.Context, m orchestrator.Message, terminal bool) error {
	var command store.PostgresRenewalCommand
	if d.store == nil || d.log == nil || m.ID <= 0 || json.Unmarshal(m.Payload, &command) != nil ||
		command.TenantEpoch == "" || command.OperationID == "" || command.Key() != m.IdempotencyKey {
		return errors.New("server: invalid PostgreSQL renewal command")
	}
	attempt, err := d.store.GetOutboxAttemptByKey(ctx, m.TenantID, store.PostgresRenewalDestination, command.Key())
	if err != nil {
		return err
	}
	if attempt.ID != m.ID {
		return store.ErrIdempotencyConflict
	}
	op, err := d.store.GetDynamicSecretOperation(ctx, m.TenantID, command.OperationID)
	if err != nil {
		return err
	}
	if command.TenantEpoch != op.TenantEpoch || op.Action != "renew" || op.OperationID != dynamicSecretOperationID(m.TenantID, op.IdempotencyKey) {
		return store.ErrIdempotencyConflict
	}
	// Serialize the external change and publication with revocation. Reload
	// state inside the same per-lease lock on every attempt, including replay.
	return d.store.WithDynamicSecretRevocationPublication(ctx, m.TenantID, op.LeaseID, func(ctx context.Context) error {
		current, err := d.store.GetDynamicSecretOperation(ctx, m.TenantID, command.OperationID)
		if err != nil {
			return err
		}
		if current.TenantEpoch != op.TenantEpoch || !dynamicSecretOperationMatches(current, op.OperationID, op.IdempotencyKey, op.RequestBinding, "renew", op.LeaseID) {
			return store.ErrIdempotencyConflict
		}
		if current.Status == store.DynamicSecretOperationCompleted || current.Status == store.DynamicSecretOperationFailed {
			return nil
		}
		if current.Status != store.DynamicSecretOperationPending {
			return errors.New("server: PostgreSQL renewal is not pending")
		}
		return d.applyPostgresRenewal(ctx, m, current, terminal)
	})
}

func (d *secretIntegrationOutboxDispatcher) applyPostgresRenewal(ctx context.Context, m orchestrator.Message, op store.DynamicSecretOperation, terminal bool) error {
	record, err := d.store.GetDynamicSecretLease(ctx, m.TenantID, op.LeaseID)
	if err != nil {
		return err
	}
	var grant dynamicSecretOperationResponse
	if json.Unmarshal(op.Response, &grant) != nil || grant.PostgresRenewalFrom == nil ||
		grant.LeaseID != record.ID || grant.Provider != record.Provider || grant.Role != record.Role ||
		grant.Role == dynsecret.DecoyRole || record.TenantEpoch != op.TenantEpoch || record.BackendRef == "" ||
		m.EffectLane != "dynsecret.provider:"+record.Provider || grant.State != dynsecret.LeaseActive ||
		!grant.IssuedAt.Equal(record.IssuedAt) || grant.HardExpiresAt == nil || !grant.HardExpiresAt.Equal(record.HardExpiresAt) ||
		grant.ExpiresAt.After(record.HardExpiresAt) || !grant.ExpiresAt.After(*grant.PostgresRenewalFrom) {
		return errors.New("server: PostgreSQL renewal does not match its grant")
	}
	id := dynamicSecretEventID(m.TenantID, op.TenantEpoch, "lease-renewed", op.OperationID)
	// If the worker stopped after publishing its result, finish that exact
	// operation without moving the role again or consulting a later grant.
	_, found, err := d.log.EventByID(ctx, id)
	if err != nil {
		return err
	}
	outcome := projections.DynamicSecretOperationCompleted{
		TenantEpoch: op.TenantEpoch, OperationID: op.OperationID, RequestBinding: op.RequestBinding, Action: op.Action, LeaseID: op.LeaseID,
	}
	if !found {
		// A terminal callback must never initiate a fresh provider change.
		// Finish an already appended failure if projection was interrupted.
		failureID := dynamicSecretEventID(m.TenantID, op.TenantEpoch, "renewal-unconfirmed", op.OperationID)
		_, failed, err := d.log.EventByID(ctx, failureID)
		if err != nil {
			return err
		}
		if failed || terminal || record.State != store.DynamicSecretLeaseActive {
			return d.appendAndProjectID(ctx, failureID, m.TenantID, projections.EventDynamicSecretRenewalUnconfirmed, outcome)
		}
		if !record.ExpiresAt.Equal(*grant.PostgresRenewalFrom) {
			return errors.New("server: PostgreSQL lease changed during renewal")
		}
		if err := d.extendPostgresGrant(ctx, record, grant.ExpiresAt); err != nil {
			return err
		}
	}
	if err := d.appendAndProjectID(ctx, id, m.TenantID, projections.EventDynamicSecretLeaseRenewed, projections.DynamicSecretLeaseRenewed{
		TenantEpoch: op.TenantEpoch, OperationID: op.OperationID, ID: op.LeaseID, ExpiresAt: grant.ExpiresAt,
	}); err != nil {
		return err
	}
	return d.appendAndProjectID(ctx, dynamicSecretEventID(m.TenantID, op.TenantEpoch, "operation-completed", op.OperationID),
		m.TenantID, projections.EventDynamicSecretOperationCompleted, outcome)
}

func (d *secretIntegrationOutboxDispatcher) extendPostgresGrant(ctx context.Context, record store.DynamicSecretLease, until time.Time) error {
	for _, provider := range d.dynamicProvidersForTenant(record.TenantID) {
		if provider.Name() != record.Provider {
			continue
		}
		p, ok := provider.(*configuredDynamicProvider)
		if !ok || p.cfg.Type != "postgresql" || p.tenantID != record.TenantID || !p.allowedRoles[record.Role] ||
			time.Until(until) > p.maxTTL {
			break
		}
		req, err := p.principalNamedRequest(dynsecret.GenerateRequest{LeaseID: record.ID, TenantEpoch: record.TenantEpoch, Role: record.Role})
		if err != nil {
			return err
		}
		backend, closeBackend, err := p.openBackend(ctx)
		if err != nil {
			return errors.New("server: PostgreSQL renewal backend unavailable")
		}
		defer closeBackend()
		pg, ok := backend.(*dynsecret.PostgresBackend)
		if !ok {
			break
		}
		return pg.RenewLeaseDeadline(ctx, req, record.BackendRef, record.ExpiresAt, until)
	}
	return errors.New("server: no matching PostgreSQL provider for renewal")
}
