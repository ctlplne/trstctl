// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/cloudauth"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/secretsync"
	"trstctl.com/trstctl/internal/store"
)

// foreignValueStop is what a job that stopped at a value of somebody else says.
const foreignValueStop = "the target holds a value that trstctl did not write; " +
	"look at it there, then sync again with overwrite to replace it"

// stopAtForeignValue reads the target before a job that a person asked for without
// overwrite. A value there that is not the last one delivered ends the job: somebody else
// put it there. It ends so also where that value equals this one, or the outcome of a job
// would confirm a guess. A target that can't be read, or a role that may only
// write, takes the job as before.
func (d *secretIntegrationOutboxDispatcher) stopAtForeignValue(ctx context.Context, m orchestrator.Message,
	job store.SecretSyncJob, target *secretsync.Target) (bool, error) {
	scoped, ok := target.Scoped()
	if !ok || !secretsync.ScopedReadsBack(scoped) || d.store == nil || d.log == nil {
		return false, nil
	}
	marked, err := d.queuedToReadFirst(ctx, job)
	if err != nil || !marked {
		return false, err
	}
	// Once this job may have written, what the target holds can be its own work.
	authority, err := d.store.SecretSyncReceiverAuthority(ctx, job.TenantID, job.ID)
	if err != nil || authority.ReceiverIOStarts > 0 {
		return false, err
	}
	// The read is part of this job: a cloud that trusts a workload records which job asked.
	exists, held, err := scoped.ReadDigest(secretsync.WithOperationID(ctx, job.ID), job.RemoteKey)
	switch {
	// With the air gap on the delivery ends the job at once and names the setting.
	case secretsync.RightMissing(err), errors.Is(err, cloudauth.ErrOfflineDisabled):
		return false, nil
	case err != nil:
		return false, refusedByTarget(ctx, d.store, m, "reading "+job.RemoteKey+" at the target "+job.Target, err)
	case !exists:
		return false, nil
	}
	last, err := d.lastDeliveredDigest(ctx, job, scoped)
	if err != nil || last == held {
		return false, err
	}
	return true, d.terminalizeSecretSyncFailure(ctx, m, job, errors.New(foreignValueStop), foreignValueStop, 0, false)
}

func (d *secretIntegrationOutboxDispatcher) queuedToReadFirst(ctx context.Context, job store.SecretSyncJob) (bool, error) {
	event, found, err := d.log.EventByID(ctx, store.SecretSyncQueuedEventID(job.TenantID, job.ID))
	if err != nil || !found {
		return false, err
	}
	var queued projections.SecretSyncQueued
	if err := json.Unmarshal(event.Data, &queued); err != nil {
		return false, err
	}
	return queued.ReadFirst, nil
}

// lastDeliveredDigest is the digest the target returns for the value delivered last under
// the job's key, or "" when nothing was delivered there.
func (d *secretIntegrationOutboxDispatcher) lastDeliveredDigest(ctx context.Context, job store.SecretSyncJob, scoped secretsync.ScopedTarget) (string, error) {
	name, version, found, err := d.store.LatestDeliveredSecretSync(ctx, job.TenantID, job.Target, job.RemoteKey)
	if err != nil || !found {
		return "", err
	}
	delivered, err := d.store.GetSecretVersion(ctx, job.TenantID, name, version)
	if store.IsNotFound(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	plain, err := openTenantValue(ctx, d.tenantCrypto, d.kek, job.TenantID, delivered.Sealed, api.SecretStoreAAD(job.TenantID, name))
	if err != nil {
		return "", err
	}
	defer clear(plain)
	return secretsync.ScopedDigestOf(scoped, plain), nil
}
