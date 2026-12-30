// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// independentApproval accepts only the exact decision consumed by the
// governance operation. A preview, an enabled row, a sole operator vote or a
// request from a different period is insufficient authority to write.
func (s *Service) independentApproval(ctx context.Context, tenantID string, i Instance, requestID, requester string) (bool, error) {
	if requestID == "" || requester == "" || !i.Previewed {
		return false, nil
	}
	r, err := s.Store.GetOperationApproval(ctx, tenantID, requestID)
	if errors.Is(err, store.ErrApprovalRequestNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if r.Status != store.ApprovalStatusConsumed || r.RequiredApprovals < 1 || r.ApprovalCount < r.RequiredApprovals ||
		r.ConsumedAt == nil || r.Requester != requester || r.ResourceKind != "cmdb_sync_instance" || r.ResourceID != i.ID ||
		r.Action != "enable" || r.TargetVersion != 1 {
		return false, nil
	}
	if i.State != StateEnabled {
		from := "new"
		if i.DisabledAt != nil {
			from = i.DisabledAt.UTC().Format("2006-01-02T15:04:05.000000Z")
		}
		if r.FromState != from {
			return false, nil
		}
	} else {
		if i.EnabledAt == nil || r.ConsumedAt.After(*i.EnabledAt) {
			return false, nil
		}
		// A stop followed by an old binary re-enabling exactly the same
		// settings must never be mistaken for this specific activation.
		event, found, err := s.Log.EventByID(ctx, activationID(tenantID, requestID))
		if err != nil || !found || event.Type != EventInstanceEnabled || event.TenantID != tenantID ||
			!event.Time.UTC().Truncate(time.Microsecond).Equal(*i.EnabledAt) {
			return false, err
		}
		var enabled InstanceRef
		if err = json.Unmarshal(event.Data, &enabled); err != nil {
			return false, err
		}
		if enabled.InstanceID != i.ID || enabled.Digest != i.Settings.digest() {
			return false, nil
		}
	}
	statement, err := json.Marshal(approvalStatement(i))
	if err != nil {
		return false, err
	}
	if r.ToState != "statement_sha256:"+crypto.SHA256Hex(statement) {
		return false, nil
	}
	var sole bool
	if err = s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM operation_approval_decisions
            WHERE tenant_id=$1 AND request_id=$2 AND sole_operator)`, tenantID, requestID).Scan(&sole)
	}); err != nil || sole {
		return false, err
	}
	event, found, err := s.Log.EventByID(ctx, r.ConsumedEventID)
	if err != nil || !found || event.Type != projections.EventGovernanceChangeAuthorized || event.TenantID != tenantID {
		return false, err
	}
	var proof projections.GovernanceChangeAuthorized
	if err = json.Unmarshal(event.Data, &proof); err != nil {
		return false, err
	}
	return proof.Change == "cmdb_sync.enable" && proof.ResourceID == i.ID && proof.RequestID == requestID && proof.IntentDigest == r.IntentDigest && proof.EventID(tenantID) == event.ID, nil
}

// writeAuthority checks the latest decision at both queue and dispatch time.
// Jobs from before independent approval have no authority to resume on upgrade.
func (s *Service) writeAuthority(ctx context.Context, tenantID string, i Instance) (string, error) {
	if i.State != StateEnabled {
		return "", nil
	}
	r, err := s.Store.LatestOperationApprovalForResource(ctx, tenantID, "cmdb_sync_instance", i.ID, "enable")
	if errors.Is(err, store.ErrApprovalRequestNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	valid, err := s.independentApproval(ctx, tenantID, i, r.ID, i.EnabledBy)
	if err != nil || !valid {
		return "", err
	}
	return r.ID, nil
}

// A decision identifies one activation even on replay and after restoration.
func activationID(tenantID, requestID string) string {
	return crypto.UUIDv5OID([]byte("cmdb-sync-activation\x00" + tenantID + "\x00" + requestID))
}

const reviewRequired = "Writes suspended. Preview these settings again and obtain independent approval before switching them on."

// Persist the stop only if this exact activation is still unapproved after
// acquiring the same lock used by operator edits. Read errors are retried
// without changing the operator's decision or sending anything externally.
func (s *Service) suspendUnapproved(ctx context.Context, tenantID string, previous Instance) error {
	return s.Store.WithRecordEditLock(ctx, tenantID, "cmdb-sync:"+previous.ID, func(ctx context.Context) error {
		i, err := s.instance(ctx, tenantID, previous.ID)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if i.State != StateEnabled || i.Settings.digest() != previous.Settings.digest() ||
			(i.EnabledAt == nil) != (previous.EnabledAt == nil) || (i.EnabledAt != nil && !i.EnabledAt.Equal(*previous.EnabledAt)) {
			return nil
		}
		authority, err := s.writeAuthority(ctx, tenantID, i)
		if err != nil || authority != "" {
			return err
		}
		return s.record(ctx, tenantID, EventInstanceDisabled, InstanceRef{InstanceID: i.ID, Digest: i.Settings.digest()})
	})
}
