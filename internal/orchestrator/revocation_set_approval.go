// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// IdentityRevocationMembers reads the state the reviewers of a set of identities
// approve for each member: its status and its lifecycle version, which only a
// transition of that identity changes. A named identity that does not exist is
// left out; the revocation reports it as not found.
func (o *Orchestrator) IdentityRevocationMembers(ctx context.Context, tenantID string, ids []string) ([]projections.RevocationSetMember, error) {
	var members []projections.RevocationSetMember
	err := o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		members, err = o.IdentityRevocationMembersTx(ctx, tx, tenantID, ids)
		return err
	})
	return members, err
}

// spendIdentityRevocationApproval records, under the command's key, that the
// approval of this set of identities was used. It runs before any identity
// changes, so an approval can never be left unspent after the first one has.
func (o *Orchestrator) spendIdentityRevocationApproval(ctx context.Context, tenantID, commandKey string, req BulkRevokeRequest, idents []store.Identity, approval store.OperationApprovalUse) error {
	selected := make([]string, 0, len(idents))
	for _, ident := range idents {
		selected = append(selected, ident.ID)
	}
	sort.Strings(selected)
	binding, err := json.Marshal(struct {
		Domain   string   `json:"domain"`
		Reason   string   `json:"reason"`
		Identity []string `json:"identities"`
		Request  string   `json:"approval_request"`
	}{"trstctl.identity-revocation-batch.v1", req.Reason, selected, approval.RequestID})
	if err != nil {
		return err
	}
	requestBinding := crypto.SHA256Hex(binding)
	eventID := identityRevocationBatchEventID(tenantID, commandKey)
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		retained, found, err := o.log.EventByID(ctx, eventID)
		if err != nil {
			return err
		}
		if found {
			var spent projections.IdentityRevocationBatchAuthorized
			if retained.TenantID != tenantID || retained.Type != projections.EventIdentityRevocationBatchAuthorized ||
				json.Unmarshal(retained.Data, &spent) != nil || spent.RequestBinding != requestBinding {
				return fmt.Errorf("%w: identity revocation command already has a different meaning", store.ErrIdempotencyConflict)
			}
			return o.proj.ApplyTx(ctx, tx, retained)
		}
		members, err := o.IdentityRevocationMembersTx(ctx, tx, tenantID, selected)
		if err != nil {
			return err
		}
		if err := projections.ValidateRevocationSetUse(approval, projections.RevocationSetActionIdentities, req.Reason, members); err != nil {
			return err
		}
		if _, err := o.store.ValidateOperationApprovalUseTx(ctx, tx, tenantID, approval, time.Now().UTC()); err != nil {
			return err
		}
		raw, err := json.Marshal(projections.IdentityRevocationBatchAuthorized{
			RequestBinding: requestBinding, Reason: req.Reason, Approval: approval,
		})
		if err != nil {
			return err
		}
		event, err := o.log.Append(ctx, events.Event{ID: eventID, Type: projections.EventIdentityRevocationBatchAuthorized, TenantID: tenantID, Data: raw})
		if err != nil {
			return err
		}
		return o.proj.ApplyTx(ctx, tx, event)
	})
}

func identityRevocationBatchEventID(tenantID, commandKey string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("identity-revocation-batch\x00"+tenantID+"\x00"+commandKey)).String()
}

// RecordedIdentityRevocationApproval returns the approval that the command with this key
// already spent, or nil when it has not started. A command that stopped halfway continues
// under it: the identities it revoked changed their state, so the approval of the set as it
// was cannot be looked up again by what the set looks like now.
func (o *Orchestrator) RecordedIdentityRevocationApproval(ctx context.Context, tenantID, commandKey string) (*store.OperationApprovalUse, error) {
	retained, found, err := o.log.EventByID(ctx, identityRevocationBatchEventID(tenantID, commandKey))
	if err != nil || !found {
		return nil, err
	}
	var spent projections.IdentityRevocationBatchAuthorized
	if retained.TenantID != tenantID || retained.Type != projections.EventIdentityRevocationBatchAuthorized || json.Unmarshal(retained.Data, &spent) != nil {
		return nil, fmt.Errorf("%w: identity revocation command already has a different meaning", store.ErrIdempotencyConflict)
	}
	return &spent.Approval, nil
}

// IdentityRevocationMembersTx is IdentityRevocationMembers inside a transaction
// that already holds the command.
func (o *Orchestrator) IdentityRevocationMembersTx(ctx context.Context, tx pgx.Tx, tenantID string, ids []string) ([]projections.RevocationSetMember, error) {
	members := make([]projections.RevocationSetMember, 0, len(ids))
	for _, id := range ids {
		identity, version, err := o.store.IdentityApprovalTargetTx(ctx, tx, tenantID, id, false)
		if store.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		members = append(members, projections.RevocationSetMember{
			ID: identity.ID, State: identity.Status + ":" + strconv.FormatUint(version, 10),
		})
	}
	return members, nil
}
