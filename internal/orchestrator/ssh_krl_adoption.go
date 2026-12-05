// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var sshKRLAdoptionAuthorizationNamespace = uuid.MustParse("b0c3f6d2-6a58-4f0e-9a0c-6a2a3a1d7c55")

// SSHKRLAdoptionAuthorizationID is the one authorization of one predecessor
// list by one requester in a tenant.
func SSHKRLAdoptionAuthorizationID(tenantID, adoptionID, requester string) string {
	return uuid.NewSHA1(sshKRLAdoptionAuthorizationNamespace, fmt.Appendf(nil, "%s\x00%s\x00%s", tenantID, adoptionID, requester)).String()
}

// AuthorizeSSHKRLAdoption records who allowed an adoption and, when a second
// admin approved it, consumes that exact approval in the same transaction
// (C0463). A retained authorization is returned as it stands, so a retry after
// a crash between this event and the adopted parts records nothing twice.
func (o *Orchestrator) AuthorizeSSHKRLAdoption(ctx context.Context, tenantID string, authorized projections.SSHKRLAdoptionAuthorized) error {
	if o == nil || o.log == nil || o.store == nil || o.proj == nil {
		return errors.New("SSH KRL adoption authorization is not configured")
	}
	if err := projections.ValidateSSHKRLAdoptionAuthorized(authorized); err != nil {
		return err
	}
	if authorized.ID != SSHKRLAdoptionAuthorizationID(tenantID, authorized.AdoptionID, authorized.RequestedBy) {
		return errors.New("SSH KRL adoption authorization ID differs from its command")
	}
	raw, err := json.Marshal(authorized)
	if err != nil {
		return err
	}
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		canonical, found, err := o.log.EventByID(ctx, authorized.ID)
		if err != nil {
			return err
		}
		if found {
			// The list was authorized before. Whoever asks again adopts under
			// that authorization; a second one is not recorded.
			if canonical.Type != projections.EventSSHKRLAdoptionAuthorized || canonical.TenantID != tenantID || canonical.SchemaVersion != 1 {
				return fmt.Errorf("%w: SSH KRL adoption authorization envelope changed", store.ErrIdempotencyConflict)
			}
			return o.proj.ApplyTx(ctx, tx, canonical)
		}
		if authorized.Approval != nil {
			if _, err := o.store.ValidateOperationApprovalUseTx(ctx, tx, tenantID, *authorized.Approval, time.Now().UTC()); err != nil {
				return err
			}
		}
		canonical, err = o.log.Append(ctx, events.Event{ID: authorized.ID, TenantID: tenantID, Type: projections.EventSSHKRLAdoptionAuthorized, Data: raw})
		if err != nil {
			return err
		}
		if err := validateOperationApprovalBoundActor(canonical.Actor, tenantID, authorized.RequestedBy); err != nil {
			return err
		}
		return o.proj.ApplyTx(ctx, tx, canonical)
	})
}
