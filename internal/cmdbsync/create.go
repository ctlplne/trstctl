// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"context"
	"errors"
	"slices"
)

// create marks a pending POST before sending it. A crash or an uncertain
// reply keeps the reservation for reconciliation. Only a definite refusal
// clears it here. Stop cannot slip between reserving and sending.
func (d *delivery) create(ctx context.Context, itemID string, send func() error) error {
	return d.apply(ctx, func(current Instance) error {
		if slices.Contains(current.pendingCreates, itemID) {
			return errors.New("cmdbsync: a create for this certificate is already pending")
		}
		previous, err := (Reader{d.Store}).Item(ctx, d.tenantID, current.ID, itemID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if previous.SysID != "" || previous.Status == StatusMissing {
			return errors.New("cmdbsync: the item changed while checking for an existing CI")
		}
		attempt := CreateAttempt{InstanceID: current.ID, ItemID: itemID}
		if err := d.record(ctx, d.tenantID, EventCreateAttempted, attempt); err != nil {
			return err
		}
		err = send()
		var ce *callError
		if errors.As(err, &ce) && ce.refusedCreate() {
			attempt.Refused = true
			if clearErr := d.record(ctx, d.tenantID, EventCreateAttempted, attempt); clearErr != nil {
				return clearErr
			}
		}
		return err
	})
}
