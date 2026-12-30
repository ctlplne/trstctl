// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"context"
	"errors"
)

// A stopped or replaced pass is finished. Retrying the old command may
// never apply a new decision to work that started under the previous one.
var errDeliveryStopped = errors.New("cmdbsync: the approved delivery is no longer active")

type delivery struct {
	*Service
	tenantID   string
	approved   Instance
	approvalID string
}

// apply serializes each mutation with Stop across replicas. Reads and
// verification stay outside the lock. If a stop wins while a GET is in
// progress, its late answer cannot start a write or publish a receipt.
// A mutation already running is bounded by the client's call timeout.
func (d *delivery) apply(ctx context.Context, do func(Instance) error) error {
	return d.Store.WithRecordEditLock(ctx, d.tenantID, "cmdb-sync:"+d.approved.ID, func(ctx context.Context) error {
		current, err := d.instance(ctx, d.tenantID, d.approved.ID)
		if errors.Is(err, ErrNotFound) {
			return errDeliveryStopped
		}
		if err != nil {
			return err
		}
		if !current.samePreviewScope(d.approved) || !d.mayWrite(current) {
			return errDeliveryStopped
		}
		approval, err := d.writeAuthority(ctx, d.tenantID, current)
		if err != nil {
			return err
		}
		if approval == "" || approval != d.approvalID {
			return errDeliveryStopped
		}
		return do(current)
	})
}

func (d *delivery) recordState(ctx context.Context, state InstanceStateRecorded) error {
	return d.apply(ctx, func(Instance) error {
		return d.record(ctx, d.tenantID, EventInstanceState, state)
	})
}

func (d *delivery) recordItem(ctx context.Context, previous Item, existed bool, item Item) error {
	return d.apply(ctx, func(current Instance) error {
		if err := d.record(ctx, d.tenantID, EventItemRecorded, item); err != nil {
			return err
		}
		return d.tell(ctx, d.tenantID, current, previous, existed, item)
	})
}
