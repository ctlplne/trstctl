// SPDX-License-Identifier: BUSL-1.1

package estate

import (
	"context"
	"errors"
	"net/http"

	"trstctl.com/trstctl/internal/store"
)

// SetSchedule starts or stops recurring collection. Registering an endpoint
// and requesting a single fetch leave this decision unchanged.
func (s *Service) SetSchedule(ctx context.Context, tenantID, id string, enabled bool) (Installation, error) {
	return s.changeCollection(ctx, tenantID, id, func(ctx context.Context, i Installation) error {
		if i.ScheduleEnabled == enabled {
			return nil
		}
		return s.record(ctx, tenantID, EventInstallationScheduleSet, InstallationScheduleSet{InstallationID: id, Enabled: enabled})
	})
}

func (s *Service) requestCollection(ctx context.Context, tenantID, id string) (Installation, error) {
	return s.changeCollection(ctx, tenantID, id, func(ctx context.Context, i Installation) error {
		if i.collectOnce {
			return nil
		}
		return s.record(ctx, tenantID, EventCollectOnceRequested, InstallationRef{InstallationID: id})
	})
}

// Decide and start one operation at a time per registered installation.
// The lock is never held across the HTTP request.
func (s *Service) changeCollection(ctx context.Context, tenantID, id string, change func(context.Context, Installation) error) (Installation, error) {
	var result Installation
	err := s.Store.WithRecordEditLock(ctx, tenantID, "estate-collection:"+id, func(ctx context.Context) error {
		r := Register{s.Store}
		i, err := r.Installation(ctx, tenantID, id)
		if err != nil {
			return err
		}
		if i.Method != MethodNetwork {
			return refuse("%s has no address. Import its export instead.", i.Name)
		}
		if err := change(ctx, i); err != nil {
			return err
		}
		result, err = r.Installation(ctx, tenantID, id)
		return err
	})
	if errors.Is(err, store.ErrRecordEditBusy) {
		return Installation{}, refuseAs(http.StatusConflict, "Another collection change is in progress. Reload the installation and try again.")
	}
	return result, err
}

// startCollection checks the current authorization after the scheduler
// selected a candidate. Spend a single request durably before making the
// network call. A failed fetch or a replay cannot turn it into a retry loop.
func (s *Service) startCollection(ctx context.Context, tenantID, id string) (Installation, *int64, error) {
	var selected Installation
	var schedule *int64
	_, err := s.changeCollection(ctx, tenantID, id, func(ctx context.Context, i Installation) error {
		if i.NextCollectAt == nil || i.NextCollectAt.After(s.now()) {
			return nil
		}
		if !i.collectOnce {
			if !i.ScheduleEnabled || i.scheduleSequence <= 0 {
				return nil
			}
			schedule = &i.scheduleSequence
		}
		selected = i
		return s.record(ctx, tenantID, EventCollectStarted, CollectStarted{InstallationID: id, NextAt: s.now().Add(i.Interval)})
	})
	return selected, schedule, err
}
