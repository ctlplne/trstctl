// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"time"
)

// RunSetupRemindersOnce walks the existing tenant registry serially. All
// eligibility and notification work uses the selected tenant's RLS context.
func (s *Server) RunSetupRemindersOnce(ctx context.Context, now time.Time) error {
	if s.store == nil || s.orch == nil {
		return nil
	}
	tenants, err := s.store.ListTenants(ctx)
	if err != nil {
		return err
	}
	var firstErr error
	for _, tenant := range tenants {
		if err := ctx.Err(); err != nil {
			return err
		}
		day, err := s.store.KeyBackupReminderDue(ctx, tenant.TenantID, now)
		if err == nil && day > 0 {
			err = s.orch.QueueKeyBackupReminder(ctx, tenant.TenantID, now)
			if err == nil {
				s.wakeOutbox()
			}
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Server) RunSetupReminders(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		if err := s.RunSetupRemindersOnce(ctx, time.Now().UTC()); err != nil && ctx.Err() == nil {
			s.logger.Warn("setup reminder sweep failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
