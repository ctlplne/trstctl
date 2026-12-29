// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
)

// Scheduled secret rotation. On the leader, each tick visits the tenants whose
// enabled rotation schedule is due and runs them through the same code as
// POST /api/v1/secrets/rotation-schedules/run-due, under a system identity
// that the audit log names. A schedule that missed several edges runs once and
// then waits for its next regular time (the store advances it).

const (
	defaultSecretRotationSchedulerInterval = time.Minute
	// secretRotationSchedulerTenantsPerTick bounds one pass; tenants left over
	// are visited on the next tick.
	secretRotationSchedulerTenantsPerTick = 200
	// secretRotationTenantTimeout bounds one tenant's tick so a slow
	// destination cannot hold the pass.
	secretRotationTenantTimeout = 5 * time.Minute
	// secretRotationOverdueGrace is how late a due edge may be before the
	// schedule counts as overdue.
	secretRotationOverdueGrace = 10 * time.Minute
)

func rotationSchedulerIntervalFromConfig(cfg *config.Config) time.Duration {
	d, err := cfg.Secrets.RotationSchedulerIntervalDuration()
	if err != nil {
		return 0
	}
	return d
}

// RunSecretRotationScheduler runs due rotation schedules until ctx ends. With
// the scheduler switched off it only keeps the overdue gauge current.
func (s *Server) RunSecretRotationScheduler(ctx context.Context) {
	if s.store == nil || s.api == nil || !s.api.SecretsServed() {
		return
	}
	interval := s.secretRotationSchedulerInterval
	if interval <= 0 {
		interval = defaultSecretRotationSchedulerInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.sampleOverdueRotationSchedules(ctx)
			if s.secretRotationSchedulerOff {
				continue
			}
			if _, err := s.RunDueRotationSchedulesOnce(ctx); err != nil && s.logger != nil {
				s.logger.Warn("rotation scheduler could not list the tenants with due schedules", slog.String("error", err.Error()))
			}
		}
	}
}

func (s *Server) sampleOverdueRotationSchedules(ctx context.Context) {
	if s.mRotationSchedulesOverdue == nil {
		return
	}
	n, err := s.store.CountOverdueSecretRotationSchedules(ctx, time.Now().UTC(), secretRotationOverdueGrace)
	if err != nil {
		if s.logger != nil && ctx.Err() == nil {
			s.logger.Warn("rotation scheduler could not count overdue schedules", slog.String("error", err.Error()))
		}
		return
	}
	s.mRotationSchedulesOverdue.Set(float64(n))
}

// RunDueRotationSchedulesOnce runs one pass and returns how many schedules ran.
// It logs one line for each tenant whose tick ran, deferred or failed
// something, and none for an idle tenant.
func (s *Server) RunDueRotationSchedulesOnce(ctx context.Context) (int, error) {
	if s.store == nil || s.api == nil {
		return 0, nil
	}
	now := time.Now().UTC()
	tenants, err := s.store.TenantsWithDueSecretRotationSchedules(ctx, now, secretRotationSchedulerTenantsPerTick)
	if err != nil {
		return 0, err
	}
	ran := 0
	for _, tenantID := range tenants {
		if ctx.Err() != nil {
			break
		}
		tenantCtx, cancel := context.WithTimeout(ctx, secretRotationTenantTimeout)
		key := fmt.Sprintf("system-rotation-%s-%d", tenantID, now.UnixNano())
		res, err := s.api.RunDueSecretRotationSchedulesAsSystem(tenantCtx, tenantID, key)
		cancel()
		ran += res.Ran
		if s.logger == nil {
			continue
		}
		switch {
		case err != nil:
			s.logger.Warn("scheduled secret rotation tick failed", slog.String("tenant_id", tenantID),
				slog.String("actor", api.SecretRotationSchedulerSubject), slog.String("error", err.Error()))
		case res.Failed():
			s.logger.Warn("scheduled secret rotation tick did not finish", slog.String("tenant_id", tenantID),
				slog.String("actor", api.SecretRotationSchedulerSubject), slog.Int("status", res.Status),
				slog.Int("ran", res.Ran), slog.Int("deferred", res.Deferred),
				slog.String("failed_schedule_id", res.FailedScheduleID), slog.String("cause", res.Cause))
		case res.Did():
			s.logger.Info("scheduled secret rotation tick ran", slog.String("tenant_id", tenantID),
				slog.String("actor", api.SecretRotationSchedulerSubject),
				slog.Int("ran", res.Ran), slog.Int("deferred", res.Deferred))
		}
	}
	return ran, nil
}
