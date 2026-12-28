// SPDX-License-Identifier: LicenseRef-trstctl-EE

package cmdbsync

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/orchestrator"
)

const scheduleInterval = 10 * time.Second

// Runner is the worker that queues passes and the outbox handler that runs them.
// The service arrives once the API is built.
type Runner struct {
	mu      sync.Mutex
	service *Service
}

// Use hands the runner its service.
func (r *Runner) Use(s *Service) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.service = s
}

func (r *Runner) current() *Service {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.service
}

// Name implements server.BackgroundWorker.
func (r *Runner) Name() string { return "cmdb_sync" }

// Run queues passes until ctx ends. It runs on the leader.
func (r *Runner) Run(ctx context.Context) error {
	ticker := time.NewTicker(scheduleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		s := r.current()
		if s == nil {
			continue
		}
		if err := s.ScheduleDue(ctx); err != nil && s.Logger != nil {
			s.Logger.Warn("ServiceNow sync could not queue its work", slog.String("error", err.Error()))
		}
	}
}

// ScheduleDue queues a pass for every instance with something to do. A lapsed
// license queues nothing.
func (s *Service) ScheduleDue(ctx context.Context) error {
	if !s.licensed() {
		return nil
	}
	tenants, err := s.Store.ListTenants(ctx)
	if err != nil {
		return err
	}
	var failures []error
	for _, tenant := range tenants {
		instances, err := (Reader{s.Store}).Instances(ctx, tenant.TenantID, "")
		if err != nil {
			failures = append(failures, err)
			continue
		}
		for _, i := range instances {
			if err := s.Schedule(ctx, tenant.TenantID, i); err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}

// DeliverLicensed runs a queued pass.
func (r *Runner) DeliverLicensed(ctx context.Context, m orchestrator.Message) (bool, error) {
	if m.Destination != Destination {
		return false, nil
	}
	s := r.current()
	if s == nil {
		return true, orchestrator.DeferDelivery(errors.New("cmdbsync: not ready yet"))
	}
	var command passCommand
	if err := json.Unmarshal(m.Payload, &command); err != nil {
		return true, orchestrator.DefiniteNoEffect(errors.New("cmdbsync: invalid pass command"))
	}
	if _, err := uuid.Parse(command.InstanceID); err != nil {
		return true, orchestrator.DefiniteNoEffect(errors.New("cmdbsync: invalid pass command"))
	}
	return true, s.Pass(ctx, m.TenantID, command.InstanceID)
}
