// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"net/http"

	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/orchestrator"
)

// attachScheduledReports builds the licensed report worker. Without it the
// schedules, runs and holds stay as they are and nothing is produced or removed.
func (s *Server) attachScheduledReports(d Deps, orch *orchestrator.Orchestrator) {
	if s.reportsFactory == nil {
		if d.ComplianceReportRetention > 0 && s.logger != nil {
			s.logger.Warn("audit.report_retention needs an Enterprise license; no report is removed")
		}
		return
	}
	s.reports = s.reportsFactory(editionseam.ScheduledReportDeps{
		Store: d.Store, Orch: orch, Archive: s.reportArchive, Reports: s.api,
		Retention: d.ComplianceReportRetention, Logger: s.logger, TenantDeferred: s.lifecycleTenantError,
	})
}

// RunComplianceReportScheduler produces scheduled reports until ctx is
// canceled. A deployment without the licensed worker returns at once.
func (s *Server) RunComplianceReportScheduler(ctx context.Context) {
	if s.reports != nil {
		s.reports.Run(ctx)
	}
}

// RunComplianceReportsOnce performs one pass of the report worker.
func (s *Server) RunComplianceReportsOnce(ctx context.Context) (int, error) {
	if s.reports == nil {
		return 0, nil
	}
	return s.reports.RunOnce(ctx)
}

// ScheduledReports is the report worker, nil without one.
func (s *Server) ScheduledReports() editionseam.ScheduledReports { return s.reports }

// reportExpiryDelivery hands a queued report removal to the report worker.
type reportExpiryDelivery struct{ reports editionseam.ScheduledReports }

func (e *reportExpiryDelivery) Deliver(ctx context.Context, m orchestrator.Message) error {
	if e == nil || e.reports == nil {
		// Not a definite no effect: the removal stays queued for a
		// deployment that has the license again.
		return errors.New("server: report retention is not configured; it needs an Enterprise license")
	}
	return e.reports.Deliver(ctx, m)
}

// Outbox is the outbox this server dispatches. The licensed report worker's
// tests deliver one queued removal through it, with the server's circuits.
func (s *Server) Outbox() *orchestrator.Outbox { return s.outbox }

// SetNotificationHTTPClientForTests sends the organizations' own notification
// channels through c, for a test whose channel is a local stand-in.
func (s *Server) SetNotificationHTTPClientForTests(c *http.Client) {
	s.notificationTenantChannels.SetHTTPClient(c)
}
