// SPDX-License-Identifier: LicenseRef-trstctl-EE

package auditcompliance

import (
	"context"
	"time"

	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/store"
)

// The report worker's steps that its served tests drive one at a time.

func (s *ReportWorker) RunDue(ctx context.Context, schedule store.ComplianceReportSchedule, now time.Time) (bool, error) {
	return s.runComplianceReportDue(ctx, schedule, now)
}

func (s *ReportWorker) Expire(ctx context.Context, now time.Time) (int, error) {
	return s.expireOnce(ctx, now)
}

func (s *ReportWorker) Deps() editionseam.ScheduledReportDeps { return s.d }
