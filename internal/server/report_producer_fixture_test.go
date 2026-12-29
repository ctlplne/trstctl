// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// produceScheduledReport makes one schedule's due report the way the licensed
// worker records it, for the tests of what a saved report holds: the report is
// built by the served reporting, signed by the attached signer, archived and
// recorded completed. The worker itself is tested with its own code.
func produceScheduledReport(t *testing.T, s *Server, schedule store.ComplianceReportSchedule) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	run, err := s.orch.RecordComplianceReportRun(ctx, store.ComplianceReportRun{
		ID:       orchestrator.ComplianceReportRunID(schedule.TenantID, schedule.ID, schedule.NextRunAt),
		TenantID: schedule.TenantID, ScheduleID: schedule.ID, DueAt: schedule.NextRunAt,
		Framework: schedule.Framework, ReportType: schedule.ReportType, Status: "queued", CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("record the due report: %v", err)
	}
	artifact, err := s.api.BuildScheduledComplianceArtifact(ctx, schedule.TenantID, schedule, run.ID, now)
	if err != nil {
		t.Fatalf("build the report: %v", err)
	}
	if err := s.api.VerifyScheduledComplianceArtifact(artifact, run); err != nil {
		t.Fatalf("verify the report: %v", err)
	}
	run.ArtifactRef, run.ArtifactDigest, err = s.reportArchive.Put(ctx, schedule.TenantID, run.ID, artifact)
	if err != nil {
		t.Fatalf("archive the report: %v", err)
	}
	run.Status, run.Attempt, run.CompletedAt = "completed", 1, time.Now().UTC()
	if _, err := s.orch.RecordComplianceReportRun(ctx, run); err != nil {
		t.Fatalf("record the completed report: %v", err)
	}
}
