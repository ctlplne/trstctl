// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// TestC0322EnabledReportSchedulesAreCapped proves a tenant cannot enable an
// unbounded number of report schedules, and audit_summary has a tighter cap.
func TestC0322EnabledReportSchedulesAreCapped(t *testing.T) {
	var audits []store.ComplianceReportSchedule
	for i := 0; i < maxEnabledAuditSummarySchedules; i++ {
		audits = append(audits, store.ComplianceReportSchedule{ReportType: "audit_summary", Enabled: true})
	}
	if !reportScheduleCapExceeded(audits, "audit_summary") {
		t.Fatal("the audit_summary cap did not hold")
	}
	if reportScheduleCapExceeded(audits, "inventory_snapshot") {
		t.Fatal("audit_summary schedules must not block another type below the total cap")
	}
	paused := []store.ComplianceReportSchedule{{ReportType: "audit_summary", Enabled: false}}
	for len(paused) < 2*maxEnabledAuditSummarySchedules {
		paused = append(paused, paused[0])
	}
	if reportScheduleCapExceeded(paused, "audit_summary") {
		t.Fatal("paused schedules must not count")
	}
	var all []store.ComplianceReportSchedule
	for i := 0; i < maxEnabledReportSchedulesPerTenant; i++ {
		all = append(all, store.ComplianceReportSchedule{ReportType: "crypto_risk", Enabled: true})
	}
	if !reportScheduleCapExceeded(all, "crypto_risk") {
		t.Fatal("the per-tenant cap did not hold")
	}
}
