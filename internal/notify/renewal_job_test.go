// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/tenantview"
)

const (
	jobTenantA = "11111111-1111-4111-8111-111111111111"
	jobTenantB = "22222222-2222-4222-8222-222222222222"
)

// C0543: a renewal-failure alert shows the tenant's number for the failed job,
// whether it was written with the raw outbox row (older replica) or with the
// tenant's reference; the two tenants see different numbers for one row.
func TestC0543RenewalJobShownIsOneNumberForBothShapes(t *testing.T) {
	for _, row := range []int64{77, 5_000_077} {
		want := tenantview.MaskID(jobTenantA, tenantview.OutboxID, row)
		ref, shown, ok := RenewalJobRef(jobTenantA, row)
		if !ok || shown != want || !tenantview.IsRef(ref) || ref == row {
			t.Fatalf("row %d: ref=%d shown=%d ok=%v", row, ref, shown, ok)
		}
		fresh := Alert{TenantID: jobTenantA, RenewalJobID: ref, RenewalAttempt: 2,
			Detail: "Failed." + RenewalJobDetail(shown, 2) + " Open the run."}
		legacy := Alert{TenantID: jobTenantA, RenewalJobID: row, RenewalAttempt: 2,
			Detail: fmt.Sprintf("Failed. Failed host job %d, attempt 2. Open the run.", row)}
		for name, a := range map[string]Alert{"reference": fresh, "raw": legacy} {
			gotJob, gotDetail := a.RenewalJobShown(jobTenantA)
			if gotJob != want || !strings.Contains(gotDetail, fmt.Sprintf("Failed host job %d, attempt 2.", want)) ||
				strings.Contains(gotDetail, fmt.Sprintf("job %d,", row)) {
				t.Fatalf("%s row %d: shown %d / %q, want %d", name, row, gotJob, gotDetail, want)
			}
			if d := a.ForTenant(jobTenantA); d.RenewalJobID != want || d.Detail != gotDetail {
				t.Fatalf("%s row %d: delivered %d / %q", name, row, d.RenewalJobID, d.Detail)
			}
		}
		if strings.Contains(fresh.Detail, fmt.Sprintf("job %d,", row)) {
			t.Fatalf("a new alert names the raw row %d: %q", row, fresh.Detail)
		}
		// Two-tenant distance: the other tenant's number for the same row differs.
		_, otherShown, _ := RenewalJobRef(jobTenantB, row)
		if otherShown == shown {
			t.Fatalf("row %d: both tenants see %d", row, shown)
		}
	}
	// A reference that is not one this deployment made shows nothing, and no
	// alert without a job is touched.
	if shown, detail := (Alert{RenewalJobID: 1 << 60, Detail: "x"}).RenewalJobShown(jobTenantA); shown != 0 || detail != "x" {
		t.Fatalf("foreign value shown %d / %q", shown, detail)
	}
	if got := (Alert{Detail: "x"}).ForTenant(jobTenantA); got.Detail != "x" || got.RenewalJobID != 0 {
		t.Fatal("alert without a job changed")
	}
	if _, _, ok := RenewalJobRef(jobTenantA, 1<<52); ok {
		t.Fatal("unreferenceable row accepted")
	}
}
