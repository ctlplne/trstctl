// SPDX-License-Identifier: LicenseRef-trstctl-EE

package billing

import "testing"

// C0208: a budget-limited issuance sweep resumes where the previous one
// stopped instead of always starting at the first customer.
func TestC0208SweepStartRotates(t *testing.T) {
	if got := rotateStart(0, 7); got != nil {
		t.Fatalf("empty = %v", got)
	}
	got := rotateStart(4, 6)
	want := []int{2, 3, 0, 1}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("rotateStart(4,6) = %v, want %v", got, want)
		}
	}
}
