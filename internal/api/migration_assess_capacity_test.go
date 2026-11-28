// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

func TestMigrationAssessmentCapacityIsTenantScopedAndReleased(t *testing.T) {
	a := &API{}
	first, ok := a.acquireMigrationAssessment("tenant-a")
	if !ok {
		t.Fatal("first assessment did not enter")
	}
	second, ok := a.acquireMigrationAssessment("tenant-a")
	if !ok {
		t.Fatal("second assessment did not enter")
	}
	if _, ok := a.acquireMigrationAssessment("tenant-a"); ok {
		t.Fatal("third concurrent assessment entered")
	}
	other, ok := a.acquireMigrationAssessment("tenant-b")
	if !ok {
		t.Fatal("another tenant's assessment did not enter")
	}
	first()
	second()
	other()
	if len(a.migrationAssessActive) != 0 {
		t.Fatalf("assessment slots retained after release: %v", a.migrationAssessActive)
	}
	reused, ok := a.acquireMigrationAssessment("tenant-a")
	if !ok {
		t.Fatal("released assessment slot could not be reused")
	}
	reused()
}
