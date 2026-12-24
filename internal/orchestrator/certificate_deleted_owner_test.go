// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A certificate that an external CA returns after its owner was deleted is recorded without an
// owner. It does not stop the projection of the tenant, and a rebuild reads it the same way.
func TestCertificateOfADeletedOwnerIsRecordedWithoutOwner(t *testing.T) {
	s, log, proj := recordingSpine(t)
	ctx := t.Context()
	o := orchestrator.NewOrchestrator(log, s, nil)
	owner, err := o.CreateOwnerRecord(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: "team named in the request"})
	if err != nil {
		t.Fatal(err)
	}
	if err := proj.ProjectCatchUp(ctx, log); err != nil {
		t.Fatal(err)
	}
	if err := o.DeleteOwner(ctx, tenantA, owner.ID); err != nil {
		t.Fatalf("delete owner: %v", err)
	}
	issued, _ := recordingCertificates(t)
	issued.OwnerID = &owner.ID
	if _, err := o.RecordCertificate(ctx, tenantA, issued); err != nil {
		t.Fatalf("record: %v", err)
	}
	next, _ := recordingCertificates(t)
	next.IssuanceIdempotencyKey = "issue:transition:unrelated"
	if _, err := o.RecordCertificate(ctx, tenantA, next); err != nil {
		t.Fatalf("the next certificate of the tenant: %v", err)
	}
	if err := proj.ProjectCatchUp(ctx, log); err != nil {
		t.Fatalf("catch-up: %v", err)
	}
	if quarantined, err := s.ProjectionTenantQuarantined(ctx, tenantA); err != nil || quarantined {
		t.Fatalf("tenant quarantined: %v (%v)", quarantined, err)
	}
	got, err := s.GetCertificateByFingerprint(ctx, tenantA, issued.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if got.OwnerID != nil {
		t.Fatalf("owner %v, want none", *got.OwnerID)
	}
	if err := proj.Rebuild(ctx, log); err != nil {
		t.Fatalf("rebuild: %v", err)
	}
}
