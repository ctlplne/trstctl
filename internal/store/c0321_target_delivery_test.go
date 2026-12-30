// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	googleuuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/store"
)

// TestC0321TargetDeliveryProofForRebind proves a re-bind rollback is allowed
// only for a certificate a connector delivered to that exact target for that
// identity: another target, another identity, a failed deploy and an unknown
// fingerprint are all refused.
func TestC0321TargetDeliveryProofForRebind(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: "c0321 owner"})
	if err != nil {
		t.Fatal(err)
	}
	mkIdentity := func(name string) store.Identity {
		id, err := s.CreateIdentity(ctx, store.Identity{TenantID: tenantA, OwnerID: owner.ID, Kind: store.KindX509Certificate, Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	mine, other := mkIdentity("mine.example"), mkIdentity("other.example")
	targetID, otherTargetID := googleuuid.NewString(), googleuuid.NewString()
	for _, d := range []store.DeploymentTarget{
		{ID: targetID, TenantID: tenantA, Name: "listener-a", Type: "aws-acm", Config: []byte(`{"listener_arn":"arn:a"}`), Enabled: true, EnabledSet: true},
		{ID: otherTargetID, TenantID: tenantA, Name: "listener-b", Type: "aws-acm", Config: []byte(`{"listener_arn":"arn:b"}`), Enabled: true, EnabledSet: true},
	} {
		if err := s.UpsertDeploymentTarget(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	record := func(n int, identity string, target, status, fp, boundTarget string) {
		t.Helper()
		err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return s.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{
				ID: googleuuid.NewString(), TenantID: tenantA, IdentityID: &identity, Destination: "connector.deploy",
				Connector: "aws-acm", Target: target, Fingerprint: fp, Status: status, BoundTargetID: boundTarget, CommandQueuedAt: now,
				IdempotencyKey: "c0321-" + fp + status + target, CreatedAt: now.Add(time.Duration(n) * time.Second), UpdatedAt: now.Add(time.Duration(n) * time.Second),
			})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	record(1, mine.ID, "listener-a", "verified", "fp-delivered", "")
	record(2, mine.ID, "listener-a", "failed", "fp-failed", "")
	record(3, other.ID, "listener-a", "verified", "fp-other-identity", "")
	record(4, mine.ID, "listener-b", "verified", "fp-other-target", "")
	// Two destinations may use the same route. A newer receipt with a saved
	// destination ID cannot authorize a different destination by name.
	record(5, mine.ID, "listener-a", "verified", "fp-bound-other", otherTargetID)
	record(6, mine.ID, "listener-a", "verified", "fp-bound-here", targetID)
	// A matching identity, target and fingerprint from a different tenant
	// cannot authorize rollback, including for a receipt with a binding ID.
	for _, fp := range []string{"fp-delivered", "fp-bound-here"} {
		ok, err := s.TargetDeliveredFingerprint(ctx, tenantB, targetID, mine.ID, fp)
		if err != nil || ok {
			t.Fatalf("other tenant matched delivery %s: got %v err %v", fp, ok, err)
		}
	}
	for _, tc := range []struct {
		name, identity, target, fp string
		want                       bool
	}{
		{"delivered to this target", mine.ID, targetID, "fp-delivered", true},
		{"failed deploy", mine.ID, targetID, "fp-failed", false},
		{"another identity's delivery", mine.ID, targetID, "fp-other-identity", false},
		{"delivered to another target", mine.ID, targetID, "fp-other-target", false},
		{"delivery pinned to another target", mine.ID, targetID, "fp-bound-other", false},
		{"delivery pinned to this target", mine.ID, targetID, "fp-bound-here", true},
		{"never delivered", mine.ID, targetID, "fp-unknown", false},
	} {
		got, err := s.TargetDeliveredFingerprint(ctx, tenantA, tc.target, tc.identity, tc.fp)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %v err %v, want %v", tc.name, got, err, tc.want)
		}
	}
	// The application inventory uses the private target ID where retained.
	// Neither a matching display name nor an unbound legacy record proves
	// this installation to the currently bound destination.
	mine.Attributes = []byte(`{"deployment_target_id":"` + targetID + `"}`)
	if err := s.UpsertIdentity(ctx, mine); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		fp   string
		want bool
	}{
		{"fp-bound-here", true},
		{"fp-bound-other", false},
		{"fp-delivered", false},
		{"fp-other-identity", false},
		{"fp-failed", false},
		{"fp-other-target", false},
	} {
		installed, err := s.IdentityCertificatePreviouslyServed(ctx, tenantA, mine.ID, tc.fp)
		if err != nil || installed != tc.want {
			t.Errorf("%s: installation=%v error=%v want=%v", tc.fp, installed, err, tc.want)
		}
	}
}
