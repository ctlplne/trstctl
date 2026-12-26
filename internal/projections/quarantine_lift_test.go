// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenancy"
)

// stoppedFixture has two organizations. The first one has an owner record of a version
// that this program does not know, between two that it does.
func stoppedFixture(t *testing.T) (*store.Store, *events.Log, *projections.Projector, uint64) {
	t.Helper()
	s, log := newStore(t), openLog(t)
	mustAppend(t, log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenantA, Data: tenantRegistered("First")})
	mustAppend(t, log, events.Event{Type: projections.EventTenantRegistered, TenantID: tenantB, Data: tenantRegistered("Second")})
	mustAppend(t, log, events.Event{Type: projections.EventOwnerCreated, TenantID: tenantA, Data: ownerCreated(uuid.NewString(), "before")})
	newer, err := log.Append(t.Context(), events.Event{Type: projections.EventOwnerCreated, TenantID: tenantA,
		SchemaVersion: 999, Data: ownerCreated(uuid.NewString(), "newer")})
	if err != nil {
		t.Fatal(err)
	}
	mustAppend(t, log, events.Event{Type: projections.EventOwnerCreated, TenantID: tenantA, Data: ownerCreated(uuid.NewString(), "after")})
	mustAppend(t, log, events.Event{Type: projections.EventOwnerCreated, TenantID: tenantB, Data: ownerCreated(uuid.NewString(), "other")})
	p := projections.New(s)
	if err := p.ProjectCatchUp(t.Context(), log); err != nil {
		t.Fatal(err)
	}
	wantStopped(t, s, newer.Sequence)
	if got := ownerCount(t, s, tenantA); got != 1 {
		t.Fatalf("owners of the stopped organization = %d, want the one before the record", got)
	}
	return s, log, p, newer.Sequence
}

func wantStopped(t *testing.T, s *store.Store, record uint64) {
	t.Helper()
	err := s.RequireLiveTenantService(t.Context(), tenantA)
	var stopped *tenancy.Stopped
	if !errors.As(err, &stopped) || !errors.Is(err, tenancy.ErrServiceUnavailable) || stopped.Record != record ||
		!strings.Contains(stopped.Error(), "Start the newer version again") {
		t.Fatalf("stopped refusal = %v", err)
	}
	if err := s.RequireLiveTenantService(t.Context(), tenantB); err != nil {
		t.Fatalf("the other organization: %v", err)
	}
}

func wantServed(t *testing.T, s *store.Store) {
	t.Helper()
	if err := s.RequireLiveTenantService(t.Context(), tenantA); err != nil {
		t.Fatalf("still stopped: %v", err)
	}
	if first, other := ownerCount(t, s, tenantA), ownerCount(t, s, tenantB); first != 3 || other != 1 {
		t.Fatalf("owners = %d and %d, want 3 and 1", first, other)
	}
}

func TestStartThatReadsTheRecordEndsTheQuarantine(t *testing.T) {
	s, log, p, record := stoppedFixture(t)
	reviews, err := p.LiftReadableQuarantines(t.Context(), log)
	if err != nil || len(reviews) != 1 || reviews[0].Lifted || reviews[0].Cause == nil {
		t.Fatalf("a program that does not know the version: %+v err=%v", reviews, err)
	}
	wantStopped(t, s, record)

	forget := projections.LearnSchemaVersion(projections.EventOwnerCreated, 999)
	defer forget()
	reviews, err = p.LiftReadableQuarantines(t.Context(), log)
	if err != nil || len(reviews) != 1 || !reviews[0].Lifted || reviews[0].Applied != 2 || reviews[0].TenantID != tenantA {
		t.Fatalf("reviews = %+v err=%v", reviews, err)
	}
	wantServed(t, s)
	if reviews, err = p.LiftReadableQuarantines(t.Context(), log); err != nil || len(reviews) != 0 {
		t.Fatalf("a second start did something: %+v err=%v", reviews, err)
	}

	// After a step back, the older program marks an organization whose records the newer
	// one had already applied. They are applied again over what is there.
	if err := s.RecordProjectionTenantQuarantine(t.Context(), tenantA, record, projections.QuarantineUnknownSchema); err != nil {
		t.Fatal(err)
	}
	if reviews, err = p.LiftReadableQuarantines(t.Context(), log); err != nil || len(reviews) != 1 || !reviews[0].Lifted {
		t.Fatalf("reviews = %+v err=%v", reviews, err)
	}
	wantServed(t, s)
}

func TestRebuildJudgesEveryQuarantineAgain(t *testing.T) {
	s, log, p, record := stoppedFixture(t)
	if err := p.Rebuild(t.Context(), log); err != nil {
		t.Fatal(err)
	}
	wantStopped(t, s, record)

	forget := projections.LearnSchemaVersion(projections.EventOwnerCreated, 999)
	defer forget()
	if err := p.Rebuild(t.Context(), log); err != nil {
		t.Fatal(err)
	}
	wantServed(t, s)

	// A marker with another reason is judged the same way.
	if err := s.RecordProjectionTenantQuarantine(t.Context(), tenantA, record, "projection_rejected"); err != nil {
		t.Fatal(err)
	}
	if reviews, err := p.LiftReadableQuarantines(t.Context(), log); err != nil || len(reviews) != 0 {
		t.Fatalf("a start judged a marker of another reason: %+v err=%v", reviews, err)
	}
	if err := p.Rebuild(t.Context(), log); err != nil {
		t.Fatal(err)
	}
	wantServed(t, s)
}
