// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

// An export of a provider's operator finds the work sessions that name them, and an erasure takes
// them out of those sessions and out of the name that their events carry.
func TestErasureReachesAProviderOperatorsWorkSessions(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	const tenant, person = "00450000-0000-4000-8b01-000000000000", "omar@msp.example"
	seedTenant(t, s, tenant)
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		if err := s.ApplyProviderPermissionsSetTx(ctx, tx, store.ProviderPermissions{TenantID: tenant, Operations: map[string]string{},
			SetBy: "alice", SetAt: now, WorkRoles: []string{"operator"}}); err != nil {
			return err
		}
		if err := s.ApplyProviderWorkOpenedTx(ctx, tx, tenant, store.ProviderWork{ID: "w1", OperatorID: person, Operator: person,
			Role: "operator", Reason: "asked by " + person, OpenedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			return err
		}
		return s.ApplyProviderWorkEndedTx(ctx, tx, tenant, "w1", person+store.ProviderActorSuffix, now)
	}); err != nil {
		t.Fatal(err)
	}
	export, err := s.SelectPrivacySubjectExport(ctx, tenant, person)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, record := range export.ReadModels {
		found = found || record.Table == "tenant_provider_permissions"
	}
	if !found {
		t.Fatalf("the export does not show the work session: %+v", export.ReadModels)
	}
	erasure, err := s.SelectPrivacySubjectErasure(ctx, tenant, person)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error { return s.ApplyPrivacySubjectErasedTx(ctx, tx, erasure) }); err != nil {
		t.Fatal(err)
	}
	own, _, err := s.ProviderPermissionsFor(ctx, tenant)
	if err != nil || len(own.Work) != 1 {
		t.Fatalf("work = %+v %v", own.Work, err)
	}
	work := own.Work[0]
	placeholder := privacy.Placeholder(privacy.SubjectRef(tenant, person))
	if work.Operator != placeholder || work.OperatorID != placeholder || work.EndedBy != placeholder+store.ProviderActorSuffix ||
		strings.Contains(work.Reason, person) {
		t.Fatalf("the erased operator is still named: %+v", work)
	}
	actor, changed := events.PseudonymizeActorForSubject(&events.Actor{Subject: person + store.ProviderActorSuffix}, tenant, person)
	if !changed || strings.Contains(actor.Subject, person) || !strings.HasSuffix(actor.Subject, store.ProviderActorSuffix) {
		t.Fatalf("the events still name the operator: %+v", actor)
	}
}
