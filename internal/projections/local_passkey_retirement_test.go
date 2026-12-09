// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
)

// The command writer can project a rehire while the catch-up worker still has
// the departure in its queue. Each decision has a different lifetime: keep
// the newer membership and retire keys registered through the departure.
func TestPasskeyRetirementProjectsAcrossAlreadyAppliedRehire(t *testing.T) {
	s := newStore(t)
	log := openLog(t)
	ctx := t.Context()
	p := projections.New(s)
	subject := "returning-" + uuid.NewString()
	appendEvent := func(kind string, v any) events.Event {
		t.Helper()
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		event, err := log.Append(ctx, events.Event{TenantID: tenantA, Type: kind, Data: data})
		if err != nil {
			t.Fatal(err)
		}
		return event
	}
	tenant, err := log.Append(ctx, events.Event{TenantID: tenantA, Type: "tenant.registered", Data: tenantRegistered("Returning member")})
	if err != nil {
		t.Fatal(err)
	}
	member := projections.TenantMemberUpserted{Subject: subject, Source: "local", Roles: []string{"admin"}}
	joined := appendEvent(projections.EventTenantMemberUpserted, member)
	departed := appendEvent(projections.EventTenantMemberOffboarded, projections.TenantMemberOffboarded{Subject: subject, OffboardedBy: "operator", Reason: "departure"})
	rehired := appendEvent(projections.EventTenantMemberUpserted, member)
	for _, event := range []events.Event{tenant, joined, rehired, departed} {
		if err := p.Apply(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	current, err := s.GetTenantMember(ctx, tenantA, subject)
	if err != nil || current.Status != "active" || !slices.Contains(current.Roles, "admin") {
		t.Fatalf("rehire status=%s roles=%v err=%v", current.Status, current.Roles, err)
	}
	var retiredThrough uint64
	err = s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT revoked_through FROM local_passkey_revocations WHERE tenant_id=$1 AND subject_ref=$2`, tenantA, privacy.SubjectRef(tenantA, subject)).Scan(&retiredThrough)
	})
	if err != nil || retiredThrough != departed.Sequence {
		t.Fatalf("retirement through=%d want departure=%d err=%v", retiredThrough, departed.Sequence, err)
	}
}
