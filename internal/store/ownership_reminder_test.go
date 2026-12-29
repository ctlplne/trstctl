// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// Somebody is asked to confirm an owner record two weeks before the confirmation ends, when it
// ends, and every week after that while certificates of the owner are in service.
func TestOwnershipReminderIsDueBeforeAtAndAfterTheEnd(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	cadence := 90 * day
	ago := func(d time.Duration) *time.Time {
		at := now.Add(-d)
		return &at
	}
	records := []struct {
		name             string
		confirmed, asked *time.Time
		askedForThis     bool
		status           string
		due              bool
	}{
		{name: "nobody was asked yet", status: "issued", due: true},
		{name: "asked and nothing in service", asked: ago(8 * day), status: "issued"},
		{name: "asked yesterday", asked: ago(day), status: "deployed"},
		{name: "asked last week", asked: ago(8 * day), status: "deployed", due: true},
		{name: "twenty days left", confirmed: ago(70 * day), status: "deployed"},
		{name: "thirteen days left", confirmed: ago(77 * day), status: "deployed", due: true},
		{name: "thirteen days left and asked", confirmed: ago(77 * day), asked: ago(12 * time.Hour), askedForThis: true, status: "deployed"},
		{name: "ended and last asked before", confirmed: ago(91 * day), asked: ago(14 * day), askedForThis: true, status: "deployed", due: true},
		{name: "ended and just asked", confirmed: ago(91 * day), asked: ago(12 * time.Hour), askedForThis: true, status: "deployed"},
		{name: "ended long ago", confirmed: ago(120 * day), asked: ago(8 * day), askedForThis: true, status: "renewal_failed", due: true},
		{name: "only retired certificates", confirmed: ago(120 * day), status: "retired"},
	}
	var want []string
	owners := map[string]string{}
	for _, r := range records {
		owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: r.name})
		if err != nil {
			t.Fatal(err)
		}
		owners[owner.ID] = r.name
		identity, err := s.CreateIdentity(ctx, store.Identity{TenantID: tenantA, OwnerID: owner.ID, Kind: store.KindX509Certificate, Name: r.name})
		if err != nil {
			t.Fatal(err)
		}
		var askedFor *time.Time
		if r.askedForThis {
			askedFor = r.confirmed
		}
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE owners SET application_id = 'APP-1', environment = 'production', ownership_verified_at = $3,
				ownership_verified_by = CASE WHEN $3::timestamptz IS NULL THEN NULL ELSE 'mira' END,
				ownership_model_digest = CASE WHEN $3::timestamptz IS NULL THEN NULL ELSE 'digest' END,
				ownership_reattestation_requested_at = $4, ownership_reattestation_requested_for = $5
				WHERE tenant_id = $1 AND id = $2`, tenantA, owner.ID, r.confirmed, r.asked, askedFor); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE identities SET status = $3 WHERE tenant_id = $1 AND id = $2`, tenantA, identity.ID, r.status)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		claimed := false
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			var err error
			_, claimed, err = s.ClaimOwnershipReattestationCandidateTx(ctx, tx, tenantA, owner.ID, now, cadence)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if claimed != r.due {
			t.Errorf("%s: a reminder is due = %t, want %t", r.name, claimed, r.due)
		}
		if r.due {
			want = append(want, r.name)
		}
	}
	due, err := s.ListOwnershipReattestationCandidates(ctx, tenantA, now, cadence, 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, owner := range due {
		got = append(got, owners[owner.ID])
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("records with a reminder due = %q, want %q", got, want)
	}
	tenants, err := s.TenantsWithOwnershipReattestationCandidates(ctx, now, cadence)
	if err != nil || !slices.Equal(tenants, []string{tenantA}) {
		t.Errorf("tenants with a reminder due = %v, %v", tenants, err)
	}
}
