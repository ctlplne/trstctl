// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Erasing a person takes their name out of the history of the secrets they wrote, live and
// deleted, and clears the reason of the roles they declined, in that tenant only. The preview
// counts these rows, and the erasure leaves what another person wrote or said as it was.
func TestErasureClearsSecretWritersAndDeclineReasons(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const person, other = "erin.history@example.test", "ci-runner-9"
	now := time.Now().UTC().Truncate(time.Microsecond)
	ownerID := map[string]string{}
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenant, Name: "History"}); err != nil {
			t.Fatal(err)
		}
		owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenant, Kind: store.OwnerUser, Name: "history owner", Email: person})
		if err != nil {
			t.Fatal(err)
		}
		ownerID[tenant] = owner.ID
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO secret_store (tenant_id, name, sealed, version) VALUES ($1, 'app/live', '\x01', 2)`, tenant); err != nil {
				return err
			}
			for version, writer := range []string{person, other} {
				if _, err := tx.Exec(ctx, `INSERT INTO secret_store_versions (tenant_id, name, version, sealed, written_at, written_by, written_via)
					VALUES ($1, 'app/live', $2, '\x01', $3, $4, 'person')`, tenant, version+1, now, writer); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, `INSERT INTO secret_store_tombstones (tenant_id, name, version, created_at, deleted_at, deleted_event_id)
				VALUES ($1, 'app/deleted', 1, $2, $2, gen_random_uuid())`, tenant, now); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO secret_store_tombstone_versions (tenant_id, name, version, sealed, written_at, written_by, written_via)
				VALUES ($1, 'app/deleted', 1, '\x01', $2, $3, 'person')`, tenant, now, person); err != nil {
				return err
			}
			if err := s.ApplyOwnerRoleAskedTx(ctx, tx, tenant, owner.ID, "owner", privacy.SubjectRef(tenant, person), "", now, false, 1); err != nil {
				return err
			}
			if err := s.ApplyOwnerRoleAskedTx(ctx, tx, tenant, owner.ID, "backup", privacy.SubjectRef(tenant, other), "", now, false, 2); err != nil {
				return err
			}
			if err := s.ApplyOwnerRoleAnsweredTx(ctx, tx, tenant, owner.ID, "owner", privacy.SubjectRef(tenant, person), "declined", "I left the team in March", now, 3); err != nil {
				return err
			}
			return s.ApplyOwnerRoleAnsweredTx(ctx, tx, tenant, owner.ID, "backup", privacy.SubjectRef(tenant, other), "declined", "not mine", now, 4)
		}); err != nil {
			t.Fatal(err)
		}
	}
	erasure, err := s.SelectPrivacySubjectErasure(ctx, tenantA, person)
	if err != nil {
		t.Fatal(err)
	}
	if erasure.Counts["person_columns"] != 3 {
		t.Fatalf("the preview counts %v, want one live version, one deleted version and one reason under person_columns", erasure.Counts)
	}
	var recorded projections.PrivacySubjectErased
	recorded.SetCounts(erasure.Counts)
	if err := store.ValidatePrivacyErasureCountsV3(recorded.Counts); err != nil || recorded.AllCounts()["person_columns"] != 3 {
		t.Fatalf("the event does not take the counts of the preview: %v, %v", recorded.AllCounts(), err)
	}
	erasure.RequestedByRef = privacy.SubjectRef(tenantA, "privacy-operator")
	erasure.Reason = "history erasure"
	for range 2 { // a replay of the same event changes nothing more
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return s.ApplyPrivacySubjectErasedTx(ctx, tx, erasure) }); err != nil {
			t.Fatal(err)
		}
	}
	placeholder := privacy.Placeholder(privacy.SubjectRef(tenantA, person))
	writers := func(tenant, table string) []string {
		t.Helper()
		var out []string
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT written_by FROM `+table+` WHERE tenant_id = $1 ORDER BY name, version`, tenant)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var w string
				if err := rows.Scan(&w); err != nil {
					return err
				}
				out = append(out, w)
			}
			return rows.Err()
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	reasons := func(tenant string) map[string]string {
		t.Helper()
		answers := map[string]string{}
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			list, err := s.ListOwnerRoleAnswersTx(ctx, tx, tenant, ownerID[tenant])
			for _, a := range list {
				answers[a.Role] = a.Reason
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return answers
	}
	if got := writers(tenantA, "secret_store_versions"); len(got) != 2 || got[0] != placeholder || got[1] != other {
		t.Errorf("writers of the live secret after the erasure = %q, want %q then %q", got, placeholder, other)
	}
	if got := writers(tenantA, "secret_store_tombstone_versions"); len(got) != 1 || got[0] != placeholder {
		t.Errorf("writers of the deleted secret after the erasure = %q, want %q", got, placeholder)
	}
	if got := reasons(tenantA); got["owner"] != "" || got["backup"] != "not mine" {
		t.Errorf("reasons after the erasure = %q, want the erased person's cleared and the other kept", got)
	}
	if got := writers(tenantB, "secret_store_versions"); got[0] != person {
		t.Errorf("an erasure in another tenant changed this tenant's history: %q", got)
	}
	if got := reasons(tenantB); got["owner"] != "I left the team in March" {
		t.Errorf("an erasure in another tenant changed this tenant's reasons: %q", got)
	}
}

// The reminder sweep reads owner records page by page after the last one it saw, and leaves out
// a request that nobody can answer: a person who is not named any more or has no address.
func TestOwnersWithUnansweredRolesContinueAfterTheLastRecordAndSkipUnaskablePeople(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Reminders"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	asked := now.Add(-10 * 24 * time.Hour)
	// The first owner records, by ID, hold a request for a person who has left. Those after them
	// hold requests for active people with an address.
	var gone, reachable []string
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := s.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{TenantID: tenantA, Subject: "left-person", Email: "left@example.test", Source: "test", CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		if err := s.ApplyTenantMemberOffboardedTx(ctx, tx, store.TenantMember{TenantID: tenantA, Subject: "left-person", OffboardedBy: "test", UpdatedAt: now}); err != nil {
			return err
		}
		return s.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{TenantID: tenantA, Subject: "asked-person", Email: "asked@example.test", Source: "test", CreatedAt: now, UpdatedAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		email, person := "asked@example.test", "asked-person"
		if i < 3 {
			email, person = "left@example.test", "left-person"
		}
		owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerUser, Name: "reminder owner " + string(rune('a'+i)), Email: email})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return s.ApplyOwnerRoleAskedTx(ctx, tx, tenantA, owner.ID, "owner", privacy.SubjectRef(tenantA, person), "", asked, false, uint64(i+1)) // #nosec G115 -- a loop index from 0 to 4 (CWE-190)
		}); err != nil {
			t.Fatal(err)
		}
		if i < 3 {
			gone = append(gone, owner.ID)
		} else {
			reachable = append(reachable, owner.ID)
		}
	}
	var seen []string
	for after := "00000000-0000-0000-0000-000000000000"; ; {
		var page []string
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			var err error
			page, err = s.OwnersWithUnansweredRolesTx(ctx, tx, tenantA, now.Add(-3*24*time.Hour), after, 1)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		seen = append(seen, page...)
		after = page[len(page)-1]
	}
	if len(seen) != len(reachable) {
		t.Fatalf("the sweep reached %v, want exactly the owner records %v whose person can be asked (not %v)", seen, reachable, gone)
	}
	for _, id := range reachable {
		found := false
		for _, s := range seen {
			found = found || s == id
		}
		if !found {
			t.Errorf("owner record %s was not reached", id)
		}
	}
}

// Every statement of the registry runs against the real schema: the tables, columns and types
// exist, no trigger refuses it, and the app role may write it.
func TestPrivacyPersonColumnRegistryRunsAgainstTheSchema(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Registry"}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return s.CheckPrivacyPersonColumnsTx(ctx, tx, tenantA) }); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, kind := range store.PrivacyPersonColumns() {
		kinds[kind]++
	}
	t.Logf("registry: %v, reviewed: %d", kinds, len(store.PrivacyReviewedColumns()))
	for key, reason := range store.PrivacyReviewedColumns() {
		if reason == "" || store.PrivacyPersonColumns()[key] != "" {
			t.Errorf("%s is reviewed without a reason, or is also in the registry", key)
		}
	}
}

// The erasure takes the person out of a person column, a text column and a table that a rebuild
// does not refill, in their tenant only, once, and leaves a person whose name is part of theirs.
func TestErasureReachesPersonAndTextColumnsOfAnyTable(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const person, longer = "alice", "alicewood"
	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenant, Name: "Columns"}); err != nil {
			t.Fatal(err)
		}
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			for slug, by := range map[string]string{"mine": person, "theirs": longer} {
				if _, err := tx.Exec(ctx, `INSERT INTO secret_projects (tenant_id, slug, created_by, created_at, event_sequence) VALUES ($1, $2, $3, $4, 1)`, tenant, slug, by, now); err != nil {
					return err
				}
			}
			for subject, reason := range map[string]string{person: longer + " asked and " + person + " agreed", longer: "needed " + longer + "'s help"} {
				if _, err := tx.Exec(ctx, `INSERT INTO secret_project_members (tenant_id, project, subject, role, granted_by, grant_reason, granted_at, event_sequence)
					VALUES ($1, 'mine', $2, 'viewer', $3, $4, $5, 1)`, tenant, subject, longer, reason, now); err != nil {
					return err
				}
			}
			_, err := tx.Exec(ctx, `INSERT INTO misuse_policies (tenant_id, normal_days, burst_floor, burst_factor, burst_lookback_days, hourly_alert_cap, set_by, updated_at, event_sequence)
				VALUES ($1, 1, 1, 2, 1, 1, $2, $3, 0)`, tenant, person, now)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	export, err := s.SelectPrivacySubjectExport(ctx, tenantA, person)
	if err != nil {
		t.Fatal(err)
	}
	mentions := map[string]int{}
	for _, m := range export.Mentions {
		mentions[m.Table] = m.Rows
	}
	if mentions["secret_projects"] != 1 || mentions["secret_project_members"] != 1 || mentions["misuse_policies"] != 1 || len(mentions) != 3 {
		t.Fatalf("the export names %v, want one row in each of the three tables and no other", mentions)
	}
	erasure, err := s.SelectPrivacySubjectErasure(ctx, tenantA, person)
	if err != nil {
		t.Fatal(err)
	}
	if erasure.Counts["person_columns"] != 3 {
		t.Fatalf("the preview counts %v, want 3 under person_columns", erasure.Counts)
	}
	placeholder := privacy.Placeholder(privacy.SubjectRef(tenantA, person))
	state := func(tenant string) []string {
		t.Helper()
		var out []string
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			for _, q := range []string{
				`SELECT created_by FROM secret_projects WHERE tenant_id = $1 ORDER BY slug`,
				`SELECT subject || '|' || grant_reason FROM secret_project_members WHERE tenant_id = $1 ORDER BY subject`,
				`SELECT set_by FROM misuse_policies WHERE tenant_id = $1`,
			} {
				rows, err := tx.Query(ctx, q, tenant)
				if err != nil {
					return err
				}
				for rows.Next() {
					var v string
					if err := rows.Scan(&v); err != nil {
						rows.Close()
						return err
					}
					out = append(out, v)
				}
				rows.Close()
				if err := rows.Err(); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		slices.Sort(out)
		return out
	}
	// A rebuild skips the tables that it refills, and still cleans the others.
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyPrivacySubjectErasedTx(store.WithRebuild(ctx), tx, erasure)
	}); err != nil {
		t.Fatal(err)
	}
	asked := longer + " asked and "
	if got, want := state(tenantA), sortedValues(longer, person, longer+"|needed "+longer+"'s help", person+"|"+asked+person+" agreed", placeholder); !slices.Equal(got, want) {
		t.Fatalf("after a replay in a rebuild: %q, want %q", got, want)
	}
	for range 2 { // the live erasure, and a second run that changes nothing more
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error { return s.ApplyPrivacySubjectErasedTx(ctx, tx, erasure) }); err != nil {
			t.Fatal(err)
		}
		if got, want := state(tenantA), sortedValues(longer, placeholder, longer+"|needed "+longer+"'s help", placeholder+"|"+asked+placeholder+" agreed", placeholder); !slices.Equal(got, want) {
			t.Fatalf("after the erasure: %q, want %q", got, want)
		}
	}
	if other := state(tenantB); !slices.Equal(other, sortedValues(longer, person, longer+"|needed "+longer+"'s help", person+"|"+asked+person+" agreed", person)) {
		t.Fatalf("an erasure in another tenant changed this tenant: %q", other)
	}
}

func sortedValues(values ...string) []string {
	slices.Sort(values)
	return values
}
