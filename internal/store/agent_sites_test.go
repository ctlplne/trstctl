// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A host agent serves the sites whose destination names it. A retired or revoked site is not served,
// and the count that Home shows is exactly what the list of that agent holds.
func TestAgentServedSitesMatchTheListOfItsSites(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	const agentID, otherID = "0b0b0b0b-0000-4000-8000-0000000000a1", "0b0b0b0b-0000-4000-8000-0000000000a2"
	const targetID, otherTarget = "0b0b0b0b-0000-4000-8000-0000000000c1", "0b0b0b0b-0000-4000-8000-0000000000c2"
	soon, later := time.Now().UTC().Add(48*time.Hour).Truncate(time.Microsecond), time.Now().UTC().Add(120*time.Hour).Truncate(time.Microsecond)
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO owners (id, tenant_id, kind, name) VALUES (md5('owner')::uuid, $1, 'team', 'web team')`, tenantA); err != nil {
			return err
		}
		for id, name := range map[string]string{agentID: "web-2", otherID: "web-3"} {
			if _, err := tx.Exec(ctx, `INSERT INTO agents (id, tenant_id, name, status) VALUES ($1, $2, $3, 'active')`, id, tenantA, name); err != nil {
				return err
			}
		}
		for target, agent := range map[string]string{targetID: agentID, otherTarget: otherID} {
			if _, err := tx.Exec(ctx, `INSERT INTO deployment_targets (id, tenant_id, name, type, revision_id, config)
				VALUES ($1, $2, $4, 'nginx', 'r1', jsonb_build_object('required_agent_id', $3::text))`, target, tenantA, agent, "dest-"+agent); err != nil {
				return err
			}
		}
		for i, site := range []struct {
			status, target string
			ends           time.Time
		}{{"deployed", targetID, later}, {"deployed", targetID, soon}, {"retired", targetID, soon.Add(-time.Hour)}, {"revoked", targetID, soon.Add(-time.Hour)}, {"deployed", otherTarget, soon}} {
			if _, err := tx.Exec(ctx, `INSERT INTO identities (id, tenant_id, kind, name, owner_id, status, not_after, attributes)
				VALUES (md5('site-'||$1::int)::uuid, $2, 'x509_certificate', 'site-'||$1::int||'.example.test', md5('owner')::uuid, $3, $4,
				        jsonb_build_object('deployment_target_id', $5::text))`, i, tenantA, site.status, site.ends, site.target); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	served, err := st.AgentServedSites(ctx, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	got := served[agentID]
	if got.Count != 2 || got.FirstEnds == nil || !got.FirstEnds.Equal(soon) {
		t.Fatalf("web-2 serves %+v, want 2 sites and the first ending at %s", got, soon)
	}
	// What an offboarding would leave unrenewed is named, the first to end first.
	if len(got.Names) != 2 || got.Names[0] != "site-1.example.test" || got.Names[1] != "site-0.example.test" {
		t.Fatalf("web-2 names %v", got.Names)
	}
	if served[otherID].Count != 1 {
		t.Fatalf("web-3 serves %+v, want 1 site", served[otherID])
	}
	listed, err := st.ListIdentitiesPageForAgent(ctx, tenantA, "web-2", store.ZeroUUID, 50)
	if err != nil || len(listed) != got.Count {
		t.Fatalf("the list of web-2 holds %d sites (%v), the count says %d", len(listed), err, got.Count)
	}
}
