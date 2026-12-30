// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A source edit can keep the same bind reference but change which directory
// receives it. A queued forest page must still have the original destination.
func TestForestPageRequiresTheLiveDiscoverySource(t *testing.T) {
	w := scheduledWorld(t)
	w.s.Outbox = orchestrator.NewOutbox(w.st)
	queue := func(name string) Forest {
		t.Helper()
		f := w.forest(name, name+".example", configA)
		if _, err := w.s.Read(as(w.ctx, "operator"), w.tenant, f.ID, uuid.NewString()); err != nil {
			t.Fatal(err)
		}
		return f
	}
	change := func(f Forest, field, value string) {
		t.Helper()
		if field == "delete" {
			w.exec(`UPDATE discovery_sources SET deleted_at=now() WHERE tenant_id=$1 AND id=$2`, w.tenant, f.SourceID)
			return
		}
		w.exec(`UPDATE discovery_sources SET config=jsonb_set(config,ARRAY[$3::text],to_jsonb($4::text)) WHERE tenant_id=$1 AND id=$2`, w.tenant, f.SourceID, field, value)
	}
	for _, tc := range []struct{ name, field, value string }{
		{"removed", "delete", ""},
		{"reassigned", "relay_agent_id", uuid.NewString()},
		{"directory", "url", "ldaps://another.example:636"},
		{"account", "bind_dn", "CN=other,DC=example"},
		{"context", "configuration_dn", "CN=Configuration,DC=other"},
		{"changed", "password_ref", "secret://adcs/replacement"},
		{"trust", "tls_ca_ref", "secret://adcs/new-root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := w.t
			w.t = t
			defer func() { w.t = parent }()
			active := queue("active" + tc.name)
			waiting := queue("waiting" + tc.name)
			w.clock = w.clock.Add(time.Minute)
			job := w.claim(active, 1)[0]
			w.checkLease(active, job, true)
			change(active, tc.field, tc.value)
			change(waiting, tc.field, tc.value)
			if tc.field == "delete" {
				if _, _, err := w.st.DiscoverySourceReferenceAuthority(w.ctx, w.tenant, active.SourceID); !store.IsNotFound(err) {
					t.Errorf("deleted source could still grant reference access: %v", err)
				}
			}
			w.checkLease(active, job, false)
			w.checkCredential(active, job, false)
			w.claim(waiting, 0)
		})
	}
}
