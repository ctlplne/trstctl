// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"encoding/json"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// An identity that a move replaced names its successor once the successor serves the site.
func TestReplacingIdentitiesNamesTheSuccessorThatServes(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	const tenant = "33000000-0000-4000-8000-000000000001"
	owner := store.Owner{ID: "33000000-0000-4000-8000-000000000002", TenantID: tenant, Kind: store.OwnerTeam, Name: "web"}
	if err := st.UpsertOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	create := func(name, status, replaces string) store.Identity {
		t.Helper()
		attributes := json.RawMessage(`{}`)
		if replaces != "" {
			attributes = json.RawMessage(`{"endpoint_replaces_identity_id":"` + replaces + `"}`)
		}
		identity, err := st.CreateIdentity(ctx, store.Identity{TenantID: tenant, OwnerID: owner.ID, Kind: "x509_certificate", Name: name, Status: status, Attributes: attributes})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE identities SET status = $3 WHERE tenant_id = $1 AND id = $2`, tenant, identity.ID, status)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return identity
	}
	old := create("old.example.test", "deployed", "")
	other := create("other.example.test", "deployed", "")
	successor := create("new.example.test", "deployed", old.ID)
	create("pending.example.test", "requested", other.ID)
	got, err := st.ReplacingIdentities(ctx, tenant, []string{old.ID, other.ID, successor.ID})
	if err != nil || len(got) != 1 || got[old.ID] != successor.ID {
		t.Fatalf("replaced by: %v, %v", got, err)
	}
}
