// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	guuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/store"
)

func TestCBOMTLSOwnerRequiresAnUnambiguousCurrentReview(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	seedAgentJobTenant(t, ctx, s, tenantA)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.UpsertTenant(ctx, store.Tenant{TenantID: tenantB, Name: "another tenant"}))
	const address = "service.example.test:443"
	const untouched = "other.example.test:443"
	check := func(tenant, want string) {
		t.Helper()
		got, err := s.CBOMTLSOwners(ctx, tenant, []string{address, untouched})
		must(err)
		if got[address] != want || got[untouched] != "" {
			t.Fatalf("owner lookup %+v want %q", got, want)
		}
	}
	add := func(label string) store.DeploymentTarget {
		t.Helper()
		id, owner := guuid.NewString(), guuid.NewString()
		must(s.UpsertOwner(ctx, store.Owner{TenantID: tenantA, ID: owner, Kind: "service", Name: label}))
		review := store.ApplicationBackendReview{ReviewID: guuid.NewString(), ReviewedAt: time.Now().UTC()}
		var first store.DeploymentTarget
		for i, addr := range []string{address, id + ".test:443"} {
			target := store.DeploymentTarget{TenantID: tenantA, ID: guuid.NewString(), Name: fmt.Sprintf("%s-%d", label, i), Type: "file", Config: json.RawMessage(fmt.Sprintf(`{"verify_address":%q}`, addr))}
			must(s.UpsertDeploymentTarget(ctx, target))
			saved, err := s.GetDeploymentTarget(ctx, tenantA, target.ID)
			must(err)
			if i == 0 {
				first = target
			}
			review.Backends = append(review.Backends, store.BackendRevision{TargetID: saved.ID, Revision: saved.RevisionID})
		}
		must(s.UpsertIdentity(ctx, store.Identity{ID: id, TenantID: tenantA, Kind: store.KindX509Certificate, OwnerID: owner, Name: id, Status: "deployed", Attributes: json.RawMessage(fmt.Sprintf(`{"deployment_target_id":%q}`, first.ID))}))
		must(s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			if err := s.CheckBackendReviewTx(ctx, tx, tenantA, id, "", review.Backends); err != nil {
				return err
			}
			return s.ApplyApplicationBackendReviewTx(ctx, tx, tenantA, id, review, 1)
		}))
		return first
	}
	orders := add("orders")
	check(tenantA, "orders")
	check(tenantB, "")
	billing := add("billing")
	check(tenantA, "")
	for i, target := range []store.DeploymentTarget{billing, orders} {
		// A changed revision must be reviewed again even if the address is unchanged.
		target.Config = json.RawMessage(`{"verify_address":"service.example.test:443","verify_server_name":"different.example.test"}`)
		must(s.UpsertDeploymentTarget(ctx, target))
		if i == 0 {
			check(tenantA, "orders")
		} else {
			check(tenantA, "")
		}
	}
}
