// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/store"
)

func TestGraphBindingRangesReadOneSnapshotAcrossHostReferences(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const owner = "21800000-0000-4000-8000-000000000011"
	const identity = "21800000-0000-4000-8000-000000000012"
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "host reference ranges"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertOwner(ctx, store.Owner{TenantID: tenantA, ID: owner, Kind: store.OwnerService, Name: "owner"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertIdentity(ctx, store.Identity{TenantID: tenantA, ID: identity, OwnerID: owner,
		Name: "range.example", Kind: store.KindX509Certificate, Status: "issued", Attributes: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	const prefix = "21800000-0000-4000-8001-"
	id := func(n int) string { return fmt.Sprintf("%s%012d", prefix, n) }
	var hostJob int64
	err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		payload := []byte(fmt.Sprintf(`{"identity_id":%q}`, identity))
		if err := tx.QueryRow(ctx, `INSERT INTO outbox(tenant_id,destination,payload,idempotency_key,required_agent_role)
			VALUES($1,'endpoint.renew',$2,'range-host','host') RETURNING id`, tenantA, payload).Scan(&hostJob); err != nil {
			return err
		}
		ref := store.AgentCSRRefText(tenantA, hostJob)
		if ref == "" {
			return errors.New("missing host job reference")
		}
		_, err := tx.Exec(ctx, `INSERT INTO certificates(id,tenant_id,subject,fingerprint,issuance_idempotency_key)
			SELECT ($2 || lpad(n::text,12,'0'))::uuid,$1,'range.example','ref-' || n,
				'agentcsr:v2:' || $3 || ':' || n || ':0123456789abcdef'
			FROM generate_series(1,1001) n`, tenantA, prefix, ref)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	insertLegacy := func(n int) error {
		return s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO certificates(id,tenant_id,subject,fingerprint,issuance_idempotency_key)
				VALUES ($1,$2,'range.example',$3,$4)`, id(n), tenantA, fmt.Sprintf("legacy-%d", n), fmt.Sprintf("agentcsr:%d:%d:0123456789abcdef", hostJob, n))
			return err
		})
	}
	if err := insertLegacy(1002); err != nil {
		t.Fatal(err)
	}
	count := 0
	err = s.WalkInventoryCertificateBindings(ctx, tenantA, func(cert, bound string) error {
		count++
		if cert != id(count) || bound != identity {
			return fmt.Errorf("binding %d = (%s,%s), want (%s,%s)", count, cert, bound, id(count), identity)
		}
		if count == 1 {
			// A concurrent issuance commits before the second reference range.
			return insertLegacy(1003)
		}
		return nil
	})
	if err != nil || count != 1002 {
		t.Fatalf("snapshot returned %d ordered bindings, want 1002: %v", count, err)
	}
	interrupted := errors.New("consumer finished")
	seen := 0
	err = s.WalkInventoryCertificateBindings(ctx, tenantA, func(cert, bound string) error {
		seen++
		if cert == id(1003) && bound == identity {
			return interrupted
		}
		return nil
	})
	if !errors.Is(err, interrupted) || seen != 1003 {
		t.Fatalf("next read saw %d bindings and returned %v, want 1003 and consumer error", seen, err)
	}
}
