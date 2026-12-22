// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/store"
)

// Observe both statements in the same pgx message, including the tenant
// parameter used by the row-level-security query.
type fencedDomainTrace struct {
	setupTracer
	expected atomic.Value
	paired   atomic.Int64
}

func (tr *fencedDomainTrace) TraceBatchStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceBatchStartData) context.Context {
	// With a service session, the shared lock and the transaction's begin precede the
	// pair in the same batch.
	queries := data.Batch.QueuedQueries
	for i := 1; i < len(queries); i++ {
		if strings.Contains(queries[i-1].SQL, "FROM public.deployment_kek_domain") &&
			strings.Contains(queries[i].SQL, "FROM tenant_key_domains") && len(queries[i].Arguments) == 1 {
			if tenant, ok := queries[i].Arguments[0].(string); ok && tenant == tr.expected.Load() {
				tr.paired.Add(1)
			}
		}
	}
	return tr.setupTracer.TraceBatchStart(ctx, conn, data)
}

func TestSharedTenantAndDeploymentDomainsReadInOneRoundTrip(t *testing.T) {
	_ = newStore(t)
	tracer := &fencedDomainTrace{}
	s, err := store.Open(t.Context(), testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	seedTwoTenants(t, s)
	for _, tc := range []struct {
		name       string
		tenant     string
		wantDomain bool
	}{
		{"registered domain", tenantA, true}, {"legacy tenant", tenantB, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.wantDomain {
				if err := withKeyStateOwnerTenantTx(t.Context(), s, tc.tenant, func(owned context.Context, tx pgx.Tx) error {
					return s.ApplyTenantKeyDomainSnapshotTx(owned, tx, tenantKeyDomainFixture(tc.tenant))
				}); err != nil {
					t.Fatal(err)
				}
			}
			read := func(ctx context.Context) {
				tracer.expected.Store(tc.tenant)
				before := tracer.paired.Load()
				err := s.WithTenantKeyDomainSharedDeployment(ctx, tc.tenant, func(domain *store.TenantKeyDomain, _ *store.DeploymentKEKDomain) error {
					if tc.wantDomain && (domain == nil || domain.TenantID != tc.tenant || domain.DomainID != tenantKeyDomainFixture(tc.tenant).DomainID) {
						t.Fatal("tenant domain did not match the admitted tenant")
					}
					if !tc.wantDomain && domain != nil {
						t.Fatal("legacy tenant acquired a different tenant domain")
					}
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
				if tracer.paired.Load()-before != 1 {
					t.Fatal("deployment and tenant key domains were not read in one batch")
				}
			}
			read(t.Context())
			ctx, release, err := s.BeginTenantService(t.Context(), tc.tenant)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			read(ctx)
		})
	}
}
