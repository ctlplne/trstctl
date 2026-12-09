// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/store"
)

// Commit a second writer exactly when the graph asks for certificate rows.
type graphIssuanceTrace struct {
	setupTracer
	once    sync.Once
	publish func()
}

func (r *graphIssuanceTrace) statement(sql string) {
	if strings.Contains(sql, "FROM certificates") && strings.Contains(sql, "broker_issuance") {
		r.once.Do(r.publish)
	}
}

func (r *graphIssuanceTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	r.statement(data.SQL)
	return ctx
}

func (r *graphIssuanceTrace) TraceBatchStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceBatchStartData) context.Context {
	for _, q := range data.Batch.QueuedQueries {
		r.statement(q.SQL)
	}
	return ctx
}

func TestGraphIncludesConcurrentIssuanceAsOneInventoryChange(t *testing.T) {
	ctx := t.Context()
	base := newStore(t)
	seedTwoTenants(t, base)
	const owner = "6ec20000-0000-4000-8000-000000000001"
	const identity = "6ec20000-0000-4000-8000-000000000002"
	const cert = "6ec20000-0000-4000-8000-000000000003"
	if err := base.UpsertOwner(ctx, store.Owner{TenantID: tenantA, ID: owner, Kind: store.OwnerService, Name: "issuing workload"}); err != nil {
		t.Fatal(err)
	}
	committed := false
	probe := &graphIssuanceTrace{publish: func() {
		err := base.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO identities(tenant_id,id,kind,name,owner_id,status) VALUES($1,$2,'x509_certificate','first.example',$3,'issued')`, tenantA, identity, owner); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO identity_transitions(tenant_id,identity_id,seq,event_type,from_state,to_state,occurred_at,idempotency_key) VALUES($1,$2,1,'identity.issued','requested','issued',now(),'first')`, tenantA, identity); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO certificates(tenant_id,id,subject,fingerprint,issuance_idempotency_key) VALUES($1,$2,'first.example','first-fingerprint','issue:transition:first')`, tenantA, cert)
			return err
		})
		if err != nil {
			t.Errorf("concurrent issuance fixture: %v", err)
			return
		}
		committed = true
	}}
	reader, err := store.Open(ctx, testDSN, store.WithQueryTracer(probe))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	for pass := 0; pass < 2; pass++ {
		g, err := graph.BuildWith(ctx, reader, tenantA, graph.BuildOptions{OmitAccess: true})
		if err != nil {
			t.Fatal(err)
		}
		if !committed {
			t.Fatal("fixture did not run during the certificate inventory read")
		}
		_, hasIdentity := g.Node("id:" + identity)
		_, hasCert := g.Node("cert:" + cert)
		if hasIdentity != hasCert || pass == 1 && !hasCert {
			t.Fatalf("pass %d returned identity=%t certificate=%t", pass, hasIdentity, hasCert)
		}
		var bound bool
		for _, edge := range g.Edges() {
			if edge.From == "cert:"+cert && edge.To == "id:"+identity && edge.Type == graph.EdgeBoundToIdentity {
				bound = true
			}
		}
		if bound != hasCert {
			t.Fatalf("pass %d returned certificate=%t binding=%t", pass, hasCert, bound)
		}
	}
}
