// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/store"
)

// Commit a second writer at a known point in the graph read.
type graphIssuanceTrace struct {
	setupTracer
	once          sync.Once
	publish       func()
	beforeIssuers bool
}

func (r *graphIssuanceTrace) statement(sql string) {
	if r.beforeIssuers {
		if strings.Contains(sql, "FROM issuers WHERE tenant_id") {
			r.once.Do(r.publish)
		}
		return
	}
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

func TestGraphIncludesOwnerIssuerAndCredentialFromOneSnapshot(t *testing.T) {
	ctx := t.Context()
	writer := newStore(t)
	seedTwoTenants(t, writer)
	const owner = "6ec30000-0000-4000-8000-000000000001"
	const issuer = "6ec30000-0000-4000-8000-000000000002"
	const identity = "6ec30000-0000-4000-8000-000000000003"
	const target = "6ec30000-0000-4000-8000-000000000004"
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	der, err := crypto.SelfSignedCACert(key, "workload CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	workload := store.Owner{ID: owner, TenantID: tenantA, Name: "signing workload", Kind: store.OwnerService, CreatedAt: at}
	ca := store.Issuer{ID: issuer, TenantID: tenantA, Name: "workload CA", Kind: store.IssuerX509CA,
		Chain: []string{string(crypto.EncodeCertificatePEM(der))}, CreatedAt: at}
	deployment := store.DeploymentTarget{ID: target, TenantID: tenantA, Name: "edge server", Type: "nginx"}
	credential := store.Identity{ID: identity, TenantID: tenantA, Kind: "x509_certificate", Name: "workload.example",
		OwnerID: owner, IssuerID: &ca.ID, Status: "requested", Attributes: []byte(`{"target":"edge server"}`), CreatedAt: at}
	probe := &graphIssuanceTrace{beforeIssuers: true, publish: func() {
		err := writer.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			if err := writer.ApplyOwnerCreatedTx(ctx, tx, workload); err != nil {
				return err
			}
			if err := writer.ApplyIssuerCreatedTx(ctx, tx, ca); err != nil {
				return err
			}
			if err := writer.ApplyDeploymentTargetUpsertedTx(ctx, tx, deployment, "initial", at); err != nil {
				return err
			}
			return writer.ApplyIdentityCreatedTx(ctx, tx, credential)
		})
		if err != nil {
			t.Errorf("commit projected workload: %v", err)
		}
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
		_, hasOwner := g.Node("wl:" + owner)
		issuerNode, hasIssuer := g.Node("iss:" + issuer)
		_, hasIdentity := g.Node("id:" + identity)
		resource, hasTarget := g.Node("res:" + deployment.Name)
		if hasOwner != hasIdentity || hasIssuer != hasIdentity || hasTarget != hasIdentity || pass == 1 && !hasIdentity {
			t.Fatalf("read %d returned workload=%t issuer=%t credential=%t target=%t", pass, hasOwner, hasIssuer, hasIdentity, hasTarget)
		}
		if !hasIdentity {
			continue
		}
		if issuerNode.Attrs["certificate_fingerprint"] == "" || resource.Attrs["target_id"] != target || resource.Attrs["target_type"] != deployment.Type {
			t.Fatalf("read %d lost issuer or deployment evidence", pass)
		}
		deployed := g.Neighbors("id:"+identity, graph.EdgeDeployedTo)
		if len(deployed) != 1 || deployed[0].ID != resource.ID {
			t.Fatalf("read %d lost the deployment relationship", pass)
		}
		owned := g.Neighbors("wl:"+owner, graph.EdgeOwns)
		issued := g.Neighbors("iss:"+issuer, graph.EdgeIssued)
		if len(owned) != 1 || owned[0].ID != "id:"+identity || len(issued) != 1 || issued[0].ID != "id:"+identity {
			t.Fatalf("read %d lost an owner or issuer relationship", pass)
		}
	}
}
