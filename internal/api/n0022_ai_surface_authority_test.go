// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	guuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/query"
	"trstctl.com/trstctl/internal/store"
)

func aiSurfaceTestPrincipal(tenantID string, perms ...authz.Permission) authz.Principal {
	return authz.Principal{TenantID: tenantID, Subject: "reader", Grants: []authz.Grant{{
		Role: authz.Role{Name: "custom", Permissions: perms}, Scope: authz.Scope{TenantID: tenantID}}}}
}

// TestN0022AIGraphSurfaceNeedsAccessRead proves a graph:read-only custom role
// does not get the access side of the graph through the AI surface.
func TestN0022AIGraphSurfaceNeedsAccessRead(t *testing.T) {
	const tenantID = "11111111-1111-1111-1111-111111111111"
	narrow := aiSurfaceTestPrincipal(tenantID, authz.GraphRead)
	if err := authorizeAISurface(context.Background(), narrow, query.SurfaceGraph, nil); !errors.Is(err, query.ErrForbidden) {
		t.Fatalf("graph surface for graph:read only = %v, want forbidden", err)
	}
	wide := aiSurfaceTestPrincipal(tenantID, authz.GraphRead, authz.AccessRead)
	if err := authorizeAISurface(context.Background(), wide, query.SurfaceGraph, nil); err != nil {
		t.Fatalf("graph surface with access:read refused: %v", err)
	}
	// The evidence adapter turns a denied surface into "no evidence" without
	// reaching the engine (which is nil here and would panic).
	rows, err := engineQuery{principal: narrow}.Run(context.Background(), tenantID, "graph", "x")
	if err != nil || rows != nil {
		t.Fatalf("RCA graph evidence for graph:read only = %v, %v; want none", rows, err)
	}
}

// TestN0023AISurfaceEvaluatesABACPerSurfacePermission proves the deny overlay
// sees each surface's own read permission, not only graph:read.
func TestN0023AISurfaceEvaluatesABACPerSurfacePermission(t *testing.T) {
	const tenantID = "11111111-1111-1111-1111-111111111111"
	p := aiSurfaceTestPrincipal(tenantID, authz.GraphRead, authz.AccessRead, authz.AuditRead, authz.CertsRead)
	var seen []authz.Permission
	gate := func(_ context.Context, perm authz.Permission) error {
		seen = append(seen, perm)
		if perm == authz.AuditRead {
			return errStatus(http.StatusForbidden, "denied by ABAC: audit window")
		}
		return nil
	}
	if err := authorizeAISurface(context.Background(), p, query.SurfaceLog, gate); err == nil {
		t.Fatal("an ABAC deny on audit:read did not deny the log surface")
	}
	if err := authorizeAISurface(context.Background(), p, query.SurfaceCertificates, gate); err != nil {
		t.Fatalf("certificates surface: %v", err)
	}
	if len(seen) != 2 || seen[0] != authz.AuditRead || seen[1] != authz.CertsRead {
		t.Fatalf("overlay saw %v, want audit:read then certs:read", seen)
	}
	rows, err := engineQuery{principal: p, gate: gate}.Run(context.Background(), tenantID, "audit", "x")
	if err != nil || rows != nil {
		t.Fatalf("RCA audit evidence under an ABAC deny = %v, %v; want none", rows, err)
	}
}

// TestN0022QueryEngineGraphReadOmitsAccessSide proves the engine's own graph
// read leaves out members and roles for a caller without access:read.
func TestN0022QueryEngineGraphReadOmitsAccessSide(t *testing.T) {
	st, log := newTenantLifecycleProjectionStore(t)
	ctx := t.Context()
	tenantID := guuid.NewString()
	if err := orchestrator.NewOrchestrator(log, st, nil).RegisterTenant(ctx, tenantID, "Graph", "graph"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return st.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{
			TenantID: tenantID, Subject: "keeper", Roles: []string{"operator"}, Source: "test", Status: "active", CreatedAt: now, UpdatedAt: now,
		})
	}); err != nil {
		t.Fatal(err)
	}
	engine := query.New(st, log, nil, query.Config{})
	access := func(p authz.Principal) int {
		t.Helper()
		res, err := engine.Query(ctx, p, query.Spec{Select: []query.Surface{query.SurfaceGraph}})
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, row := range res.Rows {
			if k := row.Columns["kind"]; k == "person" || k == "role" {
				n++
			}
		}
		return n
	}
	if got := access(aiSurfaceTestPrincipal(tenantID, authz.GraphRead, authz.AccessRead)); got == 0 {
		t.Fatal("a caller with access:read saw no member or role nodes; the fixture proves nothing")
	}
	if got := access(aiSurfaceTestPrincipal(tenantID, authz.GraphRead)); got != 0 {
		t.Fatalf("graph:read without access:read saw %d member or role nodes", got)
	}
}
