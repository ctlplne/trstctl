// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/graph"
)

func TestServedLargeGraphListingRefreshesInventoryAndAccess(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	viewer := seedScopedTokenSubject(t, h.store, h.tenant, "listing-viewer", "graph:read")
	auditor := seedScopedTokenSubject(t, h.store, h.tenant, "listing-auditor", "graph:read", "access:read")
	change := func(sql string) {
		t.Helper()
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, sql, h.tenant)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	change("INSERT INTO certificates(tenant_id,id,subject,fingerprint) SELECT $1,gen_random_uuid(),'listing '||n,'listing-'||n FROM generate_series(1,600) n")
	check := func(access bool) []byte {
		t.Helper()
		token := viewer
		if access {
			token = auditor
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.ts.URL+"/api/v1/graph", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Tenant-ID", h.tenant)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := h.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		if closeErr := resp.Body.Close(); closeErr != nil {
			t.Errorf("close graph response: %v", closeErr)
		}
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("graph status=%d err=%v", resp.StatusCode, err)
		}
		g, err := graph.BuildWith(ctx, h.store, h.tenant, graph.BuildOptions{OmitAccess: !access})
		if err != nil {
			t.Fatal(err)
		}
		payload := struct {
			Nodes []graph.Node `json:"nodes"`
			Edges []graph.Edge `json:"edges"`
			Omit  bool         `json:"access_omitted,omitempty"`
		}{g.Nodes(), append(g.Edges(), g.AssertedEdges()...), !access}
		want, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("access=%t: %d wire bytes differ from %d fresh inventory bytes", access, len(got), len(want))
		}
		return got
	}
	check(false)
	check(true)
	before := check(false)
	accessBefore := check(true)
	seedScopedTokenSubject(t, h.store, h.tenant, "new-listing-reader", "graph:read")
	if bytes.Equal(accessBefore, check(true)) || !bytes.Equal(before, check(false)) {
		t.Fatal("fresh access credential did not appear solely in authorized listing")
	}
	change("UPDATE certificates SET subject='new listing subject' WHERE tenant_id=$1 AND fingerprint='listing-577'")
	if bytes.Equal(before, check(false)) {
		t.Fatal("old certificate subject persisted")
	}
	check(true)
}
