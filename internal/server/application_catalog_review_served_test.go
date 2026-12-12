// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
)

type servedCatalogReceipt struct {
	ReviewID string    `json:"review_id"`
	Previous string    `json:"previous_review_id"`
	Reviewer string    `json:"reviewer"`
	Digest   string    `json:"catalog_sha256"`
	At       time.Time `json:"reviewed_at"`
}

type servedCatalogEstate struct {
	Active     string                   `json:"active_review_id"`
	Review     *servedCatalogReceipt    `json:"catalog_review"`
	Catalog    *cbom.ApplicationCatalog `json:"reviewed_catalog"`
	Comparison *cbom.CatalogComparison  `json:"comparison"`
	Changes    []struct {
		Kind    string `json:"kind"`
		Service string `json:"service"`
		Before  string `json:"before"`
		After   string `json:"after"`
	} `json:"catalog_changes"`
}

func TestServedApplicationCatalogReviewHistory(t *testing.T) {
	signer, err := jose.GenerateRSASigningKey("catalog-audit")
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := signer.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.AuditSigningKey = signer })
	// The operating harness already registered the tenant in its event log.
	read := []string{"owners:read", "identities:read", "certs:read", "connectors:read", "risk:read"}
	write := append(append([]string{}, read...), "owners:write", "identities:write")
	token := seedScopedToken(t, h.store, h.tenant, write...)
	now := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond).Add(100 * time.Nanosecond)
	firstOwner, secondOwner := uuid.NewString(), uuid.NewString()
	orders := cbom.CatalogService{Service: "orders", Environment: "prod", OwnerID: firstOwner, BusinessImpact: "Order processing", Certificates: []cbom.CatalogCertificate{{IdentityID: uuid.NewString(), Direction: "replace"}}}
	cat := cbom.ApplicationCatalog{Version: 1, TenantID: h.tenant, ApplicationID: "commerce", Source: "registry", Revision: "r1", ObservedAt: now, ValidUntil: now.Add(time.Hour), Complete: true, Services: []cbom.CatalogService{orders, {Service: "cart", Environment: "prod", OwnerID: firstOwner}}}
	const lookup = estateURL + "?application_id=commerce"
	save := func(c cbom.ApplicationCatalog, prev, key, access string, want int) servedCatalogReceipt {
		t.Helper()
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		digest := "sha256:" + crypto.SHA256Hex(b)
		path := estateURL + "/reviews?catalog_sha256=" + url.QueryEscape(digest)
		if prev != "" {
			path += "&previous_review_id=" + url.QueryEscape(prev)
		}
		code, raw := secretsReqKey(t, h, http.MethodPost, path, access, key, c)
		if code != want {
			t.Fatalf("save %s got HTTP %d want %d", key, code, want)
		}
		var result servedCatalogReceipt
		if code == http.StatusOK && (json.Unmarshal(raw, &result) != nil || result.ReviewID == "" || result.Previous != prev || result.Digest != digest || result.Reviewer != "secrets-test" || result.At.IsZero()) {
			t.Fatalf("incomplete review receipt for %s", key)
		}
		return result
	}
	get := func(id string) servedCatalogEstate {
		t.Helper()
		path := lookup
		if id != "" {
			path += "&review_id=" + url.QueryEscape(id)
		}
		code, raw := secretsReq(t, h, http.MethodGet, path, token, nil)
		var result servedCatalogEstate
		if code != http.StatusOK || json.Unmarshal(raw, &result) != nil {
			t.Fatalf("read catalog HTTP %d", code)
		}
		return result
	}
	first := save(cat, "", "review-first", token, 200)
	original, err := json.Marshal(cat)
	if err != nil {
		t.Fatal(err)
	}
	if again := save(cat, "", "review-first", token, 200); again != first {
		t.Fatal("replay changed the approval")
	}
	if got := get(""); got.Active != first.ReviewID || got.Review == nil || got.Review.ReviewID != first.ReviewID || got.Catalog == nil || got.Catalog.Revision != "r1" || got.Comparison == nil || got.Comparison.State != "open" || got.Comparison.Expected == nil || *got.Comparison.Expected != 2 {
		t.Fatal("missing identities disappeared from the active reviewed scope")
	}
	save(cat, first.ReviewID, "same-source-revision", token, 409)
	older := cat
	older.Revision = "earlier"
	older.ObservedAt = now.Add(-time.Nanosecond)
	save(older, first.ReviewID, "earlier-source-revision", token, 409)
	cat.Revision = "r2"
	cat.ObservedAt = now.Add(time.Second)
	cat.Services[0].OwnerID = secondOwner
	cat.Services[1].Service = "warehouse"
	save(cat, "", "no-previous", token, 409)
	save(cat, "", "review-first", token, 409)
	for i := range write {
		grants := append([]string{}, write[:i]...)
		grants = append(grants, write[i+1:]...)
		save(cat, first.ReviewID, uuid.NewString(), seedScopedToken(t, h.store, h.tenant, grants...), 403)
	}
	stale := cat
	stale.ValidUntil = now.Add(2 * time.Second)
	save(stale, first.ReviewID, "stale", token, 400)
	partial := cat
	partial.Complete = false
	save(partial, first.ReviewID, "partial", token, 400)
	foreign := cat
	foreign.TenantID = uuid.NewString()
	save(foreign, first.ReviewID, "foreign", token, 400)
	if code, _ := secretsReqKey(t, h, http.MethodPost, estateURL+"/reviews?catalog_sha256=wrong&previous_review_id="+first.ReviewID, token, "mismatch", cat); code != 400 {
		t.Fatalf("wrong digest HTTP %d", code)
	}
	if code, _ := secretsReqKey(t, h, http.MethodPost, estateURL+"/reviews?catalog_sha256=wrong", token, "", cat); code != 400 {
		t.Fatalf("missing idempotency HTTP %d", code)
	}
	code, raw := secretsReqKey(t, h, http.MethodPost, estateURL+"/compare", token, "", cat)
	var preview servedCatalogEstate
	if code != 200 || json.Unmarshal(raw, &preview) != nil || preview.Active != first.ReviewID || preview.Catalog != nil || len(preview.Changes) != 3 {
		t.Fatalf("expected a preview with three changes, HTTP %d", code)
	}
	seen := map[string]bool{}
	for _, c := range preview.Changes {
		seen[c.Kind+"/"+c.Service] = true
		if c.Kind == "owner_changed" && (c.Before != firstOwner || c.After != secondOwner) {
			t.Fatal("wrong ownership transfer")
		}
	}
	if !seen["owner_changed/orders"] || !seen["service_added/warehouse"] || !seen["service_removed/cart"] || get("").Active != first.ReviewID {
		t.Fatal("preview changed or concealed reviewed membership")
	}
	second := save(cat, first.ReviewID, "review-second", token, 200)
	revised, err := json.Marshal(cat)
	if err != nil {
		t.Fatal(err)
	}
	if second.ReviewID == first.ReviewID {
		t.Fatal("two revisions share an ID")
	}
	cat.Revision = "r3"
	save(cat, first.ReviewID, "stale-writer", token, 409)
	invalid := cat
	invalid.Source = "ops\x00registry"
	save(invalid, second.ReviewID, "invalid-source", token, 400)
	for _, path := range []string{lookup + "&review_id=missing", estateURL + "?application_id=other&review_id=" + first.ReviewID} {
		if code, _ := secretsReq(t, h, http.MethodGet, path, token, nil); code != 404 {
			t.Fatalf("wrong history scope HTTP %d", code)
		}
	}
	check := func() {
		t.Helper()
		current, old := get(""), get(first.ReviewID)
		if current.Active != second.ReviewID || current.Catalog == nil || current.Catalog.Revision != "r2" || current.Review == nil || current.Review.Previous != first.ReviewID || len(current.Changes) != 3 || current.Comparison == nil || current.Comparison.State != "open" {
			t.Fatal("current approval or unresolved services lost")
		}
		if old.Active != second.ReviewID || old.Review == nil || old.Review.ReviewID != first.ReviewID || old.Catalog == nil || old.Catalog.Revision != "r1" || old.Catalog.Services[0].OwnerID != firstOwner || old.Catalog.Services[1].Service != "cart" {
			t.Fatal("earlier approval rewritten")
		}
	}
	check()
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatal(err)
	}
	token = seedScopedToken(t, h.store, h.tenant, read...)
	check()
	if count, err := h.store.WriteReadModelSnapshots(t.Context()); err != nil || count < 1 {
		t.Fatalf("capture reviewed catalogs, count=%d err=%v", count, err)
	}
	if err := h.store.RestoreReadModelTx(t.Context(), func(tx pgx.Tx) error {
		_, err := h.store.RestoreSnapshotsTx(t.Context(), tx)
		return err
	}); err != nil {
		t.Fatalf("restore reviewed catalogs: %v", err)
	}
	check()
	other := uuid.NewString()
	registerServedTenantID(t, h, other, "catalog isolation")
	// The same read-only identity must be able to export a selected
	// version after snapshot restore, even with no linked certificates.
	const export = estateURL + "/export?application_id=commerce"
	currentURL := export + "&review_id=" + url.QueryEscape(second.ReviewID)
	for _, tc := range []struct {
		path, auth string
		want       int
	}{
		{export, token, 400},
		{currentURL + "&review_id=" + first.ReviewID, token, 400},
		{currentURL + "&application_id=other", token, 400},
		{export + "&review_id=missing", token, 404},
		{estateURL + "/export?application_id=other&review_id=" + first.ReviewID, token, 404},
		{currentURL, seedScopedToken(t, h.store, other, read...), 404},
	} {
		if code, _ := secretsReq(t, h, http.MethodGet, tc.path, tc.auth, nil); code != tc.want {
			t.Fatalf("report scope HTTP %d, want %d", code, tc.want)
		}
	}
	for i := range read {
		grants := append(append([]string{}, read[:i]...), read[i+1:]...)
		if code, _ := secretsReq(t, h, http.MethodGet, currentURL, seedScopedToken(t, h.store, h.tenant, grants...), nil); code != 403 {
			t.Fatalf("export without %s HTTP %d", read[i], code)
		}
	}
	checkIncompleteReport(t, h, token, pinned, original, nil, first, false)
	checkIncompleteReport(t, h, token, pinned, revised, original, second, true)
	if code, _ := secretsReq(t, h, http.MethodGet, lookup+"&review_id="+first.ReviewID, seedScopedToken(t, h.store, other, read...), nil); code != 404 {
		t.Fatalf("foreign review HTTP %d", code)
	}
	token = seedScopedToken(t, h.store, h.tenant, write...)
	cat.Services[0].BusinessImpact = `ref-\u0000`
	save(cat, second.ReviewID, "literal-backslash", token, 200)
	if saved := get(""); saved.Catalog == nil || saved.Catalog.Services[0].BusinessImpact != cat.Services[0].BusinessImpact {
		t.Fatal("literal backslash was lost from the service list")
	}
}
