// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/store"
)

func TestApplicationProofSharesCertificateAndPreservesLocations(t *testing.T) {
	cert, err := mtls.SelfSignedServerCert([]string{"checkout.example.test"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(cert.TrustPEM)
	if err != nil {
		t.Fatal(err)
	}
	bill := NewApplicationBill("orders")
	for _, id := range []string{"west", "east", "west"} {
		leaf, err := bill.AddLeaf(store.Certificate{ID: id, TenantID: "orders", CertificatePEM: cert.TrustPEM, Fingerprint: info.SHA256Fingerprint})
		if err != nil || leaf.Evidence != "verified_leaf" || leaf.ID != id {
			t.Fatalf("lost leaf %s: %v", id, err)
		}
	}
	if len(bill.assets) != 1 || len(bill.extra.Certificates) != 1 || !slices.Equal(bill.extra.Certificates[0].Locations, []string{"certificate-inventory/west", "certificate-inventory/east"}) {
		t.Fatal("duplicated a shared certificate or lost an observation")
	}
}

func TestApplicationProofReproducesGapsAndDistinguishesStaleObservations(t *testing.T) {
	now, cat, readings := catalogFixture(100)
	before := cat
	before.Revision = "16"
	before.Services = cat.Services[:85]
	makeScope := func(c ApplicationCatalog, id, prev string) ReviewedScope {
		return ReviewedScope{Catalog: c, Review: store.ApplicationCatalogReview{
			ReviewID: id, PreviousReviewID: prev, ReviewedAt: now.Add(-30 * time.Minute), Reviewer: "Operations", CatalogSHA256: "sha256:" + strings.Repeat("a", 64),
		}}
	}
	prior := makeScope(before, "earlier", "")
	expected, err := CompareInventory(now, cat, readings[:85])
	if err != nil || expected.Covered != 85 || expected.State != "open" || len(expected.Gaps) != 15 {
		t.Fatalf("wrong denominator or omissions: %v", err)
	}
	p := ApplicationProof{Version: 1, AsOf: now, ActiveReviewID: "current", Selected: makeScope(cat, "current", "earlier"), Previous: &prior,
		Changes: CatalogChanges(before, cat), Readings: readings[:85], Comparison: expected, Limits: []string{"stored_observations_only"}}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var replay ApplicationProof
	if err := json.Unmarshal(raw, &replay); err != nil {
		t.Fatal(err)
	}
	if err := replay.Validate(); err != nil {
		t.Fatal(err)
	}
	stale, err := CompareInventory(now.Add(time.Hour), cat, replay.Readings)
	if err != nil || stale.Expected != nil || stale.State != "unknown" || replay.Comparison.State != "open" {
		t.Fatal("stale list displaced historic result")
	}
	for name, change := range map[string]func(*ApplicationProof){
		"scope history omitted": func(p *ApplicationProof) { p.Previous = nil },
		"wrong predecessor":     func(p *ApplicationProof) { p.Previous.Review.ReviewID = "other" },
		"different tenant":      func(p *ApplicationProof) { p.Previous.Catalog.TenantID = "other" },
		"mixed times":           func(p *ApplicationProof) { p.Readings[0].GeneratedAt = now.Add(time.Second) },
		"hidden omission":       func(p *ApplicationProof) { p.Comparison.Gaps = p.Comparison.Gaps[1:] },
		"omitted target change": func(p *ApplicationProof) { p.Changes = p.Changes[1:] },
		"false closure":         func(p *ApplicationProof) { p.Comparison.State = "verified" },
		"moved identity":        func(p *ApplicationProof) { p.Readings[0].Owner.Application = "wrong" },
	} {
		t.Run(name, func(t *testing.T) {
			var mutated ApplicationProof
			if err := json.Unmarshal(raw, &mutated); err != nil {
				t.Fatal(err)
			}
			change(&mutated)
			if mutated.Validate() == nil {
				t.Fatal("inconsistent report was accepted")
			}
		})
	}
}
