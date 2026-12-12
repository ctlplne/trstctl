// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func TestCBOMSupplierObservationRebuildAndRestore(t *testing.T) {
	const tenant = "cf286ff6-b311-4404-819b-f2229d7b1fab"
	const neighbor = "ff075414-a2a2-40b2-8721-bef016533c20"
	ctx := t.Context()
	st, log := newStore(t), openLog(t)
	p := projections.New(st)
	appendEvent := func(id, kind string, value any) {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := log.Append(ctx, events.Event{TenantID: id, Type: kind, Data: raw}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{tenant, neighbor} {
		appendEvent(id, "tenant.registered", map[string]string{"name": "CBOM observations " + id})
	}
	observation := &store.CBOMSupplierObservation{Source: "vendor:payments", Digest: "sha256:" + strings.Repeat("d2", 32), Position: 4, KeyRefs: []int{3}, DependsOn: []int{1}, Certificate: &store.CBOMSupplierCertificate{Serial: "0291", ComponentSHA256: strings.Repeat("a1", 32)}}
	const loc = "vendor:payments:leaf"
	asset := store.CryptoAsset{TenantID: tenant, Kind: "imported-certificate", Location: loc, Algorithm: "RSA", KeyBits: 2048}
	row := projections.CBOMAssetObserved{ID: store.StableCryptoAssetID(tenant, asset.Signature()), Kind: asset.Kind, Algorithm: asset.Algorithm, KeyBits: asset.KeyBits, Strength: "acceptable", Location: loc, ImportSource: observation.Source, Supplier: observation}
	appendEvent(tenant, projections.EventCBOMAssetsObserved, projections.CBOMAssetsObserved{Assets: []projections.CBOMAssetObserved{row}})
	if err := p.ProjectCatchUp(ctx, log); err != nil {
		t.Fatal(err)
	}
	check := func(stage string) {
		t.Helper()
		rows, err := st.ListCryptoAssets(ctx, tenant)
		if err != nil || len(rows) != 1 || rows[0].CertificateFingerprint != "" || !reflect.DeepEqual(rows[0].Supplier, observation) {
			t.Fatalf("%s supplier data missing, changed or treated as verified, err %v", stage, err)
		}
		other, err := st.ListCryptoAssets(ctx, neighbor)
		if err != nil || len(other) != 0 {
			t.Fatalf("%s neighboring tenant got %d rows, err %v", stage, len(other), err)
		}
	}
	check("projection")
	if _, err := p.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	truncateReadModelAndCheckpoint(t, st)
	if _, err := p.RestoreFromSnapshot(ctx, log); err != nil {
		t.Fatal(err)
	}
	check("restore")
	if err := p.Rebuild(ctx, log); err != nil {
		t.Fatal(err)
	}
	check("rebuild")
}
