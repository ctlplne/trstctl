// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/json"
	"slices"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// Compare the expected inventory separately from the observations. A change
// to the required key or firmware revision needs to be visible even when
// nobody has refreshed that source.
func assetChanges(out []CatalogChange, before, after CatalogService) []CatalogChange {
	svc := after
	if svc.Service == "" {
		svc = before
	}
	expected := func(s CatalogService) map[assetRef]string {
		values := map[assetRef]string{}
		for _, a := range s.Assets {
			values[assetRef{a.Kind, a.ID, a.Source}] = a.KeyID + a.Revision // validated as mutually exclusive
		}
		return values
	}
	record := func(k assetRef, kind, left, right string) {
		out = append(out, CatalogChange{Kind: kind, Service: svc.Service, Environment: svc.Environment, AssetKind: k.kind, AssetID: k.id, Source: k.source, Before: left, After: right})
	}
	old := expected(before)
	for k, right := range expected(after) {
		left, ok := old[k]
		if !ok {
			record(k, "asset_added", "", right)
		} else if left != right {
			record(k, "asset_changed", left, right)
		}
		delete(old, k)
	}
	for k, left := range old {
		record(k, "asset_removed", left, "")
	}
	reports := func(s CatalogService) map[string]string {
		versions := map[string]string{}
		for _, r := range s.AssetReports {
			// Reordered or repeated identical facts are the same report.
			observations := make([]string, 0, len(r.Observations))
			for _, v := range r.Observations {
				// Encode only strings. Equivalent UTC offsets refer to the
				// same observation and JSON quoting keeps fields distinct.
				data, _ := json.Marshal([]string{v.Kind, v.ID, v.ObservedAt.UTC().Format(time.RFC3339Nano), v.State, v.Algorithm, v.KeyID, v.Revision, v.Digest})
				observations = append(observations, string(data))
			}
			slices.Sort(observations)
			data, _ := json.Marshal([]any{r.Status, r.ReportedAt.UTC().Format(time.RFC3339Nano), slices.Compact(observations)})
			versions[r.Source] = "sha256:" + crypto.SHA256Hex(data)
		}
		return versions
	}
	prior := reports(before)
	for source, right := range reports(after) {
		if left := prior[source]; left != right {
			record(assetRef{source: source}, "asset_report_changed", left, right)
		}
		delete(prior, source)
	}
	for source, left := range prior {
		record(assetRef{source: source}, "asset_report_changed", left, "")
	}
	return out
}
