// SPDX-License-Identifier: BUSL-1.1

package api

import "strings"

// nhiAlsoFound is another record of the object that a row stands for.
type nhiAlsoFound struct {
	ID         string `json:"id"`
	Source     string `json:"source"`
	Provenance string `json:"provenance,omitempty"`
}

// mergeSameObject keeps one row for a thing that discovery found again: a finding with the
// fingerprint of a certificate in the inventory, or of an earlier finding of the same kind,
// joins that row, which lists where else it was found.
func (r *nhiInventoryResponse) mergeSameObject() {
	row := map[string]int{}
	// The inventory's own records are placed first, so that findings join them.
	for i, item := range r.Items {
		if item.Source != "discovery_finding" && item.Fingerprint != "" {
			row[sameObjectKey(item)] = i
		}
	}
	for i, item := range r.Items {
		if item.Source != "discovery_finding" || item.Fingerprint == "" {
			continue
		}
		at, seen := row[sameObjectKey(item)]
		if !seen {
			row[sameObjectKey(item)] = i
			continue
		}
		target := &r.Items[at]
		target.AlsoFound = append(target.AlsoFound, nhiAlsoFound{ID: item.ID, Source: item.Source, Provenance: item.Provenance})
		if target.OwnerID == "" {
			target.OwnerID = item.OwnerID
		}
	}
	merged := map[string]bool{}
	for _, item := range r.Items {
		for _, other := range item.AlsoFound {
			merged[other.ID] = true
		}
	}
	kept := make([]nhiInventoryItem, 0, len(r.Items))
	for _, item := range r.Items {
		if merged[item.ID] {
			r.Summary[item.Kind]--
			r.RecordSummary.TotalRecords--
			r.RecordSummary.DiscoveryFindingRecords--
			continue
		}
		kept = append(kept, item)
	}
	r.Items = kept
}

func sameObjectKey(item nhiInventoryItem) string {
	return item.Kind + "\x00" + strings.ToLower(item.Fingerprint)
}
