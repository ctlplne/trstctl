// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strconv"
	"testing"
)

// One move holds a hundred sites. Those that can move come first: otherwise an authority with
// many certificates that nobody can move would hide the others, however often the move is run.
func TestSitesThatCanMoveComeFirst(t *testing.T) {
	var list issuerSiteList
	for i := range 150 {
		list.Items = append(list.Items, issuerSite{Key: "certificate:" + strconv.Itoa(i), Kind: issuerSiteCannotMove})
	}
	list.Items = append(list.Items, issuerSite{Key: "file:a", Kind: issuerSiteFound},
		issuerSite{Key: "identity:a", Kind: issuerSiteManaged}, issuerSite{Key: "identity:b", Kind: issuerSiteManaged})
	orderIssuerSites(list.Items)
	list.Total = len(list.Items)
	got, err := issuerSitePageAfter(list, "")
	if err != nil || got.Total != 153 || !got.Truncated || got.NextCursor != "100" || len(got.Items) != maxEndpointBindingBatch {
		t.Fatalf("total %d, truncated %v, %d items: %v", got.Total, got.Truncated, len(got.Items), err)
	}
	for i, want := range []string{"identity:a", "identity:b", "file:a", "certificate:0", "certificate:1"} {
		if got.Items[i].Key != want {
			t.Errorf("site %d is %s, want %s", i, got.Items[i].Key, want)
		}
	}
}
