// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/license"
)

// The editions answer lists what each edition holds from the license table, so
// a feature that is added there cannot be missing here or listed as free.
func TestEditionsPackagingFollowsTheLicenseTable(t *testing.T) {
	var got struct {
		Packaging struct {
			Editions []struct {
				ID       string   `json:"id"`
				Included []string `json:"included"`
			} `json:"editions"`
		} `json:"packaging"`
	}
	res := httptest.NewRecorder()
	api.New(nil, nil, nil).ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/api/v1/editions", nil))
	if res.Code != http.StatusOK {
		t.Fatalf("editions = %d %s", res.Code, res.Body.String())
	}
	if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	included := map[string][]string{}
	for _, edition := range got.Packaging.Editions {
		included[edition.ID] = edition.Included
	}
	for _, f := range license.AllFeatures() {
		name, tier := license.FeatureDisplay(f), string(license.FeatureTier(f))
		if !slices.Contains(included[tier], name) {
			t.Errorf("the %s edition does not list %q", tier, name)
		}
		if slices.Contains(included[string(license.TierCommunity)], name) {
			t.Errorf("the free edition lists the paid feature %q", name)
		}
	}
	for _, free := range license.FreeCommitments() {
		if !slices.Contains(included[string(license.TierCommunity)], free) {
			t.Errorf("the free edition does not list %q", free)
		}
	}
}
