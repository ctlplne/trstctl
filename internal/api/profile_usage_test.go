// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestProfileListSaysWhereAnActiveRuleIsUsedAndWhichCAIssuesIt(t *testing.T) {
	recs := []store.ProfileRecord{
		{Name: "servers-short", Version: 2, Active: true, Spec: json.RawMessage(`{"managed_ca_id":"ca-1"}`)},
		{Name: "servers-short", Version: 1, Active: false, Spec: json.RawMessage(`{"managed_ca_id":"ca-1"}`)},
		{Name: "printers", Version: 1, Active: true, Spec: json.RawMessage(`{}`)},
	}
	items := make([]profileResponse, 0, len(recs))
	for _, rec := range recs {
		items = append(items, toProfileResponse(rec))
	}
	uses := map[string][]profileUse{"servers-short": {{Kind: profileUseDeploymentDefault}}, "printers": {{Kind: profileUseSCEPPolicy, Name: "lobby"}}}
	withProfileUsage(items, recs, uses, map[string]int{"printers": 3}, map[string]string{"ca-1": "Device Issuing CA"})
	if len(items[0].UsedBy) != 1 || items[0].UsedBy[0].Kind != profileUseDeploymentDefault || items[0].IssuingCA != "Device Issuing CA" {
		t.Fatalf("active version = %+v; want the deployment default and the issuing CA", items[0])
	}
	if items[1].UsedBy != nil || items[1].IssuingCA != "" {
		t.Fatalf("historical version = %+v; want no usage", items[1])
	}
	if len(items[2].UsedBy) != 1 || items[2].UsedBy[0].Name != "lobby" || items[2].IssuingCA != "" {
		t.Fatalf("pinned rule = %+v; want the SCEP policy and no CA name", items[2])
	}
	if items[2].IdentityCount != 3 || items[0].IdentityCount != 0 {
		t.Fatalf("identity counts = %d and %d; want 0 and 3", items[0].IdentityCount, items[2].IdentityCount)
	}
}
