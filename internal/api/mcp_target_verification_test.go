// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestMCPVerificationTargetSummary(t *testing.T) {
	const id = "75ef69aa-0319-41f3-a142-9ab0db3c2f73"
	const other = "5782cae1-7951-4a59-9696-f466157a0203"
	const tool = "rest_list_verification_address_suggestions"
	view, ok := mcpInventoryViews[tool]
	if !ok || view.scoped == nil {
		t.Fatal("need a scoped summary, not a receipt")
	}
	for _, bad := range []mcpCallRequest{
		{}, {Subject: " "}, {Subject: "00000000-0000-0000-0000-000000000000"},
		{Subject: id, PathParams: map[string]string{"id": other}},
		{Subject: id, Query: map[string]string{"limit": "1"}},
	} {
		if _, err := view.query(bad); err == nil {
			t.Fatal("invalid selector accepted")
		}
	}
	q := mcpCallRequest{PathParams: map[string]string{"id": id}}
	if _, err := view.query(q); err != nil {
		t.Fatal(err)
	}
	raw := func(v VerificationSuggestions) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	page := VerificationSuggestions{TargetID: id, TargetRevision: "private-revision", VerifyServerName: "private-service", Suggestions: []VerificationSuggestion{
		{Address: "private-endpoint:9443", Evidence: []VerificationSuggestionEvidence{{FindingID: "private-finding"}}},
	}}
	got, err := view.result(tool, q, raw(page))
	if err != nil || got.Sufficient == nil || *got.Sufficient || len(got.Findings) != 1 {
		t.Fatal("expected one bounded summary")
	}
	f := got.Findings[0]
	if f.Kind != "target_verification" || f.Attributes["target_id"] != id || f.Attributes["suggestion_count"] != "1" || f.Attributes["configured"] != "false" || len(f.Attributes) != 3 {
		t.Fatal("suggested address must not count as configured")
	}
	wire, err := json.Marshal(got)
	if err != nil || bytes.Contains(wire, []byte("private-")) {
		t.Fatal("unexpected target detail")
	}
	for _, v := range []VerificationSuggestions{
		{TargetID: other, Suggestions: []VerificationSuggestion{}},
		{TargetID: id},
		{TargetID: id, Suggestions: []VerificationSuggestion{{Address: "private-endpoint:9443"}}},
	} {
		if _, err := view.result(tool, q, raw(v)); err == nil {
			t.Fatal("wrong target or absent observations read as valid")
		}
	}
}
