// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
)

const crlEvidenceTool = "rest_list_crl_distributions"

func testCRLDistribution(i int) crlDistributionResponse {
	at := time.Date(2026, time.August, 1, 11, 39, 42, 123456000, time.FixedZone("offset", 3600))
	return crlDistributionResponse{
		TenantID:   "99a5beeb-06d6-4990-93bc-a41dcabb848c",
		CAID:       fmt.Sprintf("40c92872-a078-4910-912e-%012d", i),
		FullNumber: 14, ThisUpdate: at, NextUpdate: at.Add(time.Hour),
		RevokedCount: i, ShardCount: 2,
		FullURL: "https://private.example.test/crl", DeltaURL: "/private/delta", DeltaBaseNumber: 10,
		Shards: []crlDistributionShardResponse{{Index: 1, URL: "/private/shard", RevokedCount: 73}},
	}
}

func TestMCPCRLDistributionsOnlyFullListMetadata(t *testing.T) {
	view, ok := mcpInventoryViews[crlEvidenceTool]
	if !ok || view.usage == "" {
		t.Fatal("missing CRL projection")
	}
	if args, err := view.query(mcpCallRequest{}); err != nil || len(args) > 0 {
		t.Fatal("unfiltered CRL read changed")
	}
	for _, req := range []mcpCallRequest{
		{Query: map[string]string{"ca_id": "x"}}, {Query: map[string]string{"cursor": "ignored"}},
		{Query: map[string]string{"limit": "1"}}, {Subject: "x"}, {PathParams: map[string]string{"id": "x"}},
		{Body: json.RawMessage("{}")},
	} {
		if _, err := view.query(req); err == nil {
			t.Fatal("unsupported selector broadened a CRL read")
		}
	}
	a, b := testCRLDistribution(0), testCRLDistribution(1)
	payload, err := json.Marshal(crlDistributionListResponse{Items: []crlDistributionResponse{a, b}})
	if err != nil {
		t.Fatal(err)
	}
	body := bytes.ReplaceAll(payload, []byte(`"full_url":`), []byte(`"note":"private user","serial":"private serial","full_url":`))
	got, err := view.result(crlEvidenceTool, mcpCallRequest{}, body)
	if err != nil || got.Tool != crlEvidenceTool || len(got.Findings) != 2 || got.Sufficient == nil || !*got.Sufficient || got.Truncated || len(got.Citations) != 2 {
		t.Fatalf("missing list evidence: %v", err)
	}
	for i, row := range []crlDistributionResponse{a, b} {
		f := got.Findings[i]
		id := "crl_distribution:" + row.CAID + ":14"
		if f.Kind != "crl_distribution" || f.Source != "revocation_crls" || f.FindingID != id || got.Citations[i] != id ||
			len(f.EvidenceIDs) != 1 || f.EvidenceIDs[0] != id || f.Confidence != mcpserver.ConfidenceRecorded || f.ObservedAt == nil || !f.ObservedAt.Equal(row.ThisUpdate) {
			t.Fatal("missing list identity, time or source")
		}
		if !reflect.DeepEqual(f.Attributes, map[string]string{
			"ca_id": row.CAID, "full_number": "14", "revoked_count": fmt.Sprint(i), "shard_count": "2",
			"this_update": "2026-08-01T10:39:42.123456Z", "next_update": "2026-08-01T11:39:42.123456Z",
		}) {
			t.Fatal("list metadata differs from this issuer's full CRL")
		}
	}
	out, err := json.Marshal(got)
	if err != nil || bytes.Contains(out, []byte("private")) || bytes.Contains(out, []byte(a.TenantID)) ||
		!strings.Contains(got.Text, "Verify the exact serial") || !strings.Contains(got.Text, "client") {
		t.Fatal("private fields or missing scope warning")
	}
}

func TestMCPCRLDistributionsRejectInvalidEvidence(t *testing.T) {
	v := mcpInventoryViews[crlEvidenceTool]
	first := testCRLDistribution(0)
	bad := []string{"null", "{}", `{"items":{}}`, `{"items":[null]}`, `{"items":[],"next_cursor":"hidden"}`}
	for _, edit := range []func(*crlDistributionResponse){
		func(r *crlDistributionResponse) { r.CAID = "private@example.test" },
		func(r *crlDistributionResponse) { r.CAID = first.CAID },
		func(r *crlDistributionResponse) { r.TenantID = r.CAID },
		func(r *crlDistributionResponse) { r.FullNumber = 0 },
		func(r *crlDistributionResponse) { r.RevokedCount = -1 },
		func(r *crlDistributionResponse) { r.ShardCount = -1 },
		func(r *crlDistributionResponse) { r.ThisUpdate = time.Time{} },
		func(r *crlDistributionResponse) { r.NextUpdate = r.ThisUpdate },
	} {
		r := testCRLDistribution(1)
		edit(&r)
		raw, err := json.Marshal(crlDistributionListResponse{Items: []crlDistributionResponse{first, r}})
		if err != nil {
			t.Fatal(err)
		}
		bad = append(bad, string(raw))
	}
	sample, err := json.Marshal(crlDistributionListResponse{Items: []crlDistributionResponse{first}})
	if err != nil {
		t.Fatal(err)
	}
	for _, replacement := range []string{`"other":0`, `"revoked_count":null`, `"revoked_count":1.5`} {
		bad = append(bad, strings.Replace(string(sample), `"revoked_count":0`, replacement, 1))
	}
	for i, input := range bad {
		if got, err := v.result(crlEvidenceTool, mcpCallRequest{}, []byte(input)); err == nil || len(got.Findings) != 0 || len(got.Citations) != 0 {
			t.Errorf("invalid inventory case %d yielded evidence", i)
		}
	}
}

func TestMCPCRLDistributionsBounds(t *testing.T) {
	view := mcpInventoryViews[crlEvidenceTool]
	for _, n := range []int{-1, 0, 100, 101} {
		var rows []crlDistributionResponse
		if n >= 0 {
			rows = make([]crlDistributionResponse, n)
			for i := range rows {
				rows[i] = testCRLDistribution(i)
			}
		}
		raw, err := json.Marshal(crlDistributionListResponse{Items: rows})
		if err != nil {
			t.Fatal(err)
		}
		got, err := view.result(crlEvidenceTool, mcpCallRequest{}, raw)
		want := min(len(rows), 100)
		if err != nil || len(got.Findings) != want || len(got.Citations) != want || got.Truncated != (n > 100) || got.NextCursor != "" ||
			got.Sufficient == nil || *got.Sufficient != (n > 0 && n <= 100) {
			t.Fatalf("wrong CRL evidence coverage for %d: %v", n, err)
		}
		if n > 100 && !strings.Contains(got.Text, "full API") {
			t.Fatal("missing recovery path for capped list")
		}
	}
}
