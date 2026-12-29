// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/store"
)

const (
	estateTool   = "rest_get_application_estate"
	estateOwner  = "62dba325-694c-44ca-af8d-9cafabb1dda9"
	estateID     = "0ce0098d-f381-40ac-b402-42b167f71d19"
	estateReview = "e470ab85-6852-4570-8100-d94c46eab5d2"
)

func estateFixture() applicationEstate {
	at := time.Unix(1739000000, 0).UTC()
	fp := strings.Repeat("a", 64)
	return applicationEstate{TenantID: "tenant", ApplicationID: "billing", AsOf: at, Identities: []estateIdentity{
		{Name: "private-label", OwnerName: "private@example.test", ApplicationReading: cbom.ApplicationReading{
			Version: 1, TenantID: "tenant", IdentityID: estateID, GeneratedAt: at,
			Owner: &cbom.ReadingOwner{ID: estateOwner, Application: "billing", Service: "private-service"},
			Verification: &cbom.ApplicationVerification{AsOf: at, Direction: "replace", Fingerprint: fp, State: "open", Verified: 1, Expected: 2, Backends: []cbom.BackendVerification{
				{ReviewedBackend: cbom.ReviewedBackend{TargetID: estateOwner, Address: "private-address"}, CheckedAt: &at, ObservedFingerprint: fp, State: "verified"},
				{ReviewedBackend: cbom.ReviewedBackend{TargetID: estateReview}, State: "stale"},
			}},
		}},
	}}
}

func projectEstate(t *testing.T, e applicationEstate, selected string) (mcpCallResponse, error) {
	t.Helper()
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	r := mcpCallRequest{Query: map[string]string{"application_id": "billing"}}
	if selected != "" {
		r.Query["review_id"] = selected
	}
	return mcpInventoryViews[estateTool].result(estateTool, r, b)
}

func TestMCPApplicationEstateSelectors(t *testing.T) {
	v, ok := mcpInventoryViews[estateTool]
	if !ok {
		t.Fatal("estate read still returns only a receipt")
	}
	for _, q := range []mcpCallRequest{
		{}, {Query: map[string]string{"application_id": " billing"}},
		{Query: map[string]string{"application_id": "billing", "review_id": ""}},
		{Query: map[string]string{"application_id": "billing", "additional": "value"}},
		{Query: map[string]string{"application_id": "billing"}, Subject: "other"},
		{Query: map[string]string{"application_id": "billing"}, Body: json.RawMessage("{}")},
	} {
		if _, err := v.query(q); err == nil {
			t.Fatal("accepted ambiguous estate request")
		}
	}
	query := map[string]string{"application_id": "billing", "review_id": estateReview}
	got, err := v.query(mcpCallRequest{Query: query})
	if err != nil || got["review_id"] != estateReview || got["application_id"] != "billing" {
		t.Fatal("lost selected review")
	}
}

func TestMCPApplicationEstateCoverage(t *testing.T) {
	e := estateFixture()
	r, err := projectEstate(t, e, "")
	if err != nil || len(r.Findings) != 2 || r.Sufficient == nil || *r.Sufficient {
		t.Fatalf("missing inventory or unearned coverage: %v", err)
	}
	summary, row := r.Findings[0], r.Findings[1]
	if summary.Attributes["catalog_state"] != "unreviewed" || summary.Attributes["identities"] != "1" || row.Attributes["identity_id"] != estateID || row.Attributes["owner_id"] != estateOwner || row.Attributes["backend_expected"] != "2" || row.Attributes["backend_verified"] != "1" || row.Attributes["backend_state"] != "open" {
		t.Fatal("incorrect unreviewed estate or target coverage")
	}
	data, _ := json.Marshal(r)
	if strings.Contains(string(data), "private") {
		t.Fatal("returned private inventory details")
	}
	e.Identities = []estateIdentity{}
	r, err = projectEstate(t, e, "")
	if err != nil || len(r.Findings) != 1 || r.Findings[0].Attributes["identities"] != "0" || r.Sufficient == nil || *r.Sufficient {
		t.Fatal("empty inventory became a verified estate")
	}
}

func TestMCPApplicationEstateHistoricalSelection(t *testing.T) {
	e := estateFixture()
	e.ActiveReviewID = estateID
	e.CatalogReview = &store.ApplicationCatalogReview{ReviewID: estateReview, Reviewer: "private-reviewer"}
	e.ReviewedCatalog = &cbom.ApplicationCatalog{ApplicationID: "billing", TenantID: e.TenantID, Services: []cbom.CatalogService{{}}}
	e.Comparison = &cbom.CatalogComparison{AsOf: e.AsOf, ApplicationID: e.ApplicationID, TenantID: e.TenantID, State: "unknown", Services: []cbom.ServiceCoverage{{State: "open"}}, Gaps: []cbom.CatalogGap{{Reason: "catalog_stale"}}}
	r, err := projectEstate(t, e, estateReview)
	if err != nil || len(r.Findings) == 0 || r.Sufficient == nil || *r.Sufficient {
		t.Fatalf("stale catalog must have unknown coverage: %v", err)
	}
	a := r.Findings[0].Attributes
	if a["review_id"] != estateReview || a["active_review_id"] != estateID || a["expected_services"] != "" || a["catalog_state"] != "unknown" {
		t.Fatal("historical and current states collapsed")
	}
	for _, id := range []string{"", estateID} {
		if _, err := projectEstate(t, e, id); err == nil {
			t.Fatal("accepted the wrong review")
		}
	}
	expected := 1
	e.ReviewedCatalog.Complete = true
	e.ReviewedCatalog.ObservedAt = e.AsOf.Add(-time.Hour)
	e.ReviewedCatalog.ValidUntil = e.AsOf.Add(time.Hour)
	e.Comparison.Expected = &expected
	e.Comparison.State = "open"
	r, err = projectEstate(t, e, estateReview)
	if err != nil || r.Findings[0].Attributes["expected_services"] != "1" || r.Findings[0].Attributes["covered_services"] != "0" {
		t.Fatal("explicit coverage counts lost")
	}
	e.Comparison.State = "verified"
	if _, err := projectEstate(t, e, estateReview); err == nil {
		t.Fatal("accepted verified coverage with open gaps")
	}
	e.Comparison.Gaps = nil
	e.Comparison.Covered = 1
	e.Comparison.Services[0].State = "verified"
	e.Identities = []estateIdentity{}
	r, err = projectEstate(t, e, estateReview)
	if err != nil || r.Sufficient == nil || !*r.Sufficient || r.Findings[0].Attributes["covered_services"] != "1" {
		t.Fatal("lost the reviewed service count")
	}
	e.Comparison.State = "rolled_back"
	if _, err := projectEstate(t, e, estateReview); err == nil {
		t.Fatal("reported replacement as rollback")
	}
}

func TestMCPApplicationEstateRejectsInconsistentReadings(t *testing.T) {
	for _, alter := range []func(*applicationEstate){
		func(e *applicationEstate) { e.ApplicationID = "other" },
		func(e *applicationEstate) { e.Identities = nil },
		func(e *applicationEstate) { e.Identities = append(e.Identities, e.Identities[0]) },
		func(e *applicationEstate) { e.Identities[0].TenantID = "other" },
		func(e *applicationEstate) { e.Identities[0].GeneratedAt = e.AsOf.Add(time.Hour) },
		func(e *applicationEstate) { e.Identities[0].Owner.Application = "other" },
		func(e *applicationEstate) { e.Identities[0].Verification.Verified = 2 },
		func(e *applicationEstate) { e.Identities[0].Verification.Backends[1].TargetID = estateOwner },
		func(e *applicationEstate) { e.Identities[0].Verification.Backends[0].ObservedFingerprint = "" },
	} {
		e := estateFixture()
		alter(&e)
		if _, err := projectEstate(t, e, ""); err == nil {
			t.Fatal("inconsistent application evidence accepted")
		}
	}
}
