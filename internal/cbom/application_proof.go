// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"

	"trstctl.com/trstctl/internal/store"
)

const CoverageEvidenceProperty = "trstctl:application:coverage:v1"
const CoverageApplicationProperty = "trstctl:application:application_id"

// A review describes intent. Its preceding review is included to reproduce
// the scope delta. Only the readings describe the observed installation.
type ReviewedScope struct {
	Review  store.ApplicationCatalogReview `json:"review"`
	Catalog ApplicationCatalog             `json:"catalog"`
}

type ApplicationProof struct {
	Version        int                  `json:"version"`
	AsOf           time.Time            `json:"as_of"`
	ActiveReviewID string               `json:"active_review_id"`
	Selected       ReviewedScope        `json:"selected"`
	Previous       *ReviewedScope       `json:"previous,omitempty"`
	Changes        []CatalogChange      `json:"catalog_changes"`
	Readings       []ApplicationReading `json:"readings"`
	Comparison     CatalogComparison    `json:"comparison"`
	Limits         []string             `json:"limits"`
}

// A missing report in a live snapshot means the identity is absent
// from the inventory.
func CompareInventory(at time.Time, cat ApplicationCatalog, readings []ApplicationReading) (CatalogComparison, error) {
	result, err := CompareApplication(at, cat, readings)
	if err != nil {
		return result, err
	}
	for i, g := range result.Gaps {
		if g.Reason == "missing_export" {
			result.Gaps[i].Reason = "missing_identity"
		}
	}
	return result, nil
}

// EvidenceLimits distinguishes a match between supplied files from an
// independent observation of a function running inside an application.
func (c ApplicationCatalog) EvidenceLimits() []string {
	limits := []string{"stored_observations_only", "client_compatibility_unassessed", "unlisted_services_unknown", "inventory_review_only"}
	count := 0
	hasAssets := false
	hasChanges := false
	hasPilot := false
	withClients, withoutClients := false, false
	for _, s := range c.Services {
		withoutClients = withoutClients || len(s.Certificates) == 0
		for _, c := range s.Certificates {
			withClients = withClients || len(c.Clients) > 0
			withoutClients = withoutClients || len(c.Clients) == 0
		}
		hasPilot = hasPilot || s.hasPilot()
		hasChanges = hasChanges || s.Change != nil || len(s.DependsOn) > 0
		hasAssets = hasAssets || len(s.Assets)+len(s.AssetReports) > 0
		if s.Trace != nil {
			count++
		}
	}
	if withClients {
		limits[1] = "listed_clients_only"
		limits = append(limits, "client_reports_supplied")
		if withoutClients {
			limits = append(limits, "some_clients_unassessed")
		}
	}
	if hasPilot {
		limits = append(limits, "pilot_traffic_does_not_identify_clients", "pilot_evidence_at_capture")
	}
	if hasChanges {
		limits = append(limits, "change_records_supplied", "no_deployment_authority")
	}
	if hasAssets {
		limits = append(limits, "asset_reports_supplied")
	}
	if count == 0 {
		return append(limits, "source_and_build_unlinked")
	}
	limits = append(limits, "build_and_runtime_supplied", "function_execution_unconfirmed")
	if count != len(c.Services) {
		limits = append(limits, "some_services_without_trace")
	}
	return limits
}

// Validate checks internal consistency. File authentication is separate.
// Recompute the verdict at capture time, even when the evidence has since
// expired. A second, present-day calculation can report that loss of freshness.
func (p ApplicationProof) Validate() error {
	c := p.Selected.Catalog
	r := p.Selected.Review
	if p.Version != 1 || p.AsOf.IsZero() || p.ActiveReviewID == "" || r.ReviewID == "" || r.Reviewer == "" || r.ReviewedAt.IsZero() || r.ReviewedAt.After(p.AsOf) || !c.Complete || c.Validate() != nil || r.CatalogSHA256 == "" {
		return errors.New("missing or invalid application review")
	}
	var prev ApplicationCatalog
	if p.Previous != nil {
		prev = p.Previous.Catalog
		prior := p.Previous.Review
		if r.PreviousReviewID == "" || prior.ReviewID != r.PreviousReviewID || prior.ReviewID == r.ReviewID || prior.CatalogSHA256 == "" || prior.Reviewer == "" || prior.ReviewedAt.IsZero() || prev.TenantID != c.TenantID || prev.ApplicationID != c.ApplicationID || !prev.Complete || prev.Validate() != nil || prev.ObservedAt.After(c.ObservedAt) || !c.TicketsFollow(prev) {
			return errors.New("previous catalog and review do not match this application")
		}
	} else if r.PreviousReviewID != "" {
		return errors.New("missing previous catalog")
	}
	if !slices.Equal(p.Changes, CatalogChanges(prev, c)) {
		return errors.New("catalog changes do not match the reviewed lists")
	}
	limits := c.EvidenceLimits()
	if (slices.Contains(limits, "pilot_evidence_at_capture") || slices.Contains(p.Limits, "pilot_evidence_at_capture")) && !slices.Equal(p.Limits, limits) {
		return errors.New("disclose the limits of pilot and traffic evidence")
	}
	if (slices.Contains(limits, "client_reports_supplied") || slices.Contains(p.Limits, "client_reports_supplied") || slices.Contains(p.Limits, "listed_clients_only")) && !slices.Equal(p.Limits, limits) {
		return errors.New("disclose the limits of supplied client observations")
	}
	if slices.Contains(limits, "change_records_supplied") && !slices.Equal(p.Limits, limits) {
		return errors.New("disclose the limits of supplied dependency and ticket records")
	}
	if slices.Contains(limits, "asset_reports_supplied") && !slices.Equal(p.Limits, limits) {
		return errors.New("the application must disclose that its asset reports were supplied")
	}
	if slices.Contains(limits, "build_and_runtime_supplied") && !slices.Equal(p.Limits, limits) {
		return errors.New("the supplied build and process records must disclose their evidence limits")
	}
	for _, reading := range p.Readings {
		if !reading.GeneratedAt.Equal(p.AsOf) || reading.Owner == nil || reading.Owner.Application != c.ApplicationID {
			return errors.New("reading belongs to another application or snapshot")
		}
	}
	result, err := CompareInventory(p.AsOf, c, p.Readings)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(result, p.Comparison) {
		return errors.New("reported coverage disagrees with the signed observations")
	}
	return nil
}

func (b *ApplicationBill) CoverageDocument(meta CycloneDXMeta, p ApplicationProof) (CycloneDXBOM, error) {
	if p.Selected.Catalog.TenantID != b.tenantID || !p.AsOf.Equal(meta.GeneratedAt) {
		return CycloneDXBOM{}, errors.New("application snapshot scope mismatch")
	}
	if err := p.Validate(); err != nil {
		return CycloneDXBOM{}, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return CycloneDXBOM{}, err
	}
	doc := CycloneDXWith(b.assets, b.extra, meta)
	doc.Metadata.Properties = append(doc.Metadata.Properties,
		cdxProperty{Name: CoverageApplicationProperty, Value: p.Selected.Catalog.ApplicationID},
		cdxProperty{Name: CoverageEvidenceProperty, Value: string(raw)})
	return doc, nil
}
