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
		if r.PreviousReviewID == "" || prior.ReviewID != r.PreviousReviewID || prior.ReviewID == r.ReviewID || prior.CatalogSHA256 == "" || prior.Reviewer == "" || prior.ReviewedAt.IsZero() || prev.TenantID != c.TenantID || prev.ApplicationID != c.ApplicationID || !prev.Complete || prev.Validate() != nil || prev.ObservedAt.After(c.ObservedAt) {
			return errors.New("previous catalog and review do not match this application")
		}
	} else if r.PreviousReviewID != "" {
		return errors.New("missing previous catalog")
	}
	if !slices.Equal(p.Changes, CatalogChanges(prev, c)) {
		return errors.New("catalog changes do not match the reviewed lists")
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
