// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"errors"
	"time"
)

// CatalogAsset describes one required observation. A report may never add to,
// remove from, or change this independently supplied list.
type CatalogAsset struct {
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Source   string `json:"source"`
	KeyID    string `json:"key_id,omitempty"`
	Revision string `json:"revision,omitempty"`
}

// AssetReport is the supplied result of the last attempt. A failed source can
// retain its previous readings for diagnosis, but they cannot close a review.
type AssetReport struct {
	Source       string             `json:"source"`
	Status       string             `json:"status"`
	ReportedAt   time.Time          `json:"reported_at"`
	Observations []AssetObservation `json:"observations,omitempty"`
}

// AssetObservation holds only inventory metadata. For devices, digest names
// the supplier report about exactly one model and firmware revision.
type AssetObservation struct {
	Kind       string    `json:"kind"`
	ID         string    `json:"id"`
	ObservedAt time.Time `json:"observed_at"`
	State      string    `json:"state"`
	Algorithm  string    `json:"algorithm,omitempty"`
	KeyID      string    `json:"key_id,omitempty"`
	Revision   string    `json:"revision,omitempty"`
	Digest     string    `json:"digest,omitempty"`
}

type AssetCheck struct {
	Asset        CatalogAsset      `json:"asset"`
	SourceStatus string            `json:"source_status"`
	ReportedAt   *time.Time        `json:"reported_at,omitempty"`
	Observation  *AssetObservation `json:"observation,omitempty"`
	State        string            `json:"state"`
	Reason       string            `json:"reason,omitempty"`
}

type assetRef struct{ kind, id, source string }

func validAsset(kind, id string) bool {
	switch kind {
	case "volume", "database", "kms_key", "supplier_device", "directory":
		return traceValue(id)
	}
	return false
}

func (s CatalogService) validateAssets() error {
	if len(s.Assets)+len(s.AssetReports) > MaxTraceEntries {
		return errors.New("too many required assets or asset reports in a service")
	}
	seen := map[assetRef]bool{}
	keys := map[string]bool{}
	expectedSources := map[string]bool{}
	for _, a := range s.Assets {
		k := assetRef{a.Kind, a.ID, a.Source}
		if !validAsset(a.Kind, a.ID) || !traceValue(a.Source) || seen[k] {
			return errors.New("each service needs distinct asset kind, ID and source combinations")
		}
		seen[k] = true
		expectedSources[a.Source] = true
		storage := a.Kind == "volume" || a.Kind == "database"
		if (storage && !traceValue(a.KeyID)) || (!storage && a.KeyID != "") {
			return errors.New("only volumes and databases require an expected key ID")
		}
		if (a.Kind == "supplier_device" && !traceValue(a.Revision)) || (a.Kind != "supplier_device" && a.Revision != "") {
			return errors.New("only supplier devices require an expected firmware revision")
		}
		if a.Kind == "kms_key" {
			keys[a.ID] = true
		}
	}
	for _, a := range s.Assets {
		if a.KeyID != "" && !keys[a.KeyID] {
			return errors.New("declare the key manager source for each expected storage key")
		}
	}
	sources := map[string]bool{}
	remaining := MaxTraceEntries - len(s.Assets) - len(s.AssetReports)
	for _, r := range s.AssetReports {
		if !traceValue(r.Source) || sources[r.Source] || r.ReportedAt.IsZero() || (r.Status != "succeeded" && r.Status != "failed" && r.Status != "partial") {
			return errors.New("provide one latest attempt per asset source with its status and report time")
		}
		if !expectedSources[r.Source] && len(r.Observations) == 0 {
			return errors.New("declare an expected asset for every source that reported no observations")
		}
		sources[r.Source] = true
		if len(r.Observations) > remaining {
			return errors.New("too many asset observations in a service")
		}
		remaining -= len(r.Observations)
		for _, v := range r.Observations {
			if !validAsset(v.Kind, v.ID) || v.ObservedAt.IsZero() || !traceValue(v.State) || v.Algorithm != "" && !traceValue(v.Algorithm) || v.Revision != "" && !traceValue(v.Revision) || v.KeyID != "" && !traceValue(v.KeyID) || v.Digest != "" && !traceHash(v.Digest) {
				return errors.New("invalid asset observation metadata")
			}
		}
	}
	return nil
}

// A source timestamp and its observation clock both have to be trustworthy.
// A new import of an old reading does not refresh its age.
func (check AssetCheck) reason(now time.Time) string {
	v, a := check.Observation, check.Asset
	switch {
	case check.ReportedAt == nil:
		return "asset_source_missing"
	case check.ReportedAt.After(now) || v != nil && v.ObservedAt.After(*check.ReportedAt):
		return "asset_time_conflict"
	case check.SourceStatus != "succeeded":
		return "asset_source_" + check.SourceStatus
	case v == nil:
		return "asset_unobserved"
	}
	if !v.fresh(now) {
		return "asset_stale"
	}
	switch a.Kind {
	case "volume", "database":
		if v.State != "encrypted" {
			return "storage_encryption_unconfirmed"
		}
		if v.KeyID != a.KeyID {
			return "storage_key_mismatch"
		}
	case "kms_key":
		if v.State != "enabled" || v.Algorithm == "" {
			return "key_unconfirmed"
		}
	case "supplier_device":
		if v.Revision != a.Revision {
			return "device_revision_mismatch"
		}
		if v.State != "attested" || v.Digest == "" || v.Algorithm == "" {
			return "supplier_evidence_missing"
		}
	case "directory":
		if v.State != "linked" {
			return "directory_unlinked"
		}
	}
	return ""
}

func (v AssetObservation) fresh(now time.Time) bool {
	window := 24 * time.Hour
	if v.Kind == "supplier_device" {
		window = 90 * 24 * time.Hour
	}
	return !v.ObservedAt.After(now) && now.Sub(v.ObservedAt) <= window
}

// A second current source can corroborate an observation at a different
// time. Services may share a key or other asset. Flag differing claims for
// the same stable asset ID on both rows. An old claim cannot override a
// fresh one. Its own source still has to be refreshed.
func (c ApplicationCatalog) conflictingAssets(now time.Time) map[[2]string]bool {
	type facts struct{ state, algorithm, key, revision string }
	seen := map[[2]string]facts{}
	conflicts := map[[2]string]bool{}
	for _, svc := range c.Services {
		for _, r := range svc.AssetReports {
			if r.Status != "succeeded" || r.ReportedAt.After(now) {
				continue
			}
			for _, v := range r.Observations {
				if v.ObservedAt.After(r.ReportedAt) || !v.fresh(now) {
					continue
				}
				id := [2]string{v.Kind, v.ID}
				claim := facts{v.State, v.Algorithm, v.KeyID, v.Revision}
				if prior, ok := seen[id]; ok && prior != claim {
					conflicts[id] = true
				}
				seen[id] = claim
			}
		}
	}
	return conflicts
}

func (s CatalogService) assessAssets(now time.Time, out *CatalogComparison, disputes map[[2]string]bool) []AssetCheck {
	if len(s.Assets)+len(s.AssetReports) == 0 {
		return nil
	}
	reports := map[string]AssetReport{}
	observed := map[assetRef]AssetObservation{}
	conflicts := map[assetRef]bool{}
	var order []assetRef
	for _, r := range s.AssetReports {
		reports[r.Source] = r
		for _, v := range r.Observations {
			k := assetRef{v.Kind, v.ID, r.Source}
			if old, ok := observed[k]; ok {
				if old.ObservedAt.Equal(v.ObservedAt) {
					old.ObservedAt = v.ObservedAt
				}
				if old != v {
					conflicts[k] = true
				}
				continue
			}
			observed[k] = v
			order = append(order, k)
		}
	}
	var checks []AssetCheck
	checkAsset := func(a CatalogAsset, unexpected bool) {
		k := assetRef{a.Kind, a.ID, a.Source}
		check := AssetCheck{Asset: a, SourceStatus: "missing", State: "open"}
		if r, ok := reports[a.Source]; ok {
			check.SourceStatus = r.Status
			check.ReportedAt = &r.ReportedAt
		}
		if v, ok := observed[k]; ok {
			check.Observation = &v
			delete(observed, k)
		}
		switch {
		case unexpected:
			check.Reason = "unexpected_asset"
		case conflicts[k]:
			check.Reason = "asset_conflict"
		default:
			check.Reason = check.reason(now)
			if check.Reason == "" && disputes[[2]string{a.Kind, a.ID}] {
				check.Reason = "asset_conflict"
			}
		}
		if check.Reason != "" {
			out.Gaps = append(out.Gaps, CatalogGap{Service: s.Service, Environment: s.Environment, AssetKind: a.Kind, AssetID: a.ID, Source: a.Source, Reason: check.Reason})
		} else {
			check.State = "reported"
		}
		checks = append(checks, check)
	}
	for _, a := range s.Assets {
		checkAsset(a, false)
	}
	for _, k := range order {
		if _, ok := observed[k]; ok {
			checkAsset(CatalogAsset{Kind: k.kind, ID: k.id, Source: k.source}, true)
		}
	}
	return checks
}
