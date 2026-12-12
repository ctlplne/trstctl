// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/jose"
)

// ApplicationCatalog is an independent service inventory for a single
// change. Observations must never change the expected set. Complete is
// an assertion from the inventory owner, not inferred from receipt counts.
type ApplicationCatalog struct {
	Version       int              `json:"version"`
	TenantID      string           `json:"tenant_id"`
	ApplicationID string           `json:"application_id"`
	Source        string           `json:"source"`
	Revision      string           `json:"revision"`
	ObservedAt    time.Time        `json:"observed_at"`
	ValidUntil    time.Time        `json:"valid_until"`
	Complete      bool             `json:"complete"`
	Services      []CatalogService `json:"services"`
}

type CatalogService struct {
	DependsOn      []ServiceRef         `json:"depends_on,omitempty"`
	Change         *ServiceChange       `json:"change,omitempty"`
	Assets         []CatalogAsset       `json:"assets,omitempty"`
	AssetReports   []AssetReport        `json:"asset_reports,omitempty"`
	Trace          *BuildTrace          `json:"trace,omitempty"`
	Service        string               `json:"service"`
	Environment    string               `json:"environment"`
	OwnerID        string               `json:"owner_id"`
	BusinessImpact string               `json:"business_impact,omitempty"`
	Certificates   []CatalogCertificate `json:"certificates"`
}

type CatalogCertificate struct {
	Pilot         *PilotPlan      `json:"pilot,omitempty"`
	Clients       []string        `json:"clients,omitempty"`
	ClientReports []ClientReport  `json:"client_reports,omitempty"`
	IdentityID    string          `json:"identity_id"`
	ReviewID      string          `json:"review_id"`
	Direction     string          `json:"direction"`
	Fingerprint   string          `json:"fingerprint"`
	Targets       []CatalogTarget `json:"targets"`
}

type CatalogTarget struct {
	TargetID string `json:"target_id"`
	Revision string `json:"revision"`
}

// ApplicationReading is the subset needed from a signed application bill.
// The caller must verify each export with the separately trusted audit key.
type ApplicationReading struct {
	Pilot        *PilotEvidence           `json:"pilot,omitempty"`
	Status       string                   `json:"status,omitempty"`
	Version      int                      `json:"version"`
	TenantID     string                   `json:"tenant_id"`
	IdentityID   string                   `json:"identity_id"`
	GeneratedAt  time.Time                `json:"generated_at"`
	Owner        *ReadingOwner            `json:"owner,omitempty"`
	Destination  *ReadingDestination      `json:"destination,omitempty"`
	Current      *LeafEvidence            `json:"current,omitempty"`
	Predecessor  *LeafEvidence            `json:"predecessor,omitempty"`
	Verification *ApplicationVerification `json:"backend_verification,omitempty"`
}

// ReadingDestination is the bound target's most recent delivery receipt.
// The comparison requires both this receipt and separate network readings.
type ReadingDestination struct {
	TargetID    string    `json:"target_id"`
	Revision    string    `json:"revision"`
	Enabled     bool      `json:"enabled"`
	Fingerprint string    `json:"last_delivery_fingerprint"`
	Status      string    `json:"last_delivery_status"`
	At          time.Time `json:"last_delivery_at"`
}

type ReadingOwner struct {
	ID          string `json:"id"`
	Application string `json:"application"`
	Service     string `json:"service"`
	Environment string `json:"environment"`
}

type CatalogComparison struct {
	TenantID      string            `json:"tenant_id"`
	ApplicationID string            `json:"application_id"`
	Source        string            `json:"source"`
	Revision      string            `json:"revision"`
	AsOf          time.Time         `json:"as_of"`
	State         string            `json:"state"`
	Expected      *int              `json:"expected_services"`
	Covered       int               `json:"covered_services"`
	Services      []ServiceCoverage `json:"services"`
	Gaps          []CatalogGap      `json:"gaps"`
}

type ServiceCoverage struct {
	PilotChecks     []PilotCheck      `json:"pilot_checks,omitempty"`
	ClientChecks    []ClientCheck     `json:"client_checks,omitempty"`
	Dependencies    []DependencyCheck `json:"dependencies,omitempty"`
	Change          *ChangeCheck      `json:"change,omitempty"`
	AssetChecks     []AssetCheck      `json:"asset_checks,omitempty"`
	Trace           *TraceCoverage    `json:"trace,omitempty"`
	Service         string            `json:"service"`
	Environment     string            `json:"environment"`
	OwnerID         string            `json:"owner_id"`
	BusinessImpact  string            `json:"business_impact,omitempty"`
	State           string            `json:"state"`
	ExpectedTargets int               `json:"expected_targets"`
	VerifiedTargets int               `json:"verified_targets"`
}

type CatalogGap struct {
	Client      string      `json:"client,omitempty"`
	Dependency  *ServiceRef `json:"dependency,omitempty"`
	AssetKind   string      `json:"asset_kind,omitempty"`
	AssetID     string      `json:"asset_id,omitempty"`
	Source      string      `json:"source,omitempty"`
	Service     string      `json:"service,omitempty"`
	Environment string      `json:"environment,omitempty"`
	IdentityID  string      `json:"identity_id,omitempty"`
	TargetID    string      `json:"target_id,omitempty"`
	Reason      string      `json:"reason"`
}

func present(s string) bool {
	return s != "" && s == strings.TrimSpace(s) && !strings.ContainsRune(s, 0)
}

// Validate checks the independent scope before any live inventory reads.
func (cat ApplicationCatalog) Validate() error {
	_, err := cat.validate()
	return err
}

// A change can restore a predecessor or replace it. Keep those verdicts
// separate even when every listener is reporting the desired certificate.
func (cat ApplicationCatalog) validate() (string, error) {
	if cat.Version != 1 || !present(cat.TenantID) || !present(cat.ApplicationID) || !present(cat.Source) || !present(cat.Revision) ||
		cat.ObservedAt.IsZero() || !cat.ValidUntil.After(cat.ObservedAt) || len(cat.Services) == 0 {
		return "", errors.New("provide a version 1 catalog with tenant, application, source, revision, observation and expiry times and at least one service")
	}
	services := map[[2]string]bool{}
	identities := map[string]bool{}
	direction := ""
	tickets := map[[2]string]bool{}
	remaining := MaxClientChecks
	receipts := map[string]bool{}
	pilots := map[string]bool{}
	for _, s := range cat.Services {
		if err := s.validateChange(tickets); err != nil {
			return "", err
		}
		if err := s.validateAssets(); err != nil {
			return "", err
		}
		if err := s.validateTrace(); err != nil {
			return "", err
		}
		// Validate decoded text, not JSON escaping. A literal backslash
		// followed by u0000 is ordinary text, but jsonb cannot store NUL.
		if strings.ContainsRune(s.OwnerID, 0) || strings.ContainsRune(s.BusinessImpact, 0) {
			return "", errors.New("use an owner ID and business impact without null characters")
		}
		key := [2]string{s.Service, s.Environment}
		if !present(s.Service) || !present(s.Environment) || services[key] {
			return "", fmt.Errorf("missing or repeated service and environment %q", key)
		}
		services[key] = true
		for _, c := range s.Certificates {
			if strings.ContainsRune(c.ReviewID, 0) || strings.ContainsRune(c.Fingerprint, 0) {
				return "", errors.New("use a review ID and fingerprint without null characters")
			}
			if !present(c.IdentityID) || identities[c.IdentityID] {
				return "", fmt.Errorf("missing or repeated certificate identity %q", c.IdentityID)
			}
			identities[c.IdentityID] = true
			if direction == "" {
				direction = c.Direction
			}
			if (direction != "replace" && direction != "rollback") || direction != c.Direction {
				return "", errors.New("use a single change direction, replace or rollback")
			}
			targets := map[string]bool{}
			for _, b := range c.Targets {
				if !present(b.TargetID) || !present(b.Revision) || targets[b.TargetID] {
					return "", fmt.Errorf("identity %q needs distinct target IDs and their revisions", c.IdentityID)
				}
				targets[b.TargetID] = true
			}
			if err := c.validatePilot(pilots); err != nil {
				return "", err
			}
			if err := c.validateClients(targets, receipts, &remaining); err != nil {
				return "", err
			}
		}
	}
	return direction, nil
}

// CompareApplication separately counts services and the listeners they
// require. The result concerns this specific rollout and its supplied
// inventory. Client observations are supplied by the operator. A relay
// observation alone cannot stand in for any named client.
func CompareApplication(now time.Time, cat ApplicationCatalog, reports []ApplicationReading) (CatalogComparison, error) {
	direction, err := cat.validate()
	if err != nil {
		return CatalogComparison{}, err
	}
	byID := map[string]ApplicationReading{}
	for _, r := range reports {
		if r.Version != 1 || r.TenantID != cat.TenantID || !present(r.IdentityID) {
			return CatalogComparison{}, errors.New("invalid evidence version, tenant or identity")
		}
		if _, ok := byID[r.IdentityID]; ok {
			return CatalogComparison{}, fmt.Errorf("multiple reports for identity %q", r.IdentityID)
		}
		byID[r.IdentityID] = r
	}
	goal := "verified"
	if direction == "rollback" {
		goal = "rolled_back"
	}
	out := CatalogComparison{TenantID: cat.TenantID, ApplicationID: cat.ApplicationID, AsOf: now.UTC(), Source: cat.Source, Revision: cat.Revision, State: "unknown", Gaps: []CatalogGap{}}
	switch {
	case now.Before(cat.ObservedAt) || !now.Before(cat.ValidUntil):
		out.Gaps = append(out.Gaps, CatalogGap{Reason: "catalog_stale"})
	case !cat.Complete:
		out.Gaps = append(out.Gaps, CatalogGap{Reason: "catalog_incomplete"})
	default:
		total := len(cat.Services)
		out.Expected = &total
	}
	disputes := cat.conflictingAssets(now)
	for _, svc := range cat.Services {
		coverage := ServiceCoverage{Service: svc.Service, Environment: svc.Environment, OwnerID: svc.OwnerID, BusinessImpact: svc.BusinessImpact, State: "open"}
		start := len(out.Gaps)
		coverage.AssetChecks = svc.assessAssets(now, &out, disputes)
		gap := func(identity, target, why string) {
			out.Gaps = append(out.Gaps, CatalogGap{Service: svc.Service, Environment: svc.Environment, IdentityID: identity, TargetID: target, Reason: why})
		}
		if !present(svc.OwnerID) {
			gap("", "", "owner_unknown")
		}
		if len(svc.Certificates) == 0 {
			gap("", "", "identities_unknown")
		}
		var deliveries []time.Time
		var checked map[[2]string]BackendVerification
		if svc.Trace != nil || svc.hasClients() || svc.hasPilot() {
			checked = make(map[[2]string]BackendVerification)
		}
		for _, cert := range svc.Certificates {
			coverage.ExpectedTargets += len(cert.Targets)
			report, ok := byID[cert.IdentityID]
			delete(byID, cert.IdentityID)
			var started time.Time
			if !ok {
				gap(cert.IdentityID, "", "missing_export")
			} else if reason := report.unavailable(now, cat.ApplicationID, svc, cert); reason != "" {
				gap(cert.IdentityID, "", reason)
			} else {
				started = report.Verification.StartedAt
				if !report.Destination.matches(cert, started) {
					gap(cert.IdentityID, "", "delivery_unconfirmed")
				} else if svc.Change != nil {
					deliveries = append(deliveries, report.Destination.At)
				}
				coverage.VerifiedTargets += compareTargets(now, cat.ObservedAt, cert, *report.Verification, goal, gap, checked)
			}
			if cert.Pilot != nil {
				coverage.PilotChecks = append(coverage.PilotChecks, cat.assessPilot(now, started, cert, report.Pilot, checked, gap))
			}
			if len(cert.Clients) != 0 {
				coverage.ClientChecks = append(coverage.ClientChecks, cat.assessClients(now, started, svc, cert, checked, &out))
			}
		}
		coverage.Change = cat.assessChange(now, svc, deliveries, func(reason string) { gap("", "", reason) })
		if svc.Trace != nil {
			coverage.Trace = svc.assessTrace(now, cat.ObservedAt, checked, gap)
			if start != len(out.Gaps) || out.Expected == nil {
				coverage.Trace.State = "open"
			}
		}
		if start == len(out.Gaps) {
			coverage.State = goal
			out.Covered++
		}
		out.Services = append(out.Services, coverage)
	}
	for _, r := range reports {
		if _, unexpected := byID[r.IdentityID]; unexpected {
			out.Gaps = append(out.Gaps, CatalogGap{IdentityID: r.IdentityID, Reason: "unexpected_identity"})
		}
	}
	cat.applyDependencies(&out)
	if out.Expected != nil {
		out.State = "open"
		if len(out.Gaps) == 0 && out.Covered == *out.Expected {
			out.State = goal
		}
	}
	return out, nil
}

func (r ApplicationReading) unavailable(now time.Time, app string, s CatalogService, c CatalogCertificate) string {
	if r.Status == "retired" || r.Status == "revoked" {
		return "identity_inactive"
	}
	if r.Owner == nil {
		return "owner_unknown"
	}
	if r.Owner.ID != s.OwnerID {
		return "owner_changed"
	}
	if r.Owner.Service != s.Service || r.Owner.Environment != s.Environment || r.Owner.Application != app {
		return "scope_changed"
	}
	v := r.Verification
	if v == nil || !present(c.ReviewID) || v.ReviewID != c.ReviewID {
		return "review_unconfirmed"
	}
	if v.AsOf.IsZero() || v.StartedAt.IsZero() || v.StartedAt.After(v.AsOf) || v.AsOf.After(r.GeneratedAt) || r.GeneratedAt.After(now) || now.Sub(v.AsOf) >= ApplicationObservationLifetime {
		return "stale_export"
	}
	if len(c.Targets) == 0 {
		return "targets_unknown"
	}
	if v.Direction != c.Direction {
		return "different_direction"
	}
	leaf := r.Current
	if leaf == nil || leaf.Status != "active" {
		return "no_active_certificate"
	}
	if c.Direction == "rollback" {
		leaf = r.Predecessor
		if leaf == nil || (leaf.Status != "superseded" && leaf.Status != "active") || v.Previous != leaf.Fingerprint || strings.EqualFold(leaf.Fingerprint, r.Current.Fingerprint) {
			return "predecessor_unconfirmed"
		}
	}
	if !validDigest(c.Fingerprint) || !strings.EqualFold(c.Fingerprint, leaf.Fingerprint) || !strings.EqualFold(c.Fingerprint, v.Fingerprint) || leaf.Evidence != "verified_leaf" {
		return "certificate_unconfirmed"
	}
	if leaf.NotAfter == nil || !now.Before(*leaf.NotAfter) {
		return "certificate_expired"
	}
	return ""
}

func (d *ReadingDestination) matches(c CatalogCertificate, started time.Time) bool {
	if d == nil || !d.Enabled || d.At.IsZero() || d.At.After(started) || !strings.EqualFold(d.Fingerprint, c.Fingerprint) {
		return false
	}
	for _, target := range c.Targets {
		if d.TargetID == target.TargetID && d.Revision == target.Revision {
			if c.Direction == "rollback" {
				return d.Status == "rolled_back"
			}
			return d.Status == "delivered" || d.Status == "verified"
		}
	}
	return false
}

func compareTargets(now, catalogTime time.Time, c CatalogCertificate, v ApplicationVerification, goal string, gap func(string, string, string), checked map[[2]string]BackendVerification) int {
	members := map[string]BackendVerification{}
	for _, b := range v.Backends {
		if _, ok := members[b.TargetID]; ok {
			gap(c.IdentityID, b.TargetID, "duplicate_target")
			continue
		}
		members[b.TargetID] = b
	}
	verified := 0
	for _, want := range c.Targets {
		b, ok := members[want.TargetID]
		delete(members, want.TargetID)
		switch {
		case !ok:
			gap(c.IdentityID, want.TargetID, "missing_target")
		case b.RevisionChanged || want.Revision != b.Revision:
			gap(c.IdentityID, want.TargetID, "revision_changed")
		case b.State != "verified":
			gap(c.IdentityID, want.TargetID, b.State)
		case b.CheckedAt == nil || b.CheckedAt.Before(catalogTime) || b.CheckedAt.Before(v.StartedAt) || b.CheckedAt.After(v.AsOf) || now.Sub(*b.CheckedAt) >= ApplicationObservationLifetime:
			gap(c.IdentityID, want.TargetID, "stale")
		case !present(b.Address) || !present(b.Agent) || !validDigest(b.EvidenceDigest) || !strings.EqualFold(b.ObservedFingerprint, c.Fingerprint):
			gap(c.IdentityID, want.TargetID, "unconfirmed")
		default:
			verified++
			if checked != nil {
				checked[[2]string{c.IdentityID, want.TargetID}] = b
			}
		}
	}
	for _, b := range v.Backends {
		if _, ok := members[b.TargetID]; ok {
			gap(c.IdentityID, b.TargetID, "unexpected_target")
		}
	}
	if v.Expected != len(v.Backends) || v.Verified != verified || v.State != goal {
		gap(c.IdentityID, "", "review_incomplete")
	}
	return verified
}

// DecodeApplicationCatalog applies identical parsing rules online and offline.
// Canonicalization refuses repeated fields and additional documents.
// Go also accepts case-insensitive aliases for struct fields. Restrict the
// spelling of catalog keys before decoding to avoid a second "COMPLETE".
func DecodeApplicationCatalog(raw []byte, dst *ApplicationCatalog) error {
	return decodeReviewDocument(raw, dst)
}

func decodeReviewDocument(raw []byte, dst any) error {
	if _, err := jose.Canonicalize(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var tree any
	if err := json.Unmarshal(raw, &tree); err != nil {
		return err
	}
	if !catalogTextValid(tree) {
		return errors.New("use lowercase catalog field names and text without null characters")
	}
	return nil
}

func catalogTextValid(node any) bool {
	switch value := node.(type) {
	case string:
		return !strings.ContainsRune(value, 0)
	case []any:
		for _, item := range value {
			if !catalogTextValid(item) {
				return false
			}
		}
	case map[string]any:
		for key, item := range value {
			for _, ch := range key {
				if ch != '_' && (ch < 'a' || ch > 'z') {
					return false
				}
			}
			if !catalogTextValid(item) {
				return false
			}
		}
	}
	return true
}
