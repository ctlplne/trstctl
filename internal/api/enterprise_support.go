// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"

	"trstctl.com/trstctl/internal/license"
)

const enterpriseSupportCapability = "CAP-MODEL-04"

// EnterpriseSupportUnlicensed is what the support posture says when no license
// attached the catalog of contracted support.
const EnterpriseSupportUnlicensed = "Contracted support and professional services need an Enterprise license. Public fixes, backups, restores and recovery need none."

// EnterpriseSupportCatalog is what a support contract can give with an
// Enterprise license. Core reports the posture; the catalog is attached from
// outside.
type EnterpriseSupportCatalog struct {
	Coverage             []EnterpriseSupportCoverage
	Tiers                []EnterpriseSupportTier
	SLATargets           []EnterpriseSupportSLATarget
	ProfessionalServices []EnterpriseProfessionalService
}

// EnterpriseSupportCatalogSource returns the catalog as it stands under the
// license's current mode.
type EnterpriseSupportCatalogSource func(license.Mode) EnterpriseSupportCatalog

// WithEnterpriseSupportCatalog attaches the licensed catalog.
func WithEnterpriseSupportCatalog(source EnterpriseSupportCatalogSource) Option {
	return func(c *config) { c.supportCatalog = source }
}

type enterpriseSupportStatus struct {
	Served               bool                            `json:"served"`
	Capability           string                          `json:"capability"`
	Tier                 license.Tier                    `json:"tier"`
	LicenseState         license.State                   `json:"license_state"`
	SupportMode          license.Mode                    `json:"support_mode"`
	LicenseFeature       license.Feature                 `json:"license_feature"`
	ContractBoundary     string                          `json:"contract_boundary"`
	Coverage             []EnterpriseSupportCoverage     `json:"coverage"`
	SupportTiers         []EnterpriseSupportTier         `json:"support_tiers"`
	SLATargets           []EnterpriseSupportSLATarget    `json:"sla_targets"`
	ProfessionalServices []EnterpriseProfessionalService `json:"professional_services"`
	EvidenceRefs         []string                        `json:"evidence_refs"`
}

// The four words for what support covers: what everybody gets, what only a
// contract gives, what a test in the repository proves, and what nobody gets.
const (
	SupportOffered     = "offered"
	SupportContracted  = "contracted"
	SupportEvidenced   = "evidenced"
	SupportUnavailable = "unavailable"
)

// EnterpriseSupportCoverage is one line of the support entitlement.
type EnterpriseSupportCoverage struct {
	Status string `json:"status"`
	Item   string `json:"item"`
}

// supportCoverage is what holds for every installation, license or not.
func supportCoverage() []EnterpriseSupportCoverage {
	return []EnterpriseSupportCoverage{
		{Status: SupportOffered, Item: "Fixes and security fixes in the newest release"},
		{Status: SupportOffered, Item: "Backup, restore, a rehearsal copy and self-service recovery"},
		{Status: SupportOffered, Item: "Private reporting of security problems"},
		{Status: SupportEvidenced, Item: "A full backup restores into an empty installation that issues again, tested on every change"},
		{Status: SupportEvidenced, Item: "The platforms, database and browsers in the supported releases page are tested by the repository's checks"},
		{Status: SupportUnavailable, Item: "Fixes for older releases"},
		{Status: SupportUnavailable, Item: "Guaranteed response or restore times"},
		{Status: SupportUnavailable, Item: "A product certification"},
	}
}

type EnterpriseSupportTier struct {
	ID                 string       `json:"id"`
	Name               string       `json:"name"`
	Coverage           string       `json:"coverage"`
	InitialResponseSLA string       `json:"initial_response_sla"`
	UpdateCadenceSLA   string       `json:"update_cadence_sla"`
	Escalation         string       `json:"escalation"`
	LicenseMode        license.Mode `json:"license_mode"`
	ContractBoundary   string       `json:"contract_boundary"`
}

type EnterpriseSupportSLATarget struct {
	Severity           string `json:"severity"`
	AppliesTo          string `json:"applies_to"`
	InitialResponseSLA string `json:"initial_response_sla"`
	UpdateCadenceSLA   string `json:"update_cadence_sla"`
	TargetRestore      string `json:"target_restore"`
	Escalation         string `json:"escalation"`
}

type EnterpriseProfessionalService struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	EngagementModel string   `json:"engagement_model"`
	Deliverables    []string `json:"deliverables"`
}

func (a *API) getEnterpriseSupportStatus(w http.ResponseWriter, _ *http.Request) {
	a.writeJSON(w, http.StatusOK, buildEnterpriseSupportStatus(a.licenseManager(), a.supportCatalog))
}

func buildEnterpriseSupportStatus(mgr *license.Manager, catalog EnterpriseSupportCatalogSource) enterpriseSupportStatus {
	if mgr == nil {
		mgr = license.Community()
	}
	mode := mgr.Mode(license.FeatureHASupport)
	status := enterpriseSupportStatus{
		// Empty, not null: the schema declares arrays.
		SupportTiers: []EnterpriseSupportTier{}, SLATargets: []EnterpriseSupportSLATarget{},
		ProfessionalServices: []EnterpriseProfessionalService{},
		Served:               true,
		Capability:           enterpriseSupportCapability,
		Tier:                 mgr.Tier(),
		LicenseState:         mgr.State(),
		SupportMode:          mode,
		LicenseFeature:       license.FeatureHASupport,
		Coverage:             supportCoverage(),
		ContractBoundary:     "Your support contract sets response times, contacts and remedies. This product promises none of them.",
		EvidenceRefs: []string{
			"internal/license/license.go: FeatureHASupport",
			"internal/api/enterprise_support.go: CAP-MODEL-04",
			"docs/editions.md: ha_support",
			"docs/supported-releases.md",
		},
	}
	if catalog == nil {
		status.ContractBoundary = EnterpriseSupportUnlicensed
		return status
	}
	offered := catalog(mode)
	status.Coverage = append(status.Coverage, offered.Coverage...)
	status.SupportTiers, status.SLATargets, status.ProfessionalServices = offered.Tiers, offered.SLATargets, offered.ProfessionalServices
	return status
}
