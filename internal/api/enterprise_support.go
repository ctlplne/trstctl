// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"

	"trstctl.com/trstctl/internal/license"
)

const enterpriseSupportCapability = "CAP-MODEL-04"

// EnterpriseSupportUnlicensed is what the support posture says when no license
// attached the catalog of contracted support.
const EnterpriseSupportUnlicensed = "Contracted support, response targets and professional services come with an Enterprise license. Public fixes, backups, restores and recovery need none."

// EnterpriseSupportCatalog is the contracted support an Enterprise license
// offers. Core reports the posture; the catalog is attached from outside.
type EnterpriseSupportCatalog struct {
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
	SupportTiers         []EnterpriseSupportTier         `json:"support_tiers"`
	SLATargets           []EnterpriseSupportSLATarget    `json:"sla_targets"`
	ProfessionalServices []EnterpriseProfessionalService `json:"professional_services"`
	EvidenceRefs         []string                        `json:"evidence_refs"`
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
		ContractBoundary:     "Commercial support terms control legal SLA credits and named contacts; this served endpoint exposes the product posture and standard package catalog.",
		EvidenceRefs: []string{
			"internal/license/license.go: FeatureHASupport",
			"internal/api/enterprise_support.go: CAP-MODEL-04",
			"docs/editions.md: ha_support",
			"docs/features/platform-and-api.md: Enterprise support",
		},
	}
	if catalog == nil {
		status.ContractBoundary = EnterpriseSupportUnlicensed
		return status
	}
	offered := catalog(mode)
	status.SupportTiers, status.SLATargets, status.ProfessionalServices = offered.Tiers, offered.SLATargets, offered.ProfessionalServices
	return status
}
