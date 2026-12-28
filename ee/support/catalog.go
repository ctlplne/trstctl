// SPDX-License-Identifier: LicenseRef-trstctl-EE

// Package support is the catalog of what an Enterprise support contract can
// give. It states no hours and no times: a contract does, and a license alone
// promises none.
package support

import (
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/license"
)

// asContracted stands where only a support contract can give an answer.
const asContracted = "As your support contract states"

// Catalog is attached for the ha_support feature.
func Catalog(mode license.Mode) api.EnterpriseSupportCatalog {
	return api.EnterpriseSupportCatalog{
		Coverage: []api.EnterpriseSupportCoverage{
			{Status: api.SupportContracted, Item: "Support contacts and escalation"},
			{Status: api.SupportContracted, Item: "Response and update targets"},
			{Status: api.SupportContracted, Item: "Deployment and migration reviews"},
			{Status: api.SupportContracted, Item: "Assisted disaster recovery and continuity exercises"},
		},
		Tiers: []api.EnterpriseSupportTier{
			tier("business-hours", "Business-hours support",
				"Named support engineer with security engineering escalation for credential-impacting incidents", mode),
			tier("24x7-production", "Production support",
				"Support engineer and incident commander escalation, with a security engineering bridge for P1 incidents", mode),
		},
		SLATargets: []api.EnterpriseSupportSLATarget{
			target("P1", "Production outage, signer unavailability, active credential compromise, or failed revocation path",
				"Incident commander plus security engineering escalation"),
			target("P2", "Degraded issuance, delayed rotation, connector backlog, or non-critical protocol outage",
				"Support engineer with product engineering escalation when reproduction is confirmed"),
			target("P3", "How-to questions, non-production defects, documentation gaps, and planned upgrade guidance",
				"Support engineer triage"),
		},
		ProfessionalServices: []api.EnterpriseProfessionalService{
			{
				ID:              "deployment-architecture",
				Name:            "Deployment architecture review",
				EngagementModel: "Fixed-scope design review for production rollout",
				Deliverables: []string{
					"Tenant and RLS boundary review",
					"PostgreSQL, NATS JetStream, signer isolation, backup, and disaster-recovery topology review",
					"Production readiness report with required remediations and residual risks",
				},
			},
			{
				ID:              "migration-readiness",
				Name:            "Credential migration readiness",
				EngagementModel: "Project package for PKI, SSH CA, secrets, or workload-identity migration",
				Deliverables: []string{
					"Source inventory and ownership map",
					"Migration wave plan with rollback checkpoints",
					"Operator handoff covering issuance, rotation, revocation, audit, and connector delivery paths",
				},
			},
			{
				ID:              "incident-retainer",
				Name:            "Credential incident retainer",
				EngagementModel: "Pre-arranged response support for credential compromise events",
				Deliverables: []string{
					"Pre-incident access and escalation runbook",
					"Compromise-response tabletop for issuance, revocation, rotation, and audit evidence",
					"Post-incident evidence pack and control-improvement backlog",
				},
			},
		},
	}
}

func tier(id, name, escalation string, mode license.Mode) api.EnterpriseSupportTier {
	return api.EnterpriseSupportTier{
		ID: id, Name: name, Coverage: asContracted, InitialResponseSLA: asContracted, UpdateCadenceSLA: asContracted,
		Escalation: escalation, LicenseMode: mode,
		ContractBoundary: "Needs an Enterprise license and a support contract that names this tier.",
	}
}

func target(severity, appliesTo, escalation string) api.EnterpriseSupportSLATarget {
	return api.EnterpriseSupportSLATarget{
		Severity: severity, AppliesTo: appliesTo, InitialResponseSLA: asContracted, UpdateCadenceSLA: asContracted,
		TargetRestore: asContracted, Escalation: escalation,
	}
}
