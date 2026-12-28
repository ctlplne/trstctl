// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Owners and agents are records with permissions of their own (owners:read, agents:read).
// An answer of another route that names one of them has to leave the name out for a
// reader without the permission. This walks every answer of the API contract and lists the
// fields that can name an owner or an agent. A new one fails here until somebody says
// which it is, so that it cannot be forgotten.

// namesAPerson matches the names of the fields that name an owner or an agent.
var namesAPerson = regexp.MustCompile(`^(owner|owners|agent|primary_owner|backup_owner)$|(owner|agent)(_common)?_(name|email)$|^(verification_agent|last_executed_by_agent|executed_by_agent|owner_display)$`)

// withheldWithoutTheRight lists the answers whose handler leaves the names out, or whose
// route asks for the right to read them. A field is added here only with the code that
// withholds it and a test of that code.
var withheldWithoutTheRight = map[string]string{
	"acceptExpiryNotice owner_email":                   "notification_visibility.go and nameNotificationOwners",
	"acceptExpiryNotice owner_name":                    "notification_visibility.go and nameNotificationOwners",
	"createPolicyRelease change_set.owners":            "ee/policyfleet: left out without owners:read",
	"getPolicyRelease change_set.owners":               "ee/policyfleet: left out without owners:read",
	"listEstateItems items.owner":                      "ee/estate: left out without owners:read",
	"listPolicyReleases items.change_set.owners":       "ee/policyfleet: left out without owners:read",
	"publishPolicyRelease change_set.owners":           "ee/policyfleet: left out without owners:read",
	"endMigrationRun waiting.agent_name":               "migrationWaits (withholdAgent)",
	"getOrderedRolloutRun waiting.agent":               "orderedRolloutRunView (withholdRolloutAgent)",
	"leaveOutOrderedRolloutUnit waiting.agent":         "orderedRolloutRunView (withholdRolloutAgent)",
	"previewOrderedRollout host_permissions.agent":     "orderedRolloutPermissions: left out without agents:read, with the entry",
	"pauseOrderedRolloutRun waiting.agent":             "orderedRolloutRunView (withholdRolloutAgent)",
	"resumeOrderedRolloutRun waiting.agent":            "orderedRolloutRunView (withholdRolloutAgent)",
	"retryOrderedRolloutRun waiting.agent":             "orderedRolloutRunView (withholdRolloutAgent)",
	"takeBackOrderedRolloutRun waiting.agent":          "orderedRolloutRunView (withholdRolloutAgent)",
	"listOrderedRolloutRuns items.waiting.agent":       "orderedRolloutRunView (withholdRolloutAgent)",
	"getCertificateReport items.owner":                 "the route also requires owners:read",
	"getHomeAttention agents_to_replace.agent_name":    "getHomeAttention leaves the whole part out without agents:read",
	"getIdentityApplicationView owner":                 "identityApplicationView reads the owner only with owners:read",
	"getMigrationRun waiting.agent_name":               "migrationWaits (withholdAgent)",
	"getNotification owner_email":                      "notification_visibility.go and nameNotificationOwners",
	"getNotification owner_name":                       "notification_visibility.go and nameNotificationOwners",
	"handOffExpiryNotice owner_email":                  "notification_visibility.go and nameNotificationOwners",
	"handOffExpiryNotice owner_name":                   "notification_visibility.go and nameNotificationOwners",
	"handOverIdentities items.destination.agent":       "the hand-over answers: handOverItems and handOverDestination",
	"handOverIdentities items.owner":                   "the hand-over answers: handOverItems and handOverDestination",
	"listHandedOverIdentities items.destination.agent": "the hand-over answers: handOverItems and handOverDestination",
	"listHandedOverIdentities items.owner":             "the hand-over answers: handOverItems and handOverDestination",
	"listMigrationRuns items.waiting.agent_name":       "migrationWaits (withholdAgent)",
	"listNotifications items.owner_email":              "notification_visibility.go and nameNotificationOwners",
	"listNotifications items.owner_name":               "notification_visibility.go and nameNotificationOwners",
	"listNotifications next_reply.owner_email":         "notification_visibility.go and nameNotificationOwners",
	"listNotifications next_reply.owner_name":          "notification_visibility.go and nameNotificationOwners",
	"markNotificationRead owner_email":                 "notification_visibility.go and nameNotificationOwners",
	"markNotificationRead owner_name":                  "notification_visibility.go and nameNotificationOwners",
	"pauseMigrationRun waiting.agent_name":             "migrationWaits (withholdAgent)",
	"previewFleetReissuance sites.owner_name":          "compromiseEstate leaves the names out without owners:read",
	"requeueNotification owner_email":                  "notification_visibility.go and nameNotificationOwners",
	"requeueNotification owner_name":                   "notification_visibility.go and nameNotificationOwners",
	"resolveExpiryNotice owner_email":                  "notification_visibility.go and nameNotificationOwners",
	"resolveExpiryNotice owner_name":                   "notification_visibility.go and nameNotificationOwners",
	"resumeMigrationRun waiting.agent_name":            "migrationWaits (withholdAgent)",
	"rollbackMigrationRun waiting.agent_name":          "migrationWaits (withholdAgent)",
	"startMigrationRun waiting.agent_name":             "migrationWaits (withholdAgent)",
	"takeBackIdentities items.destination.agent":       "the hand-over answers: handOverItems and handOverDestination",
	"takeBackIdentities items.owner":                   "the hand-over answers: handOverItems and handOverDestination",
}

// shownWithTheRoute lists the fields that whoever may call the route reads today. Nothing
// is added here: a new field that names an owner or an agent is withheld instead.
var shownWithTheRoute = []string{
	"acceptOwnerRemediationAction action.owner_email",
	"acceptOwnerRemediationAction action.owner_name",
	"addSecretProjectEnvironment environments.secrets.owner",
	"addSecretProjectEnvironment owner",
	"addSecretProjectEnvironment owner_resources.owners",
	"applyChangeSet rollback.owners",
	"askOwnerRoles owners",
	"closePQCMigrationCampaign owner",
	"compareApplicationEstate identities.backend_verification.backends.agent",
	"compareApplicationEstate identities.owner",
	"compareApplicationEstate identities.owner_name",
	"createNotificationRoutingPolicy owner_email",
	"createSecretProject environments.secrets.owner",
	"createSecretProject owner",
	"createSecretProject owner_resources.owners",
	"deleteSecretProjectMember environments.secrets.owner",
	"deleteSecretProjectMember owner",
	"deleteSecretProjectMember owner_resources.owners",
	"dispositionPQCMigrationFinding owner",
	"draftChangeSet change_set.owners",
	"exportCryptoReadiness dataset.items.actions.owner",
	"exportCryptoReadiness dataset.items.owners",
	"exportPrivacySubject owners",
	"exportSelectedCertificates certificates.owner_email",
	"exportSelectedCertificates certificates.owner_name",
	"getApplicationEstate identities.backend_verification.backends.agent",
	"getApplicationEstate identities.owner",
	"getApplicationEstate identities.owner_name",
	"getCertificate key_observations.agent",
	"getCertificate renewal_waits.agent_name",
	"getCertificate revocation_observations.observed_by_agent_name",
	"getCertificateAssuranceRecord record.owner",
	"getCertificateAssuranceRecord record.verifications.agent",
	"getCertificateByFingerprint key_observations.agent",
	"getCertificateByFingerprint renewal_waits.agent_name",
	"getCertificateByFingerprint revocation_observations.observed_by_agent_name",
	"getComplianceEvidencePack adcs.observations.agent_name",
	"getComplianceEvidencePack crypto_readiness.items.actions.owner",
	"getComplianceEvidencePack crypto_readiness.items.owners",
	"getCryptoRiskReport items.owners",
	"getCustomerAssuranceReport credentials.expiring_soonest.owner",
	"getCustomerAssuranceReport inventory.unowned.owner",
	"getEndpointVerification agent_common_name",
	"getHomeAttention renewals_waiting.agent_name",
	"getIdentityApplicationView backend_verification.backends.agent",
	"getIdentityDeploymentEvidence certificate.key_observations.agent",
	"getIdentityDeploymentEvidence certificate.renewal_waits.agent_name",
	"getIdentityDeploymentEvidence certificate.revocation_observations.observed_by_agent_name",
	"getIdentityIssuanceResult certificate.key_observations.agent",
	"getIdentityIssuanceResult certificate.renewal_waits.agent_name",
	"getIdentityIssuanceResult certificate.revocation_observations.observed_by_agent_name",
	"getLifecycleAutomationPlan items.owner_name",
	"getNotificationRoutingPolicy owner_email",
	"getPQCMigrationCampaign owner",
	"getPrivacyCatalog items.owner",
	"getSSHFleet host_trust.hosts.agent",
	"getSSHKRLFleet hosts.agent",
	"getScaleOrchestration hot_path_slos.owner",
	"getSecretProject environments.secrets.owner",
	"getSecretProject owner",
	"getSecretProject owner_resources.owners",
	"graphCryptoReadiness items.actions.owner",
	"graphCryptoReadiness items.owners",
	"ingestCertificate key_observations.agent",
	"ingestCertificate renewal_waits.agent_name",
	"ingestCertificate revocation_observations.observed_by_agent_name",
	"listCBOMAssets tls_coverage.owner",
	"listCertificates items.key_observations.agent",
	"listCertificates items.renewal_waits.agent_name",
	"listCertificates items.revocation_observations.observed_by_agent_name",
	"listConnectorCatalog relay_plugins.agent_name",
	"listContextualRiskPriorities priorities.components.owner",
	"listEndpointKeyCustody items.last_executed_by_agent",
	"listEndpointVerifications items.agent_common_name",
	"listEnrollmentDiagnostics items.verification_agent",
	"listIssuerMoveSites items.agent_name",
	"listNHIExposurePosture findings.reachability.endpoints.agent",
	"listNotificationRoutingPolicies items.owner_email",
	"listOwnerRemediationActions items.owner_email",
	"listOwnerRemediationActions items.owner_name",
	"listOwnerRoleRequests items.owner_name",
	"listOwnershipAttribution items.owner",
	"listPQCMigrationCampaigns items.owner",
	"listRevocationCaches items.agent_name",
	"listRevocationHealth items.observed_by_agent_name",
	"listRiskScores credentials.components.owner",
	"listSPIFFEHosts host_entries.agent",
	"listSPIFFEHosts host_entries.last_certificate.agent",
	"listSecretProjects items.environments.secrets.owner",
	"listSecretProjects items.owner",
	"listSecretProjects items.owner_resources.owners",
	"listSwitchingImportRows items.owner_email",
	"offboardAgent agent",
	"previewBrokerAgentWithdrawal agent",
	"previewEndpointBindingBatch items.agent_name",
	"previewIdentityTransition owner_name",
	"previewIssuanceRequest owner_name",
	"previewIssuerMove items.agent_name",
	"previewNotificationRouting matched_policy.owner_email",
	"previewNotificationRoutingPolicy owner_email",
	"previewSecretPromotion items.owner_name",
	"previewSwitchingImport items.owner_email",
	"previewSwitchingImport items.owner_name",
	"previewSwitchingImport owners",
	"putSecretProjectMember environments.secrets.owner",
	"putSecretProjectMember owner",
	"putSecretProjectMember owner_resources.owners",
	"qualifySPIFFE host_entries.agent",
	"qualifySPIFFE host_entries.last_certificate.agent",
	"registerBrokerAgent agent",
	"releaseBrokerAgent agent",
	"renameSecretProject environments.secrets.owner",
	"renameSecretProject owner",
	"renameSecretProject owner_resources.owners",
	"renameSecretProjectEnvironment environments.secrets.owner",
	"renameSecretProjectEnvironment owner",
	"renameSecretProjectEnvironment owner_resources.owners",
	"revokeAgentCertificate agent",
	"setPQCMigrationCampaignReadiness owner",
	"startCBOMScan tls_coverage.owner",
	"startCryptoReadinessAction owner",
	"startPQCMigrationCampaign owner",
	"updateNotificationRoutingPolicy owner_email",
	"updatePQCMigrationCampaign owner",
}

func TestEveryAnswerThatNamesAnOwnerOrAnAgentIsAccountedFor(t *testing.T) {
	raw, err := os.ReadFile("testdata/openapi.golden.json") // TestOpenAPIGolden keeps it current
	if err != nil {
		t.Fatal(err)
	}
	var contract struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]contractSchema `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &contract); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	var walk func(s contractSchema, operation, path string, seen []string)
	walk = func(s contractSchema, operation, path string, seen []string) {
		if name, ok := strings.CutPrefix(s.Ref, "#/components/schemas/"); ok {
			if !slices.Contains(seen, name) {
				walk(contract.Components.Schemas[name], operation, path, append(seen, name))
			}
			return
		}
		for name, property := range s.Properties {
			if namesAPerson.MatchString(name) {
				found[operation+" "+path+name] = true
			}
			walk(property, operation, path+name+".", seen)
		}
		if s.Items != nil {
			walk(*s.Items, operation, path, seen)
		}
		for _, one := range slices.Concat(s.OneOf, s.AnyOf, s.AllOf) {
			walk(one, operation, path, seen)
		}
		var values contractSchema
		if json.Unmarshal(s.AdditionalProperties, &values) == nil {
			walk(values, operation, path+"*.", seen)
		}
	}
	for _, methods := range contract.Paths {
		for _, rawOperation := range methods {
			var operation struct {
				OperationID string `json:"operationId"`
				Responses   map[string]struct {
					Content map[string]struct {
						Schema contractSchema `json:"schema"`
					} `json:"content"`
				} `json:"responses"`
			}
			if json.Unmarshal(rawOperation, &operation) != nil {
				continue // a path carries more than operations
			}
			for code, response := range operation.Responses {
				for _, content := range response.Content {
					if strings.HasPrefix(code, "2") {
						walk(content.Schema, operation.OperationID, "", nil)
					}
				}
			}
		}
	}
	for field := range found {
		if _, ok := withheldWithoutTheRight[field]; !ok && !slices.Contains(shownWithTheRoute, field) {
			t.Errorf("%q can name an owner or an agent: withhold the name without owners:read or agents:read "+
				"(applicationSectionAllowed) and add the field to withheldWithoutTheRight", field)
		}
	}
	for field := range withheldWithoutTheRight {
		if !found[field] {
			t.Errorf("%q is listed as withheld and is not in the contract", field)
		}
	}
	for _, field := range shownWithTheRoute {
		if !found[field] {
			t.Errorf("%q is listed as shown and is not in the contract", field)
		}
	}
}

type contractSchema struct {
	Ref                  string                    `json:"$ref"`
	Type                 string                    `json:"type"`
	Properties           map[string]contractSchema `json:"properties"`
	Items                *contractSchema           `json:"items"`
	OneOf                []contractSchema          `json:"oneOf"`
	AnyOf                []contractSchema          `json:"anyOf"`
	AllOf                []contractSchema          `json:"allOf"`
	AdditionalProperties json.RawMessage           `json:"additionalProperties"`
}
