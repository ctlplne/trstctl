// SPDX-License-Identifier: BUSL-1.1

package license

// Display names for the edition ledger (A253): the docs render tiers, features
// and rights from these, so a page cannot name an edition's contents
// differently from the table that licenses them.

// TierDisplay is a tier's name as the docs print it.
func TierDisplay(t Tier) string {
	switch t {
	case TierCommunity:
		return "Free"
	case TierEnterprise:
		return "Enterprise"
	case TierProvider:
		return "Provider / MSP"
	}
	return string(t)
}

// Tiers is every tier, Free first.
func Tiers() []Tier { return []Tier{TierCommunity, TierEnterprise, TierProvider} }

var featureDisplay = map[Feature]string{
	FeatureFIPS:               "FIPS artifact posture",
	FeatureHASupport:          "HA support",
	FeatureBYOK:               "BYOK",
	FeatureGovernance:         "governance",
	FeatureEnterpriseSSO:      "tenant SAML/LDAP/SCIM (Enterprise SSO)",
	FeatureAuditCompliance:    "audit anchoring, retention and compliance packaging",
	FeaturePAMRecordingSearch: "search across session recordings",
	FeatureEstateCBOM:         "one CBOM across several installations",
	FeatureCMDBSync:           "continuous ServiceNow configuration database sync",
	FeaturePAMCases:           "cases for privileged access",
	FeatureAccessCampaigns:    "recurring access reviews",
	FeaturePolicyFleet:        "central policy for several installations",
	FeatureADCSForests:        "migration across several Active Directory forests",
	FeatureApplianceHSM:       "Keys in an appliance's HSM",
	FeatureProviderPlane:      "Provider plane",
	FeatureMetering:           "metering",
	FeatureWhiteLabel:         "white label",
	FeatureSiloedIsolation:    "siloed isolation",
}

// FeatureDisplay is a feature's name as the docs print it.
func FeatureDisplay(f Feature) string {
	if name, ok := featureDisplay[f]; ok {
		return name
	}
	return string(f)
}

var rightDisplay = map[Right]string{
	RightSelfHost:       "self-host",
	RightManagedService: "operate as a managed service",
	RightResale:         "resell",
}

// RightDisplay is a use right's name as the docs print it.
func RightDisplay(r Right) string {
	if name, ok := rightDisplay[r]; ok {
		return name
	}
	return string(r)
}

// CoreFamilies are the patent-pending families and post-quantum cryptography:
// core code that attaches in every build (cmd/trstctl/attach_families.go) and
// takes no license gate.
func CoreFamilies() []string {
	return []string{"PCAS", "AGID", "XREC", "VDEC", "PQC"}
}

// ArtifactOnly reports a feature that is a property of the build. No license
// switches it, so it is neither refused without one nor changed when one ends.
func ArtifactOnly(f Feature) bool { return f == FeatureFIPS }

// featureLapse says what stays when a license ends. Each entry completes the
// sentence "after the grace period, …" and is printed on the feature's page.
var featureLapse = map[Feature]string{
	FeatureHASupport:          "federation goes on replicating and the support catalog is shown read-only.",
	FeatureBYOK:               "keys that are already in an HSM or a KMS keep signing, renewing and revoking, and no new one is made there.",
	FeatureGovernance:         "misuse detection goes on and its findings stay readable.",
	FeatureEnterpriseSSO:      "SAML and LDAP sign-in keep working, so that nobody is locked out. SCIM can still remove people and rights; it cannot add them.",
	FeatureAuditCompliance:    "schedules that are running, anchoring, retention and legal holds go on, but no schedule is added or resumed and no run is queued again.",
	FeaturePAMRecordingSearch: "search keeps working, because it only reads.",
	FeatureEstateCBOM:         "you can still read, export and verify what was collected, and end and remove it, but nothing new is collected or imported.",
	FeatureCMDBSync:           "nothing more is written to ServiceNow. You can still read every record, keep a value, and switch instances off or remove them.",
	FeaturePAMCases:           "cases that exist can be read, finished and exported, but no case is opened and no session, person or hold is added through a case.",
	FeatureAccessCampaigns:    "open rounds are finished, read and exported, but no new round, delegation or exception starts.",
	FeaturePolicyFleet:        "a rollout that is running can be finished, stopped or taken back, and a site can still leave its center, but no release is published, no site is added and no rollout starts.",
	FeatureADCSForests:        "what was read of each forest, the plan and the evidence stay readable, and a group that has started can be finished or put back, but no forest is added and no new group starts.",
	FeatureApplianceHSM:       "installed certificates keep working, can be rolled back and have their old keys removed, but no new renewal with a key in an HSM starts.",
	FeatureProviderPlane:      "the Provider console only reads. Each customer's own sign-in and its control over provider access keep working.",
	FeatureMetering:           "usage is still counted and its evidence stays readable.",
	FeatureWhiteLabel:         "brands that are set stay in use and cannot be changed.",
	FeatureSiloedIsolation:    "customers that are isolated stay isolated.",
}

// FeatureLapse is what stays of a feature when its license ends.
func FeatureLapse(f Feature) string { return featureLapse[f] }

// FreeCommitments is what needs no license, in the words that the editions page
// and the editions API print. Nothing here may be called licensed anywhere.
func FreeCommitments() []string {
	return []string{
		"certificate issuance, renewal, revocation and every enrollment protocol",
		"the KMIP server",
		"OIDC sign-in for people and workloads",
		"all reporting about the cryptography of one installation, the CBOM included",
		"AD CS discovery, template modernization and migration inside one forest",
		"every connector for an organization's own systems",
		"opening, replaying, verifying, exporting and holding session recordings",
		"upgrading a fleet of agents",
		"custom roles, invited accounts and passkeys",
		"audit export and the audit feeds to Splunk and Sentinel",
		"incident remediation",
		"backup and restore",
		"tenant isolation and the offline license verifier",
	}
}
