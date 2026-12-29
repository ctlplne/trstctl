// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// The assembled server is attached before optional services are initialized.
// A non-nil wrapper must not advertise a broker, a broker extension or a TSA
// that this tenant cannot use.
type mcpRuntimeBroker struct {
	PAMService
	PAMDiscoveryService
	ready bool
}

func (s *mcpRuntimeBroker) PAMAvailable() bool { return s.ready }

type mcpRuntimeTSA struct{ TSACertificateManager }

func (mcpRuntimeTSA) TSACertificatesAvailable(tenantID string) bool { return tenantID == "served" }

func TestMCPRuntimeDependencyCatalog(t *testing.T) {
	broker := &mcpRuntimeBroker{}
	api := &API{pam: broker, tsaCertificates: mcpRuntimeTSA{}}
	check := func(op, tenant string, want bool) {
		t.Helper()
		ok, reason := api.runtimeRouteAvailability(route{opID: op}, tenant)
		if ok != want || ok != (reason == "") {
			t.Errorf("%s availability = %t (%q) for %s, want %t", op, ok, reason, tenant, want)
		}
	}
	for _, op := range []string{
		"listPAMTargets", "listPAMDiscoverySources", "listPAMDiscoveryRuns", "listPAMDiscoveredAccounts",
		"listPAMImportedAccounts", "listPAMTemplates", "listPAMAccountFlags", "listPAMSignIns", "listPAMCheckouts",
		"listPAMAutoApprovalRules", "listPAMWindowsLocalAccountHosts", "listPAMGatewayPools", "listPAMFolders",
		"listPAMEmergencyResponders", "listPAMEmergencyGrants", "registerPAMTarget", "runPAMDiscovery",
		"listAuditArchives", "downloadAuditArchive", "listSlackChannels", "listSlackLinks", "listManagedKeys",
		"getManagedKey", "listStaticSecretRotations", "getStaticSecretRotation", "listAWSHoneyTokens",
		"listTSACertificates", "rotateTSACertificate", "revokeTSACertificate",
	} {
		check(op, "other", false)
	}
	// Status and setup guidance must remain reachable when disabled.
	for _, op := range []string{"getManagedKeyCustody", "previewManagedKeyGeneration", "getSlackApp", "listOwners"} {
		check(op, "other", true)
	}
	broker.ready = true
	check("listPAMTargets", "served", true)
	check("listPAMDiscoveryRuns", "served", true)
	check("listPAMCheckouts", "served", false)
	check("listTSACertificates", "served", true)
	check("listTSACertificates", "other", false)
}

type mcpRuntimeDependents struct {
	*mcpRuntimeBroker
	PAMServiceDependentDiscoveryService
}

func TestMCPRuntimeDependentRotationCatalog(t *testing.T) {
	broker := &mcpRuntimeBroker{}
	extension := &mcpRuntimeDependents{mcpRuntimeBroker: broker}
	api := &API{}
	check := func(want bool) {
		t.Helper()
		for _, op := range []string{"openPAMServiceDependentReview", "previewPAMServiceDependentRotation"} {
			ok, reason := api.runtimeRouteAvailability(route{opID: op}, "served")
			if ok != want || ok != (reason == "") {
				t.Errorf("%s availability = %t (%q), want %t", op, ok, reason, want)
			}
		}
	}
	check(false)
	api.secrets = &secretsService{}
	check(false)
	api.pam = extension
	check(false) // wrapper exists before the broker starts
	broker.ready = true
	api.pam = broker
	check(false) // broker lacks dependent discovery
	api.pam = extension
	check(true)
	api.secrets = nil
	check(false)
	// Existing inventory still belongs to PAM even if secret storage is off.
	if ok, reason := api.runtimeRouteAvailability(route{opID: "listPAMServiceDependentHosts"}, "served"); !ok || reason != "" {
		t.Errorf("dependent inventory availability = %t (%q), want true", ok, reason)
	}
}
