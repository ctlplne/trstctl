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
