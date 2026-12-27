// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestTerraformProviderRoutesStayGeneratedFromOpenAPI(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "sdk", "openapi.json"))
	if err != nil {
		t.Fatalf("read OpenAPI: %v", err)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode OpenAPI: %v", err)
	}
	found := map[string]string{}
	for path, methods := range doc.Paths {
		for method, op := range methods {
			if op.OperationID != "" {
				found[op.OperationID] = method + " " + path
			}
		}
	}
	want := map[string]string{
		"createProfile":     "post " + routeCreateProfilePath,
		"getProfileVersion": "get " + routeGetProfileVersionPath,
		"issuePKISecret":    "post " + routeIssuePKISecretPath,
		"getCertificate":    "get " + routeGetCertificatePath,
		"assignOwnership":   "post " + routeAssignOwnershipPath,
		"createSecret":      "post " + routeCreateSecretPath,
		"getSecret":         "get " + routeGetSecretPath,
		"rotateSecret":      "put " + routeRotateSecretPath,
		"deleteSecret":      "delete " + routeDeleteSecretPath,

		"listProfiles":                     "get " + routeListProfilesPath,
		"getProfileEditApproval":           "get " + routeGetProfileEditApprovalPath,
		"listApprovalRequests":             "get " + routeListApprovalRequestsPath,
		"createOwner":                      "post " + routeCreateOwnerPath,
		"getOwner":                         "get " + routeGetOwnerPath,
		"updateOwner":                      "put " + routeUpdateOwnerPath,
		"deleteOwner":                      "delete " + routeDeleteOwnerPath,
		"listOwners":                       "get " + routeListOwnersPath,
		"createNotificationChannel":        "post " + routeCreateNotificationChannelPath,
		"getNotificationChannel":           "get " + routeGetNotificationChannelPath,
		"updateNotificationChannel":        "put " + routeUpdateNotificationChannelPath,
		"deleteNotificationChannel":        "delete " + routeDeleteNotificationChannelPath,
		"listAccessRoles":                  "get " + routeListAccessRolesPath,
		"defineTenantCustomRole":           "put " + routeDefineTenantCustomRolePath,
		"getConnectorTargetChangeImpact":   "get " + routeGetConnectorTargetChangeImpactPath,
		"listDiscoverySchedules":           "get " + routeListDiscoverySchedulesPath,
		"deleteTenantCustomRole":           "delete " + routeDeleteTenantCustomRolePath,
		"createConnectorTarget":            "post " + routeCreateConnectorTargetPath,
		"getConnectorTarget":               "get " + routeGetConnectorTargetPath,
		"updateConnectorTarget":            "put " + routeUpdateConnectorTargetPath,
		"deleteConnectorTarget":            "delete " + routeDeleteConnectorTargetPath,
		"listConnectorTargets":             "get " + routeListConnectorTargetsPath,
		"listAgents":                       "get " + routeListAgentsPath,
		"listIssuanceRequestIssuers":       "get " + routeListIssuanceRequestIssuersPath,
		"previewEndpointBinding":           "post " + routePreviewEndpointBindingPath,
		"createEndpointBinding":            "post " + routeCreateEndpointBindingPath,
		"getIdentityApplicationView":       "get " + routeGetIdentityApplicationViewPath,
		"listIdentities":                   "get " + routeListIdentitiesPath,
		"closeIdentities":                  "post " + routeCloseIdentitiesPath,
		"createDiscoverySource":            "post " + routeCreateDiscoverySourcePath,
		"updateDiscoverySource":            "put " + routeUpdateDiscoverySourcePath,
		"listDiscoverySources":             "get " + routeListDiscoverySourcesPath,
		"createDiscoverySegment":           "post " + routeCreateDiscoverySegmentPath,
		"listDiscoverySegments":            "get " + routeListDiscoverySegmentsPath,
		"createDiscoverySchedule":          "post " + routeCreateDiscoverySchedulePath,
		"getDiscoverySchedule":             "get " + routeGetDiscoverySchedulePath,
		"pauseDiscoverySchedule":           "post " + routePauseDiscoverySchedulePath,
		"resumeDiscoverySchedule":          "post " + routeResumeDiscoverySchedulePath,
		"retireDiscoverySchedule":          "post " + routeRetireDiscoverySchedulePath,
		"createNotificationRoutingPolicy":  "post " + routeCreateNotificationRoutingPolicyPath,
		"getNotificationRoutingPolicy":     "get " + routeGetNotificationRoutingPolicyPath,
		"updateNotificationRoutingPolicy":  "put " + routeUpdateNotificationRoutingPolicyPath,
		"deleteNotificationRoutingPolicy":  "delete " + routeDeleteNotificationRoutingPolicyPath,
		"listNotificationRoutingPolicies":  "get " + routeListNotificationRoutingPoliciesPath,
		"previewNotificationRoutingPolicy": "post " + routePreviewNotificationRoutingPolicyPath,
	}
	for opID, route := range want {
		if found[opID] != route {
			t.Errorf("%s route = %q, want %q", opID, found[opID], route)
		}
	}
	if len(terraformProviderOperationIDs) != len(want) {
		t.Fatalf("generated operation id count = %d, want %d", len(terraformProviderOperationIDs), len(want))
	}
}
