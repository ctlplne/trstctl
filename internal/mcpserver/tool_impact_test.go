// SPDX-License-Identifier: BUSL-1.1

package mcpserver

import "testing"

func TestMCPImpactFollowsRegisteredOperation(t *testing.T) {
	routes := []RESTTool{
		{OperationID: "listOwners", Method: "GET", Path: "/api/v1/owners"},
		{OperationID: "createOwner", Method: "POST", Path: "/api/v1/owners", Mutation: true},
		{OperationID: "deleteOwner", Method: "DELETE", Path: "/api/v1/owners/{id}", Mutation: true},
		{OperationID: "purgeDeletedSecret", Method: "DELETE", Path: "/api/v1/secrets/{name}", Mutation: true},
		{OperationID: "deleteTransitKey", Method: "POST", Path: "/api/v1/transit/{id}/delete", Mutation: true},
		{OperationID: "replaceSecretScopedSync", Method: "PUT", Path: "/api/v1/sync/{id}", Mutation: true},
		{OperationID: "createDiscoverySource", Method: "POST", Path: "/api/v1/discovery/sources", Mutation: true},
		{OperationID: "newOperation", Method: "POST", Path: "/api/v1/new", Mutation: true},
	}
	s := New("tenant", nil, nil, nil, nil, "lab", WithRESTTools(routes, true), WithWriteTools(), WithEvidenceTools(map[string]string{"query_credentials": "identity inventory"}))
	for name, want := range map[string]Impact{
		"rest_list_owners": Read, "query_credentials": Read,
		"rest_create_owner": Change, "issue_certificate": Change, "rotate_certificate": Change,
		"rest_delete_owner": Destructive, "rest_purge_deleted_secret": Destructive,
		"rest_delete_transit_key": Destructive, "rest_replace_secret_scoped_sync": Destructive,
		"rest_new_operation": Destructive, "rest_create_discovery_source": Destructive,
	} {
		got, ok := s.Impact(name)
		if !ok || got != want || s.IsWriteTool(name) != (got != Read) {
			t.Errorf("impact of %q = %q, registered %v, want %q", name, got, ok, want)
		}
	}
	readonly := New("tenant", nil, nil, nil, nil, "lab", WithRESTTools(routes, false))
	for _, name := range []string{"rest_delete_owner", "issue_certificate", "missing"} {
		if _, ok := readonly.Impact(name); ok {
			t.Errorf("impact reported for an unavailable tool %q", name)
		}
	}
	for _, route := range []RESTTool{
		{OperationID: "createOwner", Method: "DELETE", Path: "/api/v1/owners", Mutation: true},
		{OperationID: "createOwner", Method: "POST", Path: "/api/v1/other", Mutation: true},
		{OperationID: "createOwner", Method: "DELETE", Path: "/api/v1/owners/{id}"},
	} {
		if route.Impact() != Destructive {
			t.Errorf("unexpected operation reused a low-impact classification: %s %s", route.Method, route.Path)
		}
	}
}
