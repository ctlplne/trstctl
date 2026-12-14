// SPDX-License-Identifier: BUSL-1.1

package mcpserver

import (
	"slices"
	"testing"
)

func TestMCPWriteRegistrationPreservesRESTMetadata(t *testing.T) {
	routes := WithRESTTools([]RESTTool{
		{OperationID: "createOwner", Method: "POST", Path: "/api/v1/owners", Summary: "Create an owner", Mutation: true},
		{OperationID: "listOwners", Method: "GET", Path: "/api/v1/owners", Summary: "List owners"},
	}, true)
	for _, opts := range [][]Option{{routes, WithWriteTools()}, {WithWriteTools(), routes}} {
		server := New("tenant", nil, nil, nil, nil, "lab", opts...)
		names := server.Tools()
		if !server.HasWriteTool() || server.IsWriteTool("rest_list_owners") {
			t.Fatal("catalog write flags disagree with operations")
		}
		for _, name := range []string{"issue_certificate", "rotate_certificate", "rest_create_owner"} {
			if !server.IsWriteTool(name) || server.Describe(name) == "" || !slices.Contains(names, name) {
				t.Errorf("lost write metadata for %s", name)
			}
		}
		if len(slices.Compact(names)) != len(names) {
			t.Error("a write tool appears more than once")
		}
	}
}
