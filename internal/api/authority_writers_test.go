// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/testutil/repotree"
)

// The writes that change who may decide or administer, and which rule decides, refuse
// without a decision. This names every function that reaches one, with where its decision
// comes from, so that a new way to them is looked at.
func TestEveryWayToAGovernedWriteIsKnown(t *testing.T) {
	writes := []string{"UpsertTenantMember", "UpsertTenantMemberWithAdmission", "UpsertSCIMTenantMember", "UpsertActiveTenantMember",
		"DefineTenantCustomRole", "IssueAdministratorInvitation", "appendRuleChange"}
	known := []string{
		"api/access.go upsertMember",                                   // decideRoleGrant
		"api/administrator_invitation.go issueAdministratorInvitation", // decideRoleGrant
		"api/change_sets.go changeMemberStep",                          // decideMemberStep
		"api/tenant_baseline.go baselineMemberStep",                    // decideMemberStep
		"api/tenant_baseline.go authorAndActivateBaselinePolicy",       // decidePolicyChange
		"api/tenant_custom_roles.go defineHeldCustomRole",              // decideRoleRedefinition, by both callers
		"api/policy_versions.go activatePolicyVersion",                 // decidePolicyChange
		"api/policy_versions.go rollbackPolicyVersion",                 // decidePolicyChange
		"api/member_profile.go updateOwnProfile",                       // keeps the roles
		"api/nhi_access_review_people.go removeReviewedRole",           // takes a role away
		"enterpriseauth/scim_handler.go applySCIMUserLocked",           // keeps the roles
		"enterpriseauth/scim_handler.go addRoleToMemberLocked",         // decideDirectoryRole
		"enterpriseauth/scim_handler.go removeRoleFromMemberLocked",    // takes a role away
	}
	// The sign-in ways under ee/ are not in a copy without it.
	if !repotree.HasPaidCode(t) {
		known = slices.DeleteFunc(known, func(at string) bool { return strings.HasPrefix(at, "enterpriseauth/") })
	}
	var found []string
	for _, root := range repotree.Trees(t, "..", "../../ee", "../../cmd") {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
				filepath.Base(filepath.Dir(path)) == "orchestrator" {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && slices.Contains(writes, sel.Sel.Name) {
						at := filepath.Base(filepath.Dir(path)) + "/" + filepath.Base(path) + " " + fn.Name.Name
						if !slices.Contains(found, at) {
							found = append(found, at)
						}
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(found)
	sort.Strings(known)
	for _, at := range found {
		if !slices.Contains(known, at) {
			t.Errorf("%s writes who may decide or which rule decides: decide it first, and name it here", at)
		}
	}
	for _, at := range known {
		if !slices.Contains(found, at) {
			t.Errorf("%s no longer writes; take it out of the list", at)
		}
	}
}

// A document that is stored as it came has one spelling of each field, and an identity
// attribute in other letter case counts as the attribute that a later reader takes it for.
func TestStoredDocumentsHaveOneSpelling(t *testing.T) {
	twice := json.RawMessage(`{"url":"https://a.example.test","URL":"https://b.example.test"}`)
	if _, err := validateDiscoverySourceRequest(discoverySourceRequest{Kind: "network", Name: "n", Config: twice}); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("discovery source config = %v", err)
	}
	if _, err := normalizeDNS01JSONObject(twice, "config"); err == nil {
		t.Error("DNS provider config with two spellings is accepted")
	}
	if _, err := parseDeploymentTargetRequest(json.RawMessage(`{"name":"t","connector":"nginx","config":` + string(twice) + `}`)); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("connector target config = %v", err)
	}
	if err := validateIdentityRequest(identityRequest{Attributes: json.RawMessage(`{"profile_name":"strict","Profile_Name":"loose"}`)}); err == nil {
		t.Error("identity attributes with two spellings are accepted")
	}
	if err := validateIdentityRequest(identityRequest{Attributes: json.RawMessage(`{"Observed_State_Inputs":{}}`)}); err == nil {
		t.Error("a reserved attribute in other letter case is accepted")
	}
	if routing, err := identityCreateRequiresRoutingAuthority(json.RawMessage(`{"Deployment_Target_ID":"x"}`)); err != nil || !routing {
		t.Errorf("a routing attribute in other letter case = %v, %v", routing, err)
	}
}
