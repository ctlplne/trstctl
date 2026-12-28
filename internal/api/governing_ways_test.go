// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// packageCalls reports, for every function of this package, the names that it calls or hands on.
func packageCalls(t *testing.T) map[string][]string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string][]string{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file) // #nosec G304 -- this package's own sources
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, source, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range parsed.Decls {
			function, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(function, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.SelectorExpr:
					calls[function.Name.Name] = append(calls[function.Name.Name], x.Sel.Name)
				case *ast.CallExpr:
					if ident, ok := x.Fun.(*ast.Ident); ok {
						calls[function.Name.Name] = append(calls[function.Name.Name], ident.Name)
					}
				}
				return true
			})
		}
	}
	return calls
}

func reaches(calls map[string][]string, from, to string, seen map[string]bool) bool {
	if seen[from] {
		return false
	}
	seen[from] = true
	return slices.ContainsFunc(calls[from], func(next string) bool { return next == to || reaches(calls, next, to, seen) })
}

// Where two people are required, nobody gets a role that decides or administers by one
// person. Every operation whose request names roles, permissions or members, and every other
// way to such a role, says here which decision it asks for, or why it gives none. A new
// operation fails this test until it has said so.
func TestEveryWayToAGoverningRoleAsksForADecision(t *testing.T) {
	const person, roleChange, directory, signIn = "decideRoleGrant", "decideRoleRedefinition", "decideDirectoryRole", "decideSignIn"
	decided := map[string]string{
		"upsertMember":           person,
		"applyChangeSet":         person,
		"defineTenantCustomRole": roleChange,
		"switchOnTenantSignIn":   signIn,
		// The claim of an empty installation, a restore and the settings file are the host
		// operator's: nobody is there to ask, or the host decides.
	}
	noGoverningRole := map[string]string{ // #nosec G101 -- names of operations and plain words, no credential (CWE-798)
		"putTenantSignIn":                   "a draft, which lets nobody in until it is switched on",
		"planChangeSet":                     "a preview",
		"createPolicyRelease":               "offers a change set, which each installation applies and decides itself",
		"createAccessBundle":                "rights of a run of the bundle, not of a person's sign-in; it cannot hold one that administers access",
		"updateAccessBundle":                "rights of a run of the bundle, not of a person's sign-in; it cannot hold one that administers access",
		"grantAccessBundleStandingApproval": "a role of a delegated account on a target",
		"issueAccessRun":                    "a run of a bundle, which cannot administer access",
		"savePAMAutoApprovalRule":           "who may ask for privileged sessions on a target",
		"createAccessCampaign":              "who reviews access; a review only takes access away",
		"setPAMCasePerson":                  "a part in one case",
		"openPAMEmergencySession":           "a role of an account on a target",
		"requestPAMSession":                 "a role of an account on a target",
		"openPAMSession":                    "a role of an account on a target",
		"registerPAMTarget":                 "roles of accounts on a target",
		"updatePAMTarget":                   "roles of accounts on a target",
		"savePAMGatewayPool":                "members are gateway agents",
		"createEnrollmentToken":             "roles of an agent, not of a person",
		"previewEnrollmentToken":            "a preview",
		"grantAgentRoles":                   "roles of an agent, not of a person",
		"proposeCloudMachineChange":         "a role of a cloud machine",
		"replaceCloudAccessKey":             "a role at a cloud provider",
		"startFleetReissuance":              "members of a certificate cohort",
		"previewFleetReissuance":            "a preview",
		"assessMigration":                   "members of a migration wave",
		"startMigrationRun":                 "members of a migration wave",
		"answerOwnerRole":                   "who answers for an object, not a right",
		"issueDynamicSecretLease":           "a role of a secret engine",
		"previewDynamicSecretLease":         "a preview",
		"assessSecretMigration":             "permissions found at a vendor",
		"stageSecretMigration":              "permissions found at a vendor",
		"issuePKISecret":                    "a certificate rule",
		"previewPKISecret":                  "a preview",
		"createSecretProject":               "rights inside one secrets project",
		"putSecretProjectMember":            "rights inside one secrets project",
		"putProviderPermissions":            "the roles of a provider's work session, which refuses every governing change",
	}
	named := regexp.MustCompile(`^(roles?|role_name|permissions|group_roles|group_mappings|role_mappings|members|admins?)$|_roles?$`)
	a := New(nil, nil, nil)
	schemas := a.spec.Components.Schemas
	calls := packageCalls(t)
	seen := map[string]bool{}
	for _, r := range a.routes() {
		if r.method == http.MethodGet {
			continue
		}
		carries := false
		visitSchema(schemas[r.reqSchema], schemas, map[*Schema]bool{}, func(s *Schema) {
			for name := range s.Properties {
				carries = carries || named.MatchString(name)
			}
		})
		want := decided[r.opID]
		if !carries && want == "" {
			continue
		}
		seen[r.opID] = true
		switch {
		case want == "" && noGoverningRole[r.opID] == "":
			t.Errorf("%s (%s %s) can name a role: say which decision it asks for, or why it gives no governing role", r.opID, r.method, r.path)
		case want != "" && noGoverningRole[r.opID] != "":
			t.Errorf("%s is listed twice", r.opID)
		case want != "":
			name := runtime.FuncForPC(reflect.ValueOf(r.handler).Pointer()).Name()
			name = strings.TrimSuffix(name[strings.LastIndex(name, ".")+1:], "-fm")
			if !reaches(calls, name, want, map[string]bool{}) {
				t.Errorf("%s does not lead to %s from %s", r.opID, want, name)
			}
		}
	}
	for op := range noGoverningRole {
		if !seen[op] {
			t.Errorf("%s is listed and names no role any more", op)
		}
	}
	for op := range decided {
		if !seen[op] {
			t.Errorf("%s is listed and is no operation", op)
		}
	}
	// The ways that are no operation of the contract.
	for from, to := range map[string]string{
		"issueAdministratorInvitation": person,    // a local account for a new administrator
		"SwitchOnCustomerSignIn":       signIn,    // the provider, for a customer
		"ApplyTenantBaseline":          person,    // a provider's template
		"scimRoutes":                   directory, // a directory group
	} {
		if from == "scimRoutes" {
			if !slices.ContainsFunc(slices.Collect(maps.Values(calls)), func(names []string) bool { return slices.Contains(names, to) }) {
				t.Errorf("nothing asks for %s", to)
			}
			continue
		}
		if !reaches(calls, from, to, map[string]bool{}) {
			t.Errorf("%s does not lead to %s", from, to)
		}
	}
	// A bundle gives its rights to a run, never to a person's own sign-in; it cannot carry
	// what administers access or approves requests for somebody else.
	for _, right := range []authz.Permission{authz.Wildcard, authz.AccessWrite, authz.AccessApprove, authz.AccessRoleAssign} {
		if !accessBundleRefused[right] {
			t.Errorf("an access bundle could hold %s", right)
		}
	}
}
