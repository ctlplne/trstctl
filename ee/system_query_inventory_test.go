// SPDX-License-Identifier: LicenseRef-trstctl-EE

package ee_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// The system pool reads across organizations. Every use under ee/ is listed
// here with why it cannot run under one organization's row security; a new use,
// or one more in a listed file, needs its reason. internal/store keeps the same
// list for the code under internal/.
func TestEESystemPoolProductionUseInventory(t *testing.T) {
	approved := map[string]struct {
		uses int
		why  string
	}{
		"silo/pgregistry.go":                {1, "the silo router holds every organization's placement to route any of them"},
		"whitelabel/pgstore.go":             {1, "a request on a custom domain names no organization yet; the host identifies it, and only presentation is read"},
		"federation/checkpoints.go":         {1, "replication cursors are positions of the deployment, not rows of an organization"},
		"governance/misuse/misuse.go":       {1, "a rebuild clears the whole findings read model before it replays"},
		"accessreviews/events.go":           {1, "a rebuild clears the whole read model of the recurring access reviews before it replays"},
		"appliancehsm/events.go":            {1, "a rebuild clears the whole read model of the keys in appliance HSMs before it replays"},
		"adcsforests/events.go":             {1, "a rebuild clears the whole read model of the forest migration before it replays"},
		"cmdbsync/events.go":                {1, "a rebuild clears the whole read model of the ServiceNow sync before it replays"},
		"policyfleet/events.go":             {1, "a rebuild clears the whole read model of central policy before it replays"},
		"estate/events.go":                  {1, "a rebuild clears the whole read model of the estate before it replays"},
		"pamcases/events.go":                {1, "a rebuild clears the whole read model of the cases before it replays"},
		"provider/pgstore.go":               {6, "the provider's own customer register and emergency-access grants, read by customer ID after authorization"},
		"provider/directory_readiness.go":   {1, "provider operator grants are read before any customer is selected"},
		"provider/dns_names_store.go":       {2, "two customers never hold overlapping names on the shared CA"},
		"provider/sign_in.go":               {1, "two customers never share an identity provider or a group; only the matching customer's ID is used"},
		"provider/delegation_store.go":      {1, "provider operator grants live in one partition of the provider"},
		"provider/eventsource.go":           {5, "the provider projection writes its own authority and brand tables and rebuilds them"},
		"provider/projection_receipts.go":   {1, "recovery replays the provider partition's history in one transaction"},
		"provider/billing_companies.go":     {1, "one company is one customer: the check sees every mapping and reads only the owner's ID"},
		"provider/access.go":                {5, "operators, roles and grant history of the provider partition, read before a customer is selected"},
		"provider/pgstore_templates.go":     {4, "the provider's own templates and which customers they are applied to"},
		"provider/eventsource_bootstrap.go": {6, "the first start records the provider's existing authority as events"},
	}
	found := map[string]int{}
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if selector, ok := n.(*ast.SelectorExpr); ok && selector.Sel.Name == "SystemPool" {
				found[filepath.ToSlash(path)]++
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for path, uses := range found {
		if approved[path].uses != uses {
			t.Errorf("ee/%s uses the system pool %d times; the list approves %d. Read under the organization's own transaction, or list the use with its reason", path, uses, approved[path].uses)
		}
	}
	for path, entry := range approved {
		if found[path] == 0 {
			t.Errorf("ee/%s is listed for %d uses and has none; remove it", path, entry.uses)
		}
	}
}
