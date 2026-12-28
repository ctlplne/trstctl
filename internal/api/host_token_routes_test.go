// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// A token of the deployment host may not decide who gets into a customer that its own people
// hold. Every route that writes members, roles, policy, secret projects, bundles, approval
// rules, agents or agent identities, and every one whose handler asks for a right over people
// inside itself, is refused for it, or says here why it need not be.
func TestEveryAuthorityWriteAnswersForTheHostToken(t *testing.T) {
	writes := map[authz.Permission]bool{authz.AccessWrite: true, authz.AccessRoleAssign: true, authz.AccessBundleRun: true,
		authz.SecretsMembersManage: true, authz.PolicyWrite: true, authz.AgentsWrite: true, authz.AgentsGrantRelay: true}
	paths := regexp.MustCompile(`/(members|roles|bundles|auto-approval-rules|enrollment-tokens|broker/agents|secrets/projects)\b`)
	const (
		ends      = "only ends access or stops an agent"
		previews  = "changes nothing"
		operating = "operates agents that the tenant has already"
		records   = "records work on what exists; it gives nobody access"
		secrets   = "moves secret values inside a project; who may read it stays"
		gated     = "what would lift an approval gate is refused where the handler asks for access:write"
		written   = "every write of authority in it answers where it is recorded"
	)
	why := map[string]string{
		"revokeAPIToken": ends, "revokeAccessRun": ends, "endSSOPersonSessions": ends, "withdrawBrokerAgent": ends,
		"revokeAccessBundleStandingApproval": ends, "revokeAgentCertificate": ends, "endAgentJob": ends, "offboardAgent": ends,
		"dryRunPolicy":             previews,
		"openAgentUpgradeCampaign": operating, "resumeAgentUpgradeCampaign": operating, "pauseAgentUpgradeCampaign": operating,
		"cancelAgentUpgradeCampaign": operating, "assignAgentUpgradeRing": operating, "autoAssignAgentUpgradeRings": operating,
		"startNHIReviewCampaign": records, "generateNHIReviewCampaign": records, "retryNHIReviewRevocation": records, "acknowledgeRestoreNotice": records,
		"createAccessCampaign": records, "startAccessCampaignRound": records, "reassignAccessCampaignItems": records,
		"stopAccessCampaign": ends, "closeAccessCampaignRound": ends, "retryAccessCampaignWithdrawal": ends,
		"createAccessChangeRequest": "asks for a change that somebody else decides",
		"applySecretPromotion":      secrets, "applySecretRestore": secrets,
		"requestSSHTrustFleetApproval": "asks for a decision that somebody else takes",
		"proposeCloudMachineChange":    "asks for a change that somebody else decides",
		// Handlers that ask for access:write inside themselves.
		"revokePAMSession": ends, "checkInPAMCheckout": ends, "revokeDynamicSecretLease": ends,
		"renewDynamicSecretLease": secrets, "assessSecretMigration": records, "applyChangeSet": written,
		"syncSecret": gated, "defineSecretScopedSync": gated, "replaceSecretScopedSync": gated,
		"removeSecretScopedSync": gated, "setSecretScopedSyncMode": gated,
	}
	inside := handlersThatAskForRightsOverPeople(t)
	seen := map[string]bool{}
	for _, r := range New(nil, nil, nil).routes() {
		if !r.mutation && r.method != http.MethodDelete {
			continue
		}
		if !writes[r.perm] && !paths.MatchString(r.path) && !inside[handlerName(r.handler)] {
			continue
		}
		seen[r.opID] = true
		_, refused := hostTokenRouteRefusals[r.opID]
		_, guarded := hostTokenGuarded[r.opID]
		reason := why[r.opID]
		switch {
		case refused || guarded || r.approval:
			if reason != "" {
				t.Errorf("%s is refused and also excused: %s", r.opID, reason)
			}
		case strings.TrimSpace(reason) == "":
			t.Errorf("%s %s (%s, %s) is neither refused for a token of the deployment host nor excused", r.method, r.path, r.opID, r.perm)
		}
	}
	for operation := range why {
		if !seen[operation] {
			t.Errorf("%s is excused but is no such write any more", operation)
		}
	}
}

// A work session of a provider's staff cannot write who gets in, whichever way it came by. The
// customer's own people can.
func TestAWorkSessionWritesNoAuthority(t *testing.T) {
	a := New(nil, nil, nil)
	work := a.barProviderWrites(t.Context(), authz.Principal{ProviderWork: true})
	own := a.barProviderWrites(t.Context(), authz.Principal{})
	for name, set := range map[string]ChangeSet{
		"members":         {Members: []BaselineMember{{}}},
		"policy":          {Policy: &BaselinePolicy{}},
		"agent roles":     {AgentRoles: []ChangeAgentRoles{{}}},
		"secret projects": {SecretProjects: []ChangeSecretProject{{}}},
	} {
		if err := mayWriteChangeSet(work, "tenant", set); err == nil || !strings.Contains(err.Error(), "work session cannot change") {
			t.Errorf("%s: a work session may write them (%v)", name, err)
		}
		if err := mayWriteChangeSet(own, "tenant", set); err != nil {
			t.Errorf("%s: the customer's own people are refused: %v", name, err)
		}
	}
	if err := mayWriteChangeSet(work, "tenant", ChangeSet{Owners: []ChangeOwner{{}}}); err != nil {
		t.Errorf("owners: %v", err)
	}
}

// handlerName is the method name of a route's handler.
func handlerName(h http.HandlerFunc) string {
	name := runtime.FuncForPC(reflect.ValueOf(h).Pointer()).Name()
	return strings.TrimSuffix(name[strings.LastIndex(name, ".")+1:], "-fm")
}

// handlersThatAskForRightsOverPeople names the functions of this package that ask for a right
// over people inside themselves, directly or through another function. A route of such a
// handler writes with that right whatever permission the route itself names.
func handlersThatAskForRightsOverPeople(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]map[string]bool{}
	asks := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			called := map[string]bool{}
			calls[fn.Name.Name] = called
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.CallExpr:
					switch f := node.Fun.(type) {
					case *ast.Ident:
						called[f.Name] = true
					case *ast.SelectorExpr:
						if x, ok := f.X.(*ast.Ident); ok && x.Name == "a" {
							called[f.Sel.Name] = true
						}
						if f.Sel.Name == "Can" && len(node.Args) > 0 {
							if perm, ok := node.Args[0].(*ast.SelectorExpr); ok &&
								slices.Contains([]string{"AccessWrite", "AccessApprove", "AccessRoleAssign"}, perm.Sel.Name) {
								asks[fn.Name.Name] = true
							}
						}
					}
				}
				return true
			})
		}
	}
	for again := true; again; {
		again = false
		for name, called := range calls {
			for callee := range called {
				if asks[callee] && !asks[name] {
					asks[name], again = true, true
				}
			}
		}
	}
	return asks
}
