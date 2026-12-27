// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// A token of the deployment host may not decide who gets into a customer that its own people
// hold. Every route that writes members, roles, policy, secret projects, bundles, approval
// rules, agents or agent identities is refused for it, or says here why it need not be.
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
	)
	why := map[string]string{
		"revokeAPIToken": ends, "revokeAccessRun": ends, "endSSOPersonSessions": ends, "withdrawBrokerAgent": ends,
		"revokeAccessBundleStandingApproval": ends, "revokeAgentCertificate": ends, "endAgentJob": ends, "offboardAgent": ends,
		"dryRunPolicy":             previews,
		"openAgentUpgradeCampaign": operating, "resumeAgentUpgradeCampaign": operating, "pauseAgentUpgradeCampaign": operating,
		"cancelAgentUpgradeCampaign": operating, "assignAgentUpgradeRing": operating, "autoAssignAgentUpgradeRings": operating,
		"startNHIReviewCampaign": records, "generateNHIReviewCampaign": records, "retryNHIReviewRevocation": records, "acknowledgeRestoreNotice": records,
		"createAccessChangeRequest": "asks for a change that somebody else decides",
		"applySecretPromotion":      secrets, "applySecretRestore": secrets,
		"requestSSHTrustFleetApproval": "asks for a decision that somebody else takes",
		"proposeCloudMachineChange":    "asks for a change that somebody else decides",
	}
	seen := map[string]bool{}
	for _, r := range New(nil, nil, nil).routes() {
		if !r.mutation && r.method != http.MethodDelete {
			continue
		}
		if !writes[r.perm] && !paths.MatchString(r.path) {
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
