// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
)

// One set of rules for several installations is an Enterprise feature. Core keeps
// the routes, their contract and the refusal; the work is attached from outside
// and stays nil without a license. Change sets, their preview and approval inside
// one installation are free and need nothing here.

// PolicyFleetUnlicensed is what every way into the feature answers when no
// license attached it.
const PolicyFleetUnlicensed = "Central policy for several installations needs an Enterprise license. The change sets of this installation stay free."

// PolicyFleetService answers the routes of the feature. op is the route's
// operation ID, and Attach hands it the API whose change sets it applies.
type PolicyFleetService interface {
	ServePolicyFleet(a *API, op string, w http.ResponseWriter, r *http.Request)
	Attach(a *API)
}

// WithPolicyFleet attaches the licensed service.
func WithPolicyFleet(svc PolicyFleetService) Option {
	return func(c *config) { c.policyFleet = svc }
}

func (a *API) policyFleetHandler(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.policyFleet == nil {
			a.writeProblem(w, problem.New(http.StatusForbidden, PolicyFleetUnlicensed))
			return
		}
		a.policyFleet.ServePolicyFleet(a, op, w, r)
	}
}

func (a *API) policyFleetRoutes() []route {
	const base = "/api/v1/policy-fleet"
	id, site := pathUUID("id"), pathUUID("site")
	at := func(method, path, op, summary, req, res, code string, perm authz.Permission, params ...param) route {
		return route{method: method, path: base + path, opID: op, summary: summary, handler: a.policyFleetHandler(op),
			pathParams: params, reqSchema: req, resSchema: res, successCode: code, perm: perm}
	}
	change := func(r route) route { r.mutation = true; return r }
	offer := at("GET", "/offers/{id}", "getPolicyOffer", "Get the signed offer of one site, to fetch or to carry there", "", "PolicySigned", "200", authz.PolicyFleetSync, id)
	preview := at("POST", "/centers/{id}/release-preview", "previewPolicyRelease", "Show what applying the offered release would change here, what conflicts and how past requests would be decided", "PolicyPreviewRequest", "PolicyPreview", "200", authz.ChangesWrite, id)
	preview.readOnly = true
	return []route{
		offer,
		preview,
		at("GET", "/releases", "listPolicyReleases", "List the releases of rules of this center", "", "PolicyReleaseList", "200", authz.PolicyFleetRead),
		change(at("POST", "/releases", "createPolicyRelease", "Draft a release of rules; it is checked like a change set of this installation", "PolicyReleaseDraft", "PolicyRelease", "201", authz.PolicyFleetManage)),
		at("GET", "/releases/{id}", "getPolicyRelease", "Get one release", "", "PolicyRelease", "200", authz.PolicyFleetRead, id),
		change(at("POST", "/releases/{id}/publish", "publishPolicyRelease", "Publish a release; where two people decide, another person approves first", "PolicyReason", "PolicyRelease", "200", authz.PolicyFleetManage, id)),
		at("GET", "/sites", "listPolicySites", "List the sites: which release each follows, and why one does not", "", "PolicySiteList", "200", authz.PolicyFleetRead),
		change(at("POST", "/sites", "enrollPolicySite", "Take an installation of the register as a site and get the card for its administrators", "PolicyEnrollRequest", "PolicyCenterCard", "201", authz.PolicyFleetManage)),
		at("GET", "/sites/{id}/card", "getPolicySiteCard", "Get the card of a site again", "", "PolicyCenterCard", "200", authz.PolicyFleetManage, id),
		change(at("DELETE", "/sites/{id}", "removePolicySite", "Stop offering releases to a site", "", "PolicySite", "200", authz.PolicyFleetManage, id)),
		change(at("POST", "/offers/{id}/report", "submitPolicyReport", "Take a signed report of one site", "PolicySigned", "PolicyReceived", "200", authz.PolicyFleetSync, id)),
		at("GET", "/rollouts", "listPolicyRollouts", "List the rollouts of releases, stage by stage", "", "PolicyRolloutList", "200", authz.PolicyFleetRead),
		change(at("POST", "/rollouts", "startPolicyRollout", "Offer a published release in stages; the first stage opens at once", "PolicyRolloutRequest", "PolicyRollout", "201", authz.PolicyFleetManage)),
		change(at("POST", "/rollouts/{id}/advance", "advancePolicyRollout", "Open the next stage after every site of the open ones follows", "PolicyReason", "PolicyRollout", "200", authz.PolicyFleetManage, id)),
		change(at("POST", "/rollouts/{id}/pause", "pausePolicyRollout", "Stop anything new from being applied", "", "PolicyRollout", "200", authz.PolicyFleetManage, id)),
		change(at("POST", "/rollouts/{id}/resume", "resumePolicyRollout", "Let a paused or halted rollout go on", "PolicyReason", "PolicyRollout", "200", authz.PolicyFleetManage, id)),
		change(at("POST", "/rollouts/{id}/sites/{site}/leave-out", "leaveOutPolicySite", "Stop waiting for one site, with a reason", "PolicyReason", "PolicyRollout", "200", authz.PolicyFleetManage, id, site)),
		change(at("POST", "/rollouts/{id}/take-back", "takeBackPolicyRollout", "Ask sites to put back what they had before the release", "PolicyTakeBack", "PolicyRollout", "200", authz.PolicyFleetManage, id)),
		at("GET", "/centers", "listPolicyCenters", "List the centers this installation takes part with, what each offers and what is applied", "", "PolicyCenterList", "200", authz.PolicyFleetRead),
		change(at("POST", "/centers", "acceptPolicyCenter", "Take part with a center, for named kinds of settings only", "PolicyAcceptRequest", "PolicyCenter", "201", authz.PolicyFleetManage)),
		change(at("POST", "/centers/{id}/kinds", "setPolicyCenterKinds", "Change which kinds of settings a center may offer", "PolicyKinds", "PolicyCenter", "200", authz.PolicyFleetManage, id)),
		change(at("DELETE", "/centers/{id}", "endPolicyCenter", "End taking part, at once; what was applied stays", "", "PolicyCenter", "200", authz.PolicyFleetManage, id)),
		change(at("POST", "/centers/{id}/offer", "importPolicyOffer", "Take a carried offer of a center and check its signature", "PolicySigned", "PolicyCenter", "200", authz.PolicyFleetManage, id)),
		change(at("POST", "/centers/{id}/check", "checkPolicyCenter", "Fetch the newest offer now and look for local changes", "", "PolicyCenter", "200", authz.PolicyFleetManage, id)),
		at("GET", "/centers/{id}/report", "exportPolicyReport", "Get the signed report of how this installation stands, to carry to the center", "", "PolicySigned", "200", authz.PolicyFleetManage, id),
		change(at("POST", "/centers/{id}/apply", "applyPolicyRelease", "Apply or take back the offered release as previewed", "PolicyApplyRequest", "PolicyCenter", "200", authz.ChangesWrite, id)),
		change(at("POST", "/centers/{id}/refuse", "refusePolicyRelease", "Record that this installation will not apply the offered release", "PolicyReason", "PolicyCenter", "200", authz.PolicyFleetManage, id)),
		at("GET", "/exemptions", "listPolicyExemptions", "List the local settings that stay different, who answers for each and until when", "", "PolicyExemptionList", "200", authz.PolicyFleetRead),
		change(at("POST", "/exemptions", "createPolicyExemption", "Keep a local change for a time, with an accountable person, a reason and what protects instead", "PolicyExemptionRequest", "PolicyExemption", "201", authz.PolicyFleetManage)),
		change(at("POST", "/exemptions/{id}/close", "closePolicyExemption", "Close an exemption with the evidence that it was closed", "PolicyClose", "PolicyExemption", "200", authz.PolicyFleetManage, id)),
	}
}
