// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
)

// Access reviews that come back every quarter are an Enterprise feature. Core
// keeps the routes, their contract and the refusal; the work is attached from
// outside and stays nil without a license. A review that somebody starts by
// hand, its decisions and its signed result are free and need nothing here.

// AccessCampaignsUnlicensed is what every way into the feature answers when no
// license attached it.
const AccessCampaignsUnlicensed = "Recurring access reviews need an Enterprise license. A review that you start yourself stays free."

// AccessCampaignService answers the routes of the feature. op is the route's operation ID.
type AccessCampaignService interface {
	ServeAccessCampaigns(a *API, op string, w http.ResponseWriter, r *http.Request)
}

// WithAccessCampaigns attaches the licensed service. A service that also has an
// Attach(*API) method is given the API, so that its worker acts through the same
// rules as a request.
func WithAccessCampaigns(svc AccessCampaignService) Option {
	return func(c *config) { c.accessCampaigns = svc }
}

func (a *API) accessCampaignHandler(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.accessCampaigns == nil {
			a.writeProblem(w, problem.New(http.StatusForbidden, AccessCampaignsUnlicensed))
			return
		}
		a.accessCampaigns.ServeAccessCampaigns(a, op, w, r)
	}
}

func (a *API) accessCampaignRoutes() []route {
	id := []param{pathUUID("id")}
	const base = "/api/v1/access"
	read := func(path, op, summary, res string, perm authz.Permission, params []param, query ...param) route {
		return route{method: "GET", path: base + path, opID: op, summary: summary, handler: a.accessCampaignHandler(op),
			pathParams: params, query: query, resSchema: res, successCode: "200", perm: perm}
	}
	change := func(method, path, op, summary, req, res, code string, perm authz.Permission, params []param) route {
		return route{method: method, path: base + path, opID: op, summary: summary, handler: a.accessCampaignHandler(op),
			pathParams: params, reqSchema: req, resSchema: res, successCode: code, mutation: true, perm: perm}
	}
	return []route{
		read("/campaigns", "listAccessCampaigns", "List the recurring access reviews and their rounds", "AccessCampaignList", authz.AccessRead, nil),
		change("POST", "/campaigns", "createAccessCampaign", "Create an access review that repeats: its scope, reviewers, timing and what happens to what nobody decides", "AccessCampaignRequest", "AccessCampaign", "201", authz.AccessWrite, nil),
		change("POST", "/campaigns/{id}/stop", "stopAccessCampaign", "Start no further rounds; an open round goes on to its end", "", "AccessCampaign", "200", authz.AccessWrite, id),
		change("POST", "/campaigns/{id}/rounds", "startAccessCampaignRound", "Start a round now instead of waiting for its date", "AccessRoundRequest", "AccessRound", "201", authz.AccessWrite, id),
		read("/campaign-rounds/{id}", "getAccessCampaignRound", "Get one round: every row with its facts, reviewer, decision and proof", "AccessRound", authz.AccessRead, id),
		change("POST", "/campaign-rounds/{id}/close", "closeAccessCampaignRound", "End a round now and apply what happens to the rows that nobody decided", "", "AccessRound", "200", authz.AccessWrite, id),
		change("POST", "/campaign-rounds/{id}/reassign", "reassignAccessCampaignItems", "Give waiting rows to another reviewer, with a reason", "AccessReassignRequest", "AccessRound", "200", authz.AccessWrite, id),
		change("POST", "/campaign-rounds/{id}/withdrawals", "retryAccessCampaignWithdrawal", "Take away, with your own rights, access that a round decided to withdraw and that is still there", "AccessWithdrawalRequest", "AccessRound", "200", authz.AccessWrite, id),
		read("/campaign-rounds/{id}/result", "getAccessCampaignResult", "Get the signed result of a round: decisions, exceptions, withdrawals with their proof and what stayed open", "AccessRoundResult", authz.AccessRead, id),
		read("/campaign-queue", "listAccessCampaignQueue", "List the rows that wait for your decision, in every open round", "AccessQueue", authz.AccessReview, nil),
		change("POST", "/campaign-rounds/{id}/decisions", "decideAccessCampaignItems", "Decide several rows of a round that wait for you", "AccessDecisionsRequest", "AccessDecisions", "200", authz.AccessReview, id),
		read("/delegations", "listAccessDelegations", "List who decides for whom while they are away", "AccessDelegationList", authz.AccessReview, nil),
		change("POST", "/delegations", "createAccessDelegation", "Name who decides for a reviewer who is away, with a reason and an end", "AccessDelegationRequest", "AccessDelegation", "201", authz.AccessReview, nil),
		change("DELETE", "/delegations/{id}", "endAccessDelegation", "End a delegation at once", "", "AccessDelegation", "200", authz.AccessReview, id),
		read("/exceptions", "listAccessExceptions", "List access that stays although it was not approved by the rule: who answers for it, why, until when and what protects instead", "AccessExceptionList", authz.AccessRead, nil),
		change("POST", "/exceptions/{id}/answer", "answerAccessException", "Renew an exception with a new end, or end it so that the access is withdrawn", "AccessExceptionAnswer", "AccessException", "200", authz.AccessReview, id),
	}
}
