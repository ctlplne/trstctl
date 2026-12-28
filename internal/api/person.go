// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// Why a credential is not a person's. notAPerson is the one list of them.
const (
	notPersonHostKey     = "this access key was made on the server's host"
	notPersonMachine     = "this is the key of a machine's sign-in"
	notPersonOthersKey   = "somebody else minted this access key for the name on it"
	notPersonUnknownKey  = "this access key has no record that its holder made it while signed in"
	notPersonAccessRun   = "this is the key of an access run"
	notPersonWorkload    = "this is a workload's proof of identity"
	notPersonProviderKey = "this is a provider's work session, not one of the organization's people"
)

// keyChainLimit bounds the walk from a key to the sign-in it started from.
const keyChainLimit = 32

// notAPerson says why a decision of this principal does not count as a person's, or "" when
// it does: a signed-in person, or an access key that the person made for themselves while
// signed in (or with such a key).
func (a *API) notAPerson(ctx context.Context, p authz.Principal) (string, error) {
	switch {
	case p.ProviderWork:
		return notPersonProviderKey, nil
	case p.HostOrigin:
		return notPersonHostKey, nil
	case p.RunID != "":
		return notPersonAccessRun, nil
	case p.Delegated:
		return notPersonOthersKey, nil
	case len(p.Grants) == 1 && p.Grants[0].Role.Name == AttestedWorkloadRoleName:
		return notPersonWorkload, nil
	case p.TokenID != "":
		return a.keyNotOfItsPerson(ctx, p.TenantID, p.TokenID)
	}
	return "", nil
}

// keyNotOfItsPerson walks from an access key to the keys it was made with. Each must be one
// that its holder made for themselves, and the walk must end at a sign-in in a browser.
func (a *API) keyNotOfItsPerson(ctx context.Context, tenantID, tokenID string) (string, error) {
	for range keyChainLimit {
		key, err := a.store.GetAPIToken(ctx, tenantID, tokenID)
		if store.IsNotFound(err) {
			return notPersonUnknownKey, nil
		}
		if err != nil {
			return "", err
		}
		switch {
		case key.EffectiveOrigin() == store.APITokenOriginHostCLI:
			return notPersonHostKey, nil
		case key.MintedBy == "":
			if _, err := a.store.GetMachineSession(ctx, tenantID, key.ID); err == nil {
				return notPersonMachine, nil
			} else if !store.IsNotFound(err) {
				return "", err
			}
			return notPersonUnknownKey, nil
		case !authz.SameApprovalPrincipal(key.MintedBy, key.Subject):
			return notPersonOthersKey, nil
		case key.MintedVia == "":
			return "", nil
		}
		tokenID = key.MintedVia
	}
	return notPersonUnknownKey, nil
}

// personDecisionRefusal is the refusal of a decision whose credential is not a person's.
func personDecisionRefusal(why string) error {
	return errStatus(http.StatusForbidden, "a decision comes from a person: "+why+". Sign in to the console and decide there, "+
		"or use an access key that you made for yourself while signed in (Operations, People and roles, Sessions and access keys). "+
		"A second key is not a second person: invite that person, or, if you are the only one, turn on single-operator mode")
}

// barDecisions makes a token request answer for its decisions where they are recorded. A
// browser session carries no token and needs no bar; a provider's work session is stopped
// by it.
func (a *API) barDecisions(ctx context.Context, principal authz.Principal) context.Context {
	if principal.TokenID == "" && !principal.ProviderWork && !principal.HostOrigin && principal.RunID == "" &&
		!principal.Delegated && len(principal.Grants) != 1 {
		return ctx
	}
	return authz.WithDecisionBar(ctx, func(ctx context.Context, _ string) error {
		why, err := a.notAPerson(ctx, principal)
		if err != nil || why == "" {
			return err
		}
		return personDecisionRefusal(why)
	})
}

// decisionRoutes are the operations that decide something about what somebody asked for, or
// answer in a person's name, without a request in an approval queue: a review, an answer, a
// delegation, a confirmation, an answer ahead of time, or the link that lets somebody answer
// from chat. A route that records an approval (route.approval) is one too.
var decisionRoutes = map[string]bool{
	"reviewPAMEmergencyGrant":           true,
	"decideDriftRemediation":            true,
	"grantAccessBundleStandingApproval": true,
	"grantCAUpstreamStandingApproval":   true,
	"savePAMAutoApprovalRule":           true,
	"createSlackLinkCode":               true,
	// Recurring access reviews: deciding rows, answering an exception, choosing who
	// decides, and ending a round, which applies what happens to the undecided.
	"decideAccessCampaignItems":   true,
	"answerAccessException":       true,
	"createAccessDelegation":      true,
	"endAccessDelegation":         true,
	"reassignAccessCampaignItems": true,
	"closeAccessCampaignRound":    true,
	// Cases for privileged access: the lead's finding, the review, what a case keeps.
	"submitPAMCase":       true,
	"reviewPAMCase":       true,
	"reopenPAMCase":       true,
	"releasePAMCaseHolds": true,
	// Answers that are one person's own to give.
	"answerOwnerRole":              true,
	"attestOwner":                  true,
	"acceptOwnerRemediationAction": true,
	"acceptExpiryNotice":           true,
	"handOffExpiryNotice":          true,
	"resolveExpiryNotice":          true,
	// Disagreements and offers of another system or installation.
	"decideCMDBSyncItem":   true,
	"decideEstateConflict": true,
	"confirmEstateShare":   true,
	"acceptPolicyCenter":   true,
	"applyPolicyRelease":   true,
	"refusePolicyRelease":  true,
	// Whoever retires a certificate authority says that nothing needs it any more.
	"retireADCSAuthority": true,
	// A disagreement of two sources, and an address that trstctl suggests.
	"resolveOwnershipConflict":   true,
	"confirmVerificationAddress": true,
}

// decides reports whether an operation records a decision, which only a person may.
func decides(r route) bool { return r.approval || decisionRoutes[r.opID] }

// requirePersonRoute asks, before the operation touches anything, whether the caller's
// credential may decide.
func (a *API) requirePersonRoute(r route, next http.HandlerFunc) http.HandlerFunc {
	if !decides(r) {
		return next
	}
	return func(w http.ResponseWriter, req *http.Request) {
		principal, err := requestAuthzPrincipal(req.Context())
		if err == nil {
			err = authz.MayDecide(req.Context(), principal.TenantID)
			// Where the service is missing, such as a paid feature without its license, a
			// person would get no further: the answer names that first.
			if err != nil {
				if available, why := a.runtimeRouteAvailability(r, principal.TenantID); !available {
					err = errStatus(http.StatusForbidden, why+" Also, "+err.Error())
				}
			}
		}
		if err != nil {
			a.writeError(w, err)
			return
		}
		next(w, req)
	}
}
