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

// decisionRoutes are the operations that decide something and record it without a request in
// an approval queue: a review, an answer ahead of time, or the link that lets somebody
// answer from chat.
var decisionRoutes = map[string]bool{
	"reviewPAMEmergencyGrant":           true,
	"decideDriftRemediation":            true,
	"grantAccessBundleStandingApproval": true,
	"grantCAUpstreamStandingApproval":   true,
	"savePAMAutoApprovalRule":           true,
	"createSlackLinkCode":               true,
}

// requirePersonRoute applies decisionRoutes to one route.
func (a *API) requirePersonRoute(opID string, next http.HandlerFunc) http.HandlerFunc {
	if !decisionRoutes[opID] {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		principal, err := requestAuthzPrincipal(r.Context())
		if err == nil {
			err = authz.MayDecide(r.Context(), principal.TenantID)
		}
		if err != nil {
			a.writeError(w, err)
			return
		}
		next(w, r)
	}
}
