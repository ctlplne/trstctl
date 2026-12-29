// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

const (
	// maxSitesAsked and maxSettingAsked keep a request readable. What is cut stands with its digest.
	maxSitesAsked   = 20
	maxSettingAsked = 400
)

// decideDestinationChange asks a second person before certificates that a rule protects go to
// another place with their next renewal, and returns a context that carries the decision to the
// write. before is the destination as it is, or nil when the identities had none.
func (a *API) decideDestinationChange(ctx context.Context, tenantID string, before *store.DeploymentTarget, after store.DeploymentTarget, identities ...string) (context.Context, error) {
	if a.orch == nil || a.store == nil || (before != nil && !orchestrator.MovesCertificates(*before, after.Type, after.Config)) {
		return ctx, nil
	}
	requester := changeRequester(ctx)
	sites, err := a.orch.ProtectedSites(ctx, tenantID, requester, identities...)
	if err != nil {
		return ctx, err
	}
	if len(sites) > 0 {
		statement, err := a.destinationStatement(ctx, tenantID, before, after, sites)
		if err != nil {
			return ctx, err
		}
		// The starting point makes a later change of the same kind its own request.
		from := "settings:" + after.RevisionID + " of " + strings.Join(identities, ",")
		if before != nil {
			from = "revision:" + before.RevisionID
		}
		if err := a.decideGovernanceChange(ctx, tenantID, requester,
			strings.Join([]string{"destination", after.ID, from, crypto.SHA256Hex(after.Config)}, "\x00"), governedChange{
				Change: "destination.change", ResourceKind: "deployment_target", Action: "change", ResourceID: after.ID, Name: after.Name,
				From: from, Reason: "the next certificates go to another place", Statement: statement, ByRule: true,
			}); err != nil {
			return ctx, err
		}
	}
	return orchestrator.WithPlaceDecision(ctx, after), nil
}

// destinationStatement says which certificates go where, one sentence each.
func (a *API) destinationStatement(ctx context.Context, tenantID string, before *store.DeploymentTarget, after store.DeploymentTarget, sites []orchestrator.ProtectedSite) ([]string, error) {
	var out []string
	for _, site := range sites[:min(len(sites), maxSitesAsked)] {
		out = append(out, fmt.Sprintf("The next certificate of %s, for %s, and its private key go to the destination %s with the settings below. %s",
			site.Identity.Name, strings.Join(site.Names, ", "), after.Name, site.Why))
	}
	if more := len(sites) - maxSitesAsked; more > 0 {
		var rest []string
		for _, site := range sites[maxSitesAsked:] {
			rest = append(rest, site.Identity.ID+" "+strings.Join(site.Names, " "))
		}
		out = append(out, fmt.Sprintf("The same holds for %d more certificates (sha256 of the list: %s).", more, crypto.SHA256Hex([]byte(strings.Join(rest, "\n")))))
	}
	was := map[string]json.RawMessage{}
	if before != nil {
		if !strings.EqualFold(before.Type, after.Type) {
			out = append(out, fmt.Sprintf("The connector was %s and is now %s.", before.Type, after.Type))
		}
		if err := json.Unmarshal(before.Config, &was); err != nil && len(before.Config) > 0 {
			return nil, err
		}
	} else {
		out = append(out, "The certificate had no destination. The connector is "+after.Type+".")
	}
	now := map[string]json.RawMessage{}
	if err := json.Unmarshal(after.Config, &now); err != nil && len(after.Config) > 0 {
		return nil, err
	}
	var keys []string
	for key := range was {
		keys = append(keys, key)
	}
	for key := range now {
		if _, both := was[key]; !both {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	for _, key := range keys {
		old, value := a.settingWords(ctx, tenantID, key, was[key]), a.settingWords(ctx, tenantID, key, now[key])
		switch {
		case before == nil:
			out = append(out, fmt.Sprintf("%s is %s.", key, value))
		case !sameSetting(was[key], now[key]):
			out = append(out, fmt.Sprintf("%s was %s and is now %s.", key, old, value))
		}
	}
	return out, nil
}

func sameSetting(a, b json.RawMessage) bool {
	var x, y bytes.Buffer
	if json.Compact(&x, a) != nil || json.Compact(&y, b) != nil {
		return bytes.Equal(a, b)
	}
	return bytes.Equal(x.Bytes(), y.Bytes())
}

// settingWords is one setting as a person reads it. A machine is named, not only numbered.
func (a *API) settingWords(ctx context.Context, tenantID, key string, raw json.RawMessage) string {
	if len(raw) == 0 {
		return "not set"
	}
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil {
		return "not readable"
	}
	value := compact.String()
	var text string
	if json.Unmarshal(raw, &text) == nil {
		if value = "“" + text + "”"; text == "" {
			value = "empty"
		}
		if key == "required_agent_id" && text != "" {
			if agent, err := a.store.GetAgent(ctx, tenantID, text); err == nil {
				value = "the agent “" + agent.Name + "” (" + text + ")"
			}
		}
	}
	if runes := []rune(value); len(runes) > maxSettingAsked {
		value = string(runes[:maxSettingAsked]) + "… (cut; sha256 of the whole value: " + crypto.SHA256Hex([]byte(value)) + ")"
	}
	return value
}

// destinationIdentities checks that the caller may send the certificates of a destination to
// another place, and returns the identities that it is about.
func (a *API) destinationIdentities(ctx context.Context, tenantID string, current store.DeploymentTarget, connector string, config json.RawMessage) ([]string, error) {
	if !connectorTargetDestinationChanged(current, connector, config) {
		return nil, nil
	}
	bound, err := a.store.IdentityIDsBoundToDeploymentTarget(ctx, tenantID, current.ID)
	if err != nil || len(bound) == 0 {
		return nil, err
	}
	return bound, requireTargetRepointAuthority(ctx, tenantID)
}

// destinationApprovals is destinationIdentities for a plan, and says who else decides.
func (a *API) destinationApprovals(ctx context.Context, tenantID string, current store.DeploymentTarget, connector string, config json.RawMessage) ([]string, error) {
	bound, err := a.destinationIdentities(ctx, tenantID, current, connector, config)
	if err != nil || !orchestrator.MovesCertificates(current, connector, config) {
		return []string{}, err
	}
	sites, err := a.orch.ProtectedSites(ctx, tenantID, changeRequester(ctx), bound...)
	out := []string{}
	for _, site := range sites {
		out = append(out, "a second person approves that the next certificate of "+site.Identity.Name+" goes to the new place. "+site.Why)
	}
	return out, err
}

// destinationBefore is the destination as it is, or as it was last when it was deleted: the
// identities that went there still name it. It is nil for a new one.
func (a *API) destinationBefore(ctx context.Context, tenantID, id string) (*store.DeploymentTarget, error) {
	before, err := a.store.LastDeploymentTarget(ctx, tenantID, id)
	if store.IsNotFound(err) {
		return nil, nil
	}
	return &before, err
}

// applyDestination writes a destination of a change set or a baseline. A change that a second
// person decides waits as a request; applying the same set again after the approval goes on.
func (a *API) applyDestination(ctx context.Context, tenantID string, current any, next store.DeploymentTarget) (outcome, approval string, err error) {
	before, err := a.destinationBefore(ctx, tenantID, next.ID)
	if err != nil {
		return "", "", err
	}
	if before != nil {
		bound, err := a.store.IdentityIDsBoundToDeploymentTarget(ctx, tenantID, before.ID)
		if err != nil {
			return "", "", err
		}
		ctx, err = a.decideDestinationChange(ctx, tenantID, before, next, bound...)
		var pending *decisionPendingError
		if errors.As(err, &pending) {
			return BaselinePendingApproval, pending.requestID, nil
		}
		if err != nil {
			return "", "", err
		}
	}
	if _, err := a.orch.UpsertDeploymentTarget(ctx, tenantID, next); err != nil {
		return "", "", err
	}
	return createdOrUpdated(current), "", nil
}
