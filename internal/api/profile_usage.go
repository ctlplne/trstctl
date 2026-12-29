// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// Where a certificate rule is used. A rule decides the lifetime of what a protocol
// issues only through one of these bindings.
const (
	profileUseDeploymentDefault = "deployment_default"
	profileUseSCEPPolicy        = "scep_challenge_policy"
	profileUseACMEKey           = "acme_external_account_key"
	profileUseIdentity          = "identity"
)

// profileIdentitiesListed bounds how many identities one rule links to; the count is whole.
const profileIdentitiesListed = 10

// profileUse is one place that names a certificate rule.
type profileUse struct {
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
	// ID is set for an identity, so the console can link to it.
	ID string `json:"id,omitempty"`
}

// WithDefaultProfileName tells the rule list which rule the deployment applies when
// nothing pins another one (ca.default_profile).
func WithDefaultProfileName(name string) Option {
	return func(c *config) { c.defaultProfileName = strings.TrimSpace(name) }
}

// profileUsage maps each rule name to the places that name it: the deployment
// default, the SCEP challenge policies that pin it, and the ACME external account
// keys that pin it.
func (a *API) profileUsage(ctx context.Context, tenantID string) (map[string][]profileUse, error) {
	uses := map[string][]profileUse{}
	if a.defaultProfileName != "" {
		uses[a.defaultProfileName] = append(uses[a.defaultProfileName], profileUse{Kind: profileUseDeploymentDefault})
	}
	policies, err := a.store.ListMDMSCEPPolicies(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, p := range policies {
		if p.SCEPProfile != "" {
			uses[p.SCEPProfile] = append(uses[p.SCEPProfile], profileUse{Kind: profileUseSCEPPolicy, Name: p.Name})
		}
	}
	if a.acmeEAB != nil {
		posture, err := a.acmeEAB(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		for _, key := range posture.Items {
			if key.Profile != "" {
				uses[key.Profile] = append(uses[key.Profile], profileUse{Kind: profileUseACMEKey, Name: key.KeyID})
			}
		}
	}
	for name := range uses {
		sort.SliceStable(uses[name], func(i, j int) bool {
			if uses[name][i].Kind != uses[name][j].Kind {
				return uses[name][i].Kind < uses[name][j].Kind
			}
			return uses[name][i].Name < uses[name][j].Name
		})
	}
	return uses, nil
}

// profileIssuerNames maps the id of each private authority to its name, so the list
// can say which CA a rule issues from.
func (a *API) profileIssuerNames(ctx context.Context, tenantID string) (map[string]string, error) {
	authorities, err := a.store.ListCAAuthorities(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(authorities))
	for _, ca := range authorities {
		names[ca.ID] = ca.CommonName
	}
	return names, nil
}

// addIdentityUses adds the identities issued and renewed under each rule, and returns how
// many each rule has. A caller who may not read identities learns neither.
func (a *API) addIdentityUses(ctx context.Context, tenantID string, uses map[string][]profileUse) (map[string]int, error) {
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	if !ok || !principal.Can(authz.IdentitiesRead, authz.Scope{TenantID: tenantID}) {
		return nil, nil
	}
	named, err := a.store.IdentitiesByProfile(ctx, tenantID, profileIdentitiesListed)
	if err != nil {
		return nil, err
	}
	counts := make(map[string]int, len(named))
	for rule, group := range named {
		counts[rule] = group.Total
		for _, identity := range group.First {
			uses[rule] = append(uses[rule], profileUse{Kind: profileUseIdentity, Name: identity.Name, ID: identity.ID})
		}
	}
	return counts, nil
}

// withProfileUsage fills the places a rule is used and the name of its issuing CA.
func withProfileUsage(items []profileResponse, recs []store.ProfileRecord, uses map[string][]profileUse, counts map[string]int, issuers map[string]string) {
	for i := range items {
		if !recs[i].Active {
			continue
		}
		items[i].UsedBy = uses[items[i].Name]
		items[i].IdentityCount = counts[items[i].Name]
		var spec struct {
			ManagedCAID string `json:"managed_ca_id"`
		}
		if json.Unmarshal(items[i].Spec, &spec) == nil && spec.ManagedCAID != "" {
			items[i].IssuingCA = issuers[spec.ManagedCAID]
		}
	}
}
