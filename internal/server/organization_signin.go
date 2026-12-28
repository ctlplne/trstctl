// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/tenantsignin"
)

// organizationSignInBuilder runs a recorded OpenID Connect provider of one organization the
// way the deployment's own is run. A configuration is kept while its settings are unchanged,
// so the provider's addresses and keys are not read again at each sign-in.
func organizationSignInBuilder(d Deps) api.OrganizationSignInBuilder {
	var mu sync.Mutex
	built := map[string]*api.AuthConfig{}
	return func(tenantID string, s tenantsignin.Settings) (*api.AuthConfig, error) {
		raw, err := json.Marshal(s)
		if err != nil {
			return nil, err
		}
		key := tenantID + "\x00" + string(raw)
		mu.Lock()
		defer mu.Unlock()
		if cfg, ok := built[key]; ok {
			out := *cfg
			return &out, nil
		}
		o, err := organizationOIDC(d, tenantID, s)
		if err != nil {
			return nil, err
		}
		client := d.AuthHTTPClient
		if client == nil {
			if client, err = organizationOIDCClient(s.Issuer); err != nil {
				return nil, err
			}
		}
		cfg, err := buildOIDCAuthConfig(o, d.SecurityHeaders.TLS, client, d.Store, d.KEK, d.TenantCrypto)
		if err != nil {
			return nil, fmt.Errorf("server: the sign-in of organization %s: %w", tenantID, err)
		}
		// One entry for each organization's live way and draft; older ones are dropped.
		if len(built) >= maxBuiltOrganizationSignIns {
			clear(built)
		}
		built[key] = cfg
		out := *cfg
		return &out, nil
	}
}

const maxBuiltOrganizationSignIns = 1024

// organizationOIDCClient reaches public addresses over https and nothing else: an organization
// named this address, so neither the server's own services nor the operator's network may
// answer to it.
func organizationOIDCClient(issuer string) (*http.Client, error) {
	u, err := url.Parse(issuer)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return nil, errors.New("server: the identity provider of an organization needs an https address")
	}
	return netsec.SafeClient(10 * time.Second), nil
}

// organizationRedirectURI is this installation's sign-in callback, the address that each
// organization registers at its identity provider.
func organizationRedirectURI(d Deps) (string, error) {
	if uri := strings.TrimSpace(d.OIDC.RedirectURI); uri != "" {
		return uri, nil
	}
	if origin := strings.TrimRight(strings.TrimSpace(d.PublicOrigin), "/"); origin != "" {
		return origin + "/auth/callback", nil
	}
	return "", errors.New("server: set server.public_origin, so that an identity provider knows where to send people back")
}

func organizationOIDC(d Deps, tenantID string, s tenantsignin.Settings) (config.OIDC, error) {
	redirect, err := organizationRedirectURI(d)
	if err != nil {
		return config.OIDC{}, err
	}
	secretFile := d.AuthSessionSecretFile
	if secretFile == "" {
		secretFile = d.OIDC.SessionSecretFile
	}
	claim := s.GroupsClaim
	if claim == "" {
		claim = "groups"
	}
	o := config.OIDC{Enabled: true, Issuer: s.Issuer, ClientID: s.ClientID, RedirectURI: redirect,
		ClientSecretRef: s.ClientSecretRef, GroupsClaim: claim, Scopes: s.Scopes,
		SessionSecretFile: secretFile, SessionTTL: d.OIDC.SessionTTL}
	if s.ClientSecretRef != "" {
		o.ClientSecretTenant = tenantID
	}
	for _, m := range s.Groups {
		o.TenantMappings = append(o.TenantMappings, config.TenantMapping{Group: m.Group, TenantID: tenantID, Roles: m.Roles})
	}
	return o, nil
}
