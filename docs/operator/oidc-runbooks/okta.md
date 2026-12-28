# Okta OIDC Runbook

Okta can serve trstctl from either the org authorization server or a custom
authorization server. Use a custom authorization server such as
`/oauth2/default` when you need a `groups` claim, because that is where Okta exposes
claim rules.

## IdP Setup

1. Create an **OIDC - OpenID Connect** app integration.
2. Choose **Web Application** so the app is a confidential client.
3. Enable the **Authorization Code** grant. Do not use implicit flow.
4. Set **Sign-in redirect URIs** to
   `https://trstctl.example.com/auth/callback`.
5. Copy the Client ID and Client secret.
6. Assign the app to the Okta groups allowed to use trstctl.
7. In **Security -> API -> Authorization Servers -> default -> Claims**, add a
   `groups` claim:
   - Token type: ID token
   - Value type: Groups
   - Filter: `trstctl-.*`
   - Include in: Any scope
8. Add a back-channel logout URI when your Okta tenant exposes the feature:
   `https://trstctl.example.com/auth/oidc/back-channel-logout`.

The default custom authorization server issuer is:

```text
https://your-org.okta.com/oauth2/default
```

## trstctl Settings

[Store the Okta client secret](index.md#store-the-client-secret) as `sso/okta` in
the encrypted, tenant-scoped credential store (the workspace's secret store).
Then configure:

```sh
export TRSTCTL_AUTH_OIDC_ENABLED=true
export TRSTCTL_AUTH_OIDC_ISSUER=https://your-org.okta.com/oauth2/default
export TRSTCTL_AUTH_OIDC_CLIENT_ID=0oaexampleclientid
export TRSTCTL_AUTH_OIDC_CLIENT_SECRET_TENANT=11111111-1111-1111-1111-111111111111 # your workspace ID
export TRSTCTL_AUTH_OIDC_CLIENT_SECRET_REF=secret://sso/okta
export TRSTCTL_AUTH_OIDC_REDIRECT_URI=https://trstctl.example.com/auth/callback
# Everyone who may use this application signs in to one workspace, and may read it
# until an administrator gives them a role.
export TRSTCTL_AUTH_OIDC_DEFAULT_TENANT=11111111-1111-1111-1111-111111111111 # your workspace ID
export TRSTCTL_AUTH_OIDC_ALLOW_DEFAULT_TENANT=true
export TRSTCTL_AUTH_OIDC_DEFAULT_ROLES=viewer
```

trstctl reads the endpoints and signing keys from the issuer's discovery document at
the first sign-in, and follows the keys when they are replaced. A provider behind a
private CA also needs [its CA certificate](index.md#the-providers-certificate-and-an-installation-without-access-to-it).

To give people a workspace and roles by their groups instead, set
`TRSTCTL_AUTH_OIDC_GROUPS_CLAIM=groups` and
[map the groups](index.md#map-users-to-a-workspace). The mapping exists only in the
settings file; the variable alone gives nobody a role.

For the org authorization server, remove `/oauth2/default` from the issuer. It sends
groups only when they are asked for: also set `TRSTCTL_AUTH_OIDC_SCOPES=groups`.

## Verification

Start `/auth/login`. Okta should receive an authorization-code request with PKCE S256.
After `/auth/callback`, trstctl verifies the ID token against the Okta JWKS and signs
you in to the workspace.

Back-channel logout, when enabled in Okta, targets
`/auth/oidc/back-channel-logout`. trstctl validates the logout token before clearing
matching sessions.

## Troubleshooting

- If Okta says the user is not assigned to the application, assign the user or the
  user's `trstctl-*` group to the app integration.
- If the ID token has no groups, check the authorization-server claim rule. The app
  assignment and the claim filter are separate controls.
- If issuer validation fails, compare `TRSTCTL_AUTH_OIDC_ISSUER` with the discovery
  document's `issuer` value. Do not add or remove a trailing slash.

See the shared [OIDC runbook index](index.md) for the common hardening model.

## When a person leaves

Okta gives a refresh token only when the application has the Refresh Token grant and `offline_access` is in `auth.oidc.scopes`. Without it, trstctl can ask only while the access token lives. See [When a person leaves](../../features/platform-and-api.md#when-a-person-leaves).
