# Authentik OIDC Runbook

Authentik works well with trstctl because it can emit a simple `groups` claim through
OAuth2/OpenID property mappings. Treat Authentik as the IdP and trstctl as a
confidential client.

## IdP Setup

1. In Authentik, create an **OAuth2/OpenID Provider** named `trstctl-web`.
2. Set **Client type** to **Confidential** and save the generated client secret.
3. Set the redirect URI to exactly `https://trstctl.example.com/auth/callback`.
4. Set the signing key to an RSA or ECDSA key that appears in Authentik's JWKS.
5. Create an Application with slug `trstctl` and attach the provider.
6. Add or verify a property mapping that emits groups:

   ```python
   return [group.name for group in user.ak_groups.all()]
   ```

7. Include the `groups` scope in the provider so the mapping reaches the ID token.
8. Add the back-channel logout URL when your Authentik version exposes it:
   `https://trstctl.example.com/auth/oidc/back-channel-logout`.

The usual issuer for application slug `trstctl` is:

```text
https://authentik.example.com/application/o/trstctl/
```

## trstctl Settings

[Store the Authentik client secret](index.md#store-the-client-secret) as
`sso/authentik` in the encrypted, tenant-scoped credential store (the workspace's
secret store). Then set:

```sh
export TRSTCTL_AUTH_OIDC_ENABLED=true
export TRSTCTL_AUTH_OIDC_ISSUER=https://authentik.example.com/application/o/trstctl/
export TRSTCTL_AUTH_OIDC_CLIENT_ID=trstctl-web
export TRSTCTL_AUTH_OIDC_CLIENT_SECRET_TENANT=11111111-1111-1111-1111-111111111111 # your workspace ID
export TRSTCTL_AUTH_OIDC_CLIENT_SECRET_REF=secret://sso/authentik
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

## Verification

Open `/auth/login` and confirm the Authentik authorize URL contains PKCE S256, a
nonce, and state. After callback, trstctl validates the ID token and signs you in to
the workspace.

Back-channel logout uses the same `/auth/oidc/back-channel-logout` endpoint as every
other provider. If Authentik cannot send logout tokens in your version, keep the
session TTL short and rely on `/auth/logout` for user-initiated logout.

## Troubleshooting

- Authentik issuer URLs are sensitive to the trailing slash. Match
  `TRSTCTL_AUTH_OIDC_ISSUER` to the `issuer` value in discovery metadata.
- If `groups` is missing, the property mapping exists but is not included in the
  provider scopes. Add the `groups` scope and try a fresh login.
- If token verification fails after a signing-key change, the installation pins the
  keys: refresh the file `TRSTCTL_AUTH_OIDC_JWKS_FILE` names and restart, or leave that
  setting out.

See the shared [OIDC runbook index](index.md) for the common hardening model.

## When a person leaves

authentik gives a refresh token only when the `offline_access` scope is mapped to the provider and listed in `auth.oidc.scopes`. Without it, trstctl asks the userinfo endpoint until the access token runs out. See [When a person leaves](../../features/platform-and-api.md#when-a-person-leaves).
