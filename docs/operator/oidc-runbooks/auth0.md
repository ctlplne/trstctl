# Auth0 OIDC Runbook

Auth0 requires custom claims to use a URL-shaped namespace. Register trstctl as a
confidential client, then make the group claim look like
`https://trstctl.example.com/auth/groups`, not bare `groups`. The values inside the
claim are still normal group names.

## IdP Setup

1. Create an Auth0 **Regular Web Application** named `trstctl-web`.
2. Keep **Token Endpoint Authentication Method** on a confidential-client method.
3. Set **Allowed Callback URLs** to exactly
   `https://trstctl.example.com/auth/callback`.
4. Set **Allowed Web Origins** to `https://trstctl.example.com`.
5. Add the back-channel logout URL if your Auth0 plan and tenant settings expose it:
   `https://trstctl.example.com/auth/oidc/back-channel-logout`.
6. Pick a namespace, for example `https://trstctl.example.com/auth/`.
7. Create a Login Action that reads your chosen group source and writes a namespaced
   ID-token claim:

   ```javascript
   exports.onExecutePostLogin = async (event, api) => {
     const groups = (event.user.app_metadata && event.user.app_metadata.groups) || [];
     api.idToken.setCustomClaim("https://trstctl.example.com/auth/groups", groups);
   };
   ```

8. Attach the Action to the Login flow and test that the ID token contains the claim.

The issuer includes the trailing slash:

```text
https://example-tenant.us.auth0.com/
```

## trstctl Settings

[Store the Auth0 client secret](index.md#store-the-client-secret) as `sso/auth0`
in the encrypted, tenant-scoped credential store (the workspace's secret store).
Then configure:

```sh
export TRSTCTL_AUTH_OIDC_ENABLED=true
export TRSTCTL_AUTH_OIDC_ISSUER=https://example-tenant.us.auth0.com/
export TRSTCTL_AUTH_OIDC_CLIENT_ID=auth0-client-id
export TRSTCTL_AUTH_OIDC_CLIENT_SECRET_TENANT=11111111-1111-1111-1111-111111111111 # your workspace ID
export TRSTCTL_AUTH_OIDC_CLIENT_SECRET_REF=secret://sso/auth0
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
`TRSTCTL_AUTH_OIDC_GROUPS_CLAIM=https://trstctl.example.com/auth/groups` and
[map the groups](index.md#map-users-to-a-workspace). The mapping exists only in the
settings file; the variable alone gives nobody a role.

## Verification

Start `/auth/login` and inspect the Auth0 authorize URL. It must carry PKCE S256,
state, nonce, and `redirect_uri=https://trstctl.example.com/auth/callback`. After the
callback, trstctl verifies the ID token and signs you in to the workspace.

If back-channel logout is enabled, Auth0 sends logout tokens to
`/auth/oidc/back-channel-logout`; trstctl verifies those tokens before session
revocation. If your Auth0 tenant does not support back-channel logout, rely on
`/auth/logout` plus short browser-session TTLs.

## Troubleshooting

- If groups are visible at jwt.io but trstctl maps no roles, check that
  `TRSTCTL_AUTH_OIDC_GROUPS_CLAIM` is the full namespaced URL.
- If Auth0 strips the claim, the Action used a non-namespaced key. Auth0 requires URL
  shape for custom claims.
- If issuer validation fails, keep the trailing slash in
  `TRSTCTL_AUTH_OIDC_ISSUER`; Auth0 emits it in the `iss` claim.

See the shared [OIDC runbook index](index.md) for the common hardening model.

## When a person leaves

Auth0 gives a refresh token only when the application allows offline access and `offline_access` is in `auth.oidc.scopes`. Without it, trstctl can ask only while the access token lives. See [When a person leaves](../../features/platform-and-api.md#when-a-person-leaves).
