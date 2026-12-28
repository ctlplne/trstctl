# OIDC runbooks

These runbooks wire browser sign-on to the served trstctl OIDC path:
`/auth/login` starts the flow, `/auth/callback` completes it, `/auth/me` reads the
session, `/auth/logout` clears the session, and `/auth/oidc/back-channel-logout`
accepts logout tokens from providers that support back-channel logout.

OIDC logout matches the verified issuer and client, then the IdP subject and
`sid` when present. The `sid` is the IdP's identifier; it is not the trstctl
browser-cookie identifier. SAML and LDAP browser sessions sharing a username
are outside that match. A subject-only assertion revokes sessions whose ID
token was issued no later than the logout assertion; a `sid` assertion revokes
that exact IdP session. When both claims exist, both must match. The receiver
finds matching sessions through an indexed, provider-bound locator even when
the user's tenant came from an ID-token claim. It commits revocation and an
exact signed-assertion receipt together, so an identical retry after a lost
response succeeds while a changed assertion reusing the JTI is refused. A
callback carrying an ID token issued before the logout is refused. These
receipts are included in PostgreSQL backup and restore. The locator contains
only digests and is removed with the tenant or subject; it is rebuilt by a
new login, not restored from backup.

The locator migration makes already-issued OIDC cookies reauthenticate once.
Those cookies have no recoverable global subject binding, so the new server
rejects them instead of claiming an IdP logout reached them. SAML and LDAP
cookies remain in their own auth-method scope.

The local evaluation IdP can issue a signed logout assertion for its own
authenticated browser session at `/backchannel/logout-token`. Its HTML form
binds a single-use challenge to that IdP session; a stock client can POST the
returned `logout_token` to trstctl's `/auth/oidc/back-channel-logout` endpoint.
Keep the assertion in a private file during testing and omit it from screenshots
and reports. The same challenge returns the same signed assertion after a lost
response, and cannot be changed to a broader scope. This fixture is local QA
support; production IdPs send their own signed logout assertions.

Every provider page uses the same hardened shape:

- trstctl is a **confidential client**. [Store the client secret](#store-the-client-secret)
  in the encrypted, tenant-scoped credential store and point the server at it with
  `TRSTCTL_AUTH_OIDC_CLIENT_SECRET_TENANT` plus
  `TRSTCTL_AUTH_OIDC_CLIENT_SECRET_REF`.
- The authorization request uses **PKCE S256**, random `state`, and a random
  `nonce`. PKCE is not optional.
- When the IdP announces RFC 9207, the authorization response `iss` must name it.
- The ID token must verify against the configured issuer, audience, nonce, time
  window, and the provider's published key: RS256, RS384, RS512, ES256, ES384 or
  ES512. A token signed with the client secret (HS256) is refused.
- A user must map to exactly one tenant through a tenant claim, group mapping, or
  explicit single-tenant fallback. Missing mapping fails the login closed.

## Pick The Provider

| Provider | Issuer shape | Group claim shape | Runbook |
| --- | --- | --- | --- |
| Keycloak | `https://<host>/realms/<realm>` | `groups` string array | [keycloak.md](keycloak.md) |
| Authentik | `https://<host>/application/o/<slug>/` | `groups` string array from a property mapping | [authentik.md](authentik.md) |
| Okta | `https://<org>.okta.com/oauth2/default` or org issuer | `groups` string array from an authorization-server claim | [okta.md](okta.md) |
| Auth0 | `https://<tenant>.auth0.com/` | namespaced URL claim, for example `https://trstctl.example.com/auth/groups` | [auth0.md](auth0.md) |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` | `groups` string array of object IDs | [entra-id.md](entra-id.md) |
| Google Workspace | broker through Keycloak or Authentik | direct Google tokens do not carry groups | [google-workspace.md](google-workspace.md) |

## Common trstctl Settings

Every provider needs the same few settings. trstctl reads the rest, its endpoints and
signing keys, from `<issuer>/.well-known/openid-configuration` at the first sign-in,
and reads the keys again when the provider replaces them:

```sh
export TRSTCTL_AUTH_OIDC_ENABLED=true
export TRSTCTL_AUTH_OIDC_ISSUER=https://idp.example.com/issuer
export TRSTCTL_AUTH_OIDC_CLIENT_ID=trstctl-web
export TRSTCTL_AUTH_OIDC_CLIENT_SECRET_TENANT=11111111-1111-1111-1111-111111111111 # your workspace ID
export TRSTCTL_AUTH_OIDC_CLIENT_SECRET_REF=secret://sso/oidc-client
export TRSTCTL_AUTH_OIDC_REDIRECT_URI=https://trstctl.example.com/auth/callback
# Everyone who may use this application signs in to one workspace, and may read it
# until an administrator gives them a role.
export TRSTCTL_AUTH_OIDC_DEFAULT_TENANT=11111111-1111-1111-1111-111111111111 # your workspace ID
export TRSTCTL_AUTH_OIDC_ALLOW_DEFAULT_TENANT=true
export TRSTCTL_AUTH_OIDC_DEFAULT_ROLES=viewer
```

Set the issuer exactly as the provider's discovery document spells it, including a
trailing slash. Sessions are signed with the installation's own
[session secret](../../configuration.md#first-administrator-and-local-sign-in).

If sign-in ends at `/login?error=sign_in_refused`, the server log's `browser sign-in
refused` line gives the reason: the provider's own error, a certificate this server does
not trust, or an address it cannot reach. On Kubernetes, the default network policy
blocks the provider until you [allow it](https://github.com/ctlplne/trstctl/blob/main/deploy/helm/trstctl/README.md#single-sign-on).

## The provider's certificate, and an installation without access to it

For a provider whose server certificate comes from a private CA, name the CA
certificates in PEM form. They replace the system's for this provider:

```sh
export TRSTCTL_AUTH_OIDC_CA_FILE=/etc/trstctl/oidc/idp-ca.pem
```

A provider without a discovery document, or one whose documents this server must not
fetch, takes the same facts as settings:

```sh
export TRSTCTL_AUTH_OIDC_AUTH_ENDPOINT=https://idp.example.com/oauth2/v1/authorize
export TRSTCTL_AUTH_OIDC_TOKEN_ENDPOINT=https://idp.example.com/oauth2/v1/token
export TRSTCTL_AUTH_OIDC_JWKS_URL=https://idp.example.com/oauth2/v1/keys
```

Replace `JWKS_URL` with `TRSTCTL_AUTH_OIDC_JWKS_FILE=/etc/trstctl/oidc/idp-jwks.json` to
pin the keys. trstctl then never fetches them, and you replace the file and restart
whenever the provider replaces its keys. The server still calls the token endpoint at
each sign-in. Set
`TRSTCTL_AUTH_OIDC_AUTHORIZATION_RESPONSE_ISS_PARAMETER_SUPPORTED=true` only if the
provider announces `authorization_response_iss_parameter_supported`; Okta, Auth0 and
Microsoft Entra ID do not, and every sign-in would then be refused.

See [Configuration](../../configuration.md) for the complete browser SSO variable
table and [Platform & API](../../features/platform-and-api.md) for the served auth
surface.

## Store the client secret

Write the secret your provider issued into the workspace's own secret store, then
name it in the configuration. In the console, use **Secrets**, **Add secret**,
with the name `sso/oidc-client`. From the CLI, put the request in a private file
so the value stays out of your shell history. Both need the secrets surface,
`TRSTCTL_SECRETS_ENABLE_API=true`:

```sh
umask 077
"${EDITOR:-vi}" oidc-client.json   # {"name": "sso/oidc-client", "value": "<client secret>"}
trstctl-cli secrets store put -f oidc-client.json
rm oidc-client.json
```

Set `TRSTCTL_AUTH_OIDC_CLIENT_SECRET_TENANT` to that workspace's ID and
`TRSTCTL_AUTH_OIDC_CLIENT_SECRET_REF` to `secret://sso/oidc-client`, then restart
the control plane once to load the settings. The value is read at each sign-in,
so a later rotation (`trstctl-cli secrets store update sso/oidc-client -f
new-value.json`, with `{"value": "<new secret>"}`) needs no restart. Whoever may
read secrets in that workspace can reveal this one; keep it in a [restricted
environment](../../features/secrets.md#projects-environments-and-restricted-access-a235)
or in a workspace only administrators use.

To set up sign-in before the first start, when no workspace exists yet, put the
secret in a file only the trstctl user can read (mode `0600`) and use
`TRSTCTL_AUTH_OIDC_CLIENT_SECRET_REF=file:/etc/trstctl/oidc/client-secret`. A
`file:` reference takes no tenant setting. A public PKCE client needs no secret.

## Map users to a workspace

trstctl signs a user in only to a workspace (tenant) the user maps to; with no
match, sign-in ends at `/login?error=tenant_access_not_configured` and the
server log names the refused subject and issuer. Choose one:

- **One workspace for every user of this provider** (an evaluation, or a
  single-workspace installation): `TRSTCTL_AUTH_OIDC_DEFAULT_TENANT=<workspace ID>`
  and `TRSTCTL_AUTH_OIDC_ALLOW_DEFAULT_TENANT=true`. A person's roles come
  from their member record (SCIM groups, or **People and roles**), from group
  rows of the table below, or from `TRSTCTL_AUTH_OIDC_DEFAULT_ROLES`;
  a person with none signs in with no permissions.
- **The provider stamps the trstctl workspace ID into the token**:
  `TRSTCTL_AUTH_OIDC_TENANT_CLAIM=<claim name>` and
  `TRSTCTL_AUTH_OIDC_CLAIM_IS_TENANT=true`. The claimed workspace must exist.
  Without `CLAIM_IS_TENANT`, the claim value is only matched against `claim`
  rows in the mapping table below.
- **Per subject or group** (the usual production shape): the
  `auth.oidc.tenant_mappings` table in the configuration file
  (`TRSTCTL_CONFIG_FILE`); it has no environment form. For a second
  organization from its first token to its first administrator, see
  [the worked example](../../journeys/onboard-a-team.md#a-second-organization-from-its-first-token-to-its-first-administrator-in-the-console).

```yaml
auth:
  oidc:
    groups_claim: groups
    tenant_mappings:
      - group: trstctl-platform-admins
        tenant_id: 11111111-1111-1111-1111-111111111111
        roles: [admin]
      - group: trstctl-auditors
        tenant_id: 11111111-1111-1111-1111-111111111111
        roles: [auditor]
      - subject: 00u1abcd2EFGH3ijk4l5   # the provider's exact `sub`
        tenant_id: 11111111-1111-1111-1111-111111111111
        roles: [operator]
```

A subject row wins over a claim row, which wins over group rows.

trstctl asks the provider for the scopes `openid`, `email` and `profile`. Some providers
put the groups into the token only when a scope of its own is asked for, usually `groups`
(Dex, and Okta's org authorization server). Name it in `auth.oidc.scopes`, or in
`TRSTCTL_AUTH_OIDC_SCOPES`. While the token has no groups and group rows exist, the server
log says for each refused sign-in that the provider sent none.

To give one person a role, open **Operations → People and roles** and add a member
whose subject is that person's exact user ID at the provider, often an opaque string.
The person reads it in their own account menu after signing in. The server log also
names it, both when a sign-in is refused and when somebody without a member record
signs in.

## When a person leaves

While a person is signed in, trstctl asks their provider again where the provider gives something to ask with; most large providers need `offline_access` in `auth.oidc.scopes` for that. Without an open session nothing asks. See [When a person leaves](../../features/platform-and-api.md#when-a-person-leaves). For several replicas behind a load balancer, see [Several replicas behind a load balancer](../../features/platform-and-api.md#several-replicas-behind-a-load-balancer).
