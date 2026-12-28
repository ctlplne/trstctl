# Onboard a team as a tenant

<!-- trstctl:journey-census:start -->
!!! success "Served path — wiring census 84/84"

    The Definition-of-Done census reports **84/84 required capabilities served**: **12 of 84 census rows launch the shipped binary** and **72 of 84 are proved through the production-assembled handler**.
    Production-assembled means production `buildRunDeps` output driving the assembled `Server.Handler` in-process, with a hand-built `Deps` rejected; only the process launch differs.
    This journey uses no separately proof-gated capability row; it stays on core served surfaces.
    Core surfaces guarded by route and journey tests: `tenant_rls`, `oidc`, `rbac`, `policy`, `audit_export`.
    This badge is generated from `wiring-census.json`; `make journey-census-check` fails closed if the census or this page drifts.
<!-- trstctl:journey-census:end -->

## Goal

You will give a team its own isolated slice of trstctl: a tenant whose data no other
team can read, browser sign-in through your existing identity provider, roles that
decide who can do what, a default-deny policy on the dangerous actions, and a
tamper-evident record of everything that happens. The outcome is a team that logs in
with its own accounts, holds exactly the permissions it should, and leaves an audit
trail you can hand to a security reviewer. This is for an operator setting up a new
group on a shared trstctl deployment.

## Before you start

- A running control plane and an admin API token from
  [Getting started](../getting-started.md) (`trstctl token create` mints the first
  one; it deliberately cannot self-issue certificates).
- The CLI pointed at your server via `TRSTCTL_SERVER` and `TRSTCTL_TOKEN` — see
  [Getting started](../getting-started.md).
- An OpenID Connect, SAML 2.0, or LDAP / Active Directory provider (Entra ID, Okta,
  Ping, Google, Keycloak, OpenLDAP, AD, and the like) if you want browser sign-in. See
  [Platform & API](../features/platform-and-api.md).
- A SCIM-capable identity provider if you want automatic user provisioning and
  deprovisioning. The same providers that handle SSO commonly expose SCIM 2.0.

## Steps

If the teams will use the built-in issuing CA, assign the DNS names of each team first,
the one that is already there included, and restart the control plane:
[Tenant names under the platform CA](../configuration.md#tenant-names-under-the-platform-ca).
With two tenants that CA signs only assigned names, and step 1 is refused while existing
certificates would stop renewing. Teams with their own private or external CA need no
assignment.

1. Pick a tenant id for the team and mint a tenant-scoped token. Isolation between
   tenants is enforced by the database itself, so one team can never read another's
   data — see [Platform & API](../features/platform-and-api.md).

   ```sh
   umask 077
   docker compose -f deploy/docker/docker-compose.yml exec -T trstctl \
     /usr/local/bin/trstctl token create \
     --tenant 22222222-2222-2222-2222-222222222222 \
     --subject payments-team > ./payments-team-api-token
   export TRSTCTL_TOKEN="$(cat ./payments-team-api-token)"
   # The trst_... token is shown once and the file is mode 0600 because of umask.
   ```

   Outside Compose, run the same server command inside the control-plane custody
   boundary with the deployed PostgreSQL/signer/audit configuration; never mint
   from an unconfigured workstation binary.

   -> you have a credential confined to the new tenant; every CLI/API call with it acts
   only on that team's data.

2. Wire browser sign-in to your identity provider. For OIDC, set the issuer, client
   id, redirect URI and, for a confidential client, its
   [secret](../operator/oidc-runbooks/index.md#store-the-client-secret). For SAML, set
   the SP entity ID, metadata URL, ACS URL, and
   IdP metadata file. For LDAP / Active Directory, set the directory URL, user lookup
   or direct-bind template, and group search. The callback
   verifies the OIDC id_token, SAML signature, or LDAP bind before minting an
   `HttpOnly` session cookie. See [Platform & API](../features/platform-and-api.md).

   ```sh
   export TRSTCTL_AUTH_OIDC_ENABLED=true
   export TRSTCTL_AUTH_OIDC_ISSUER=https://login.example.com/
   export TRSTCTL_AUTH_OIDC_CLIENT_ID=trstctl-web
   export TRSTCTL_AUTH_OIDC_REDIRECT_URI=https://trstctl.example.com/auth/callback
   ```

   Open the console sign-in page and use one of the configured methods:

   - **Continue with SSO** starts OIDC sign-in with your identity provider.
   - **Continue with SAML** starts SAML sign-in with your identity provider.
   - **Sign in with LDAP** sends the **Directory username** and **Password**
     fields to this deployment's configured directory verifier. Enter the directory
     password, not a trstctl API token. Password whitespace is preserved.

   Only enabled methods appear. A SAML-only or LDAP-only deployment does not need
   OIDC enabled to offer browser sign-in. Tenant SAML and LDAP require the
   Enterprise SSO feature; see [Browser SSO](../configuration.md#browser-sso).
   Use the deployment's HTTPS console URL for browser sign-in.

   -> a successful sign-in creates a session that authorizes API calls under the
   user's mapped tenant and roles. The LDAP form checks that the session exists
   before opening the console. An enabled but incomplete OIDC, SAML, or LDAP block
   fails closed at startup.

   If directory credentials are rejected, check the username and re-enter the
   password. The form clears the password after each submitted attempt. If too
   many attempts are reported, wait before retrying. If sign-in still cannot be
   completed, ask the administrator to check directory connectivity and tenant
   mapping. A verified directory identity alone does not grant tenant access.
   When the page says browser sign-in is not configured, an administrator must
   configure a supported method; a scoped API token is not a browser password.

   Open a bookmarked console page while signed out, then complete sign-in with
   each configured method. The browser should return to the same page with its
   query filters and fragment. OIDC tenant-mapping recovery retains that page for
   a later retry. For SAML, complete the login within ten minutes; if its return
   context expires or is rejected, restart from the bookmarked page. Login started
   directly at the SAML identity provider uses the configured default page.

3. Map each signed-in user to the right tenant so two users in different teams see only
   their own data. Use a configurable id_token/SAML claim, an LDAP group mapping, or an
   explicit subject/claim/group mapping; a user who maps to no tenant is rejected. See
   [Platform & API](../features/platform-and-api.md).

   ```yaml
   auth:
     oidc:
       groups_claim: groups
       tenant_mappings:
         - group: payments-team
           tenant_id: 22222222-2222-2222-2222-222222222222
           roles: [operator]
   ```

   The settings file (`TRSTCTL_CONFIG_FILE`) is YAML or JSON.

   -> each browser session is confined to its mapped tenant; cross-team leakage is
   denied at the database layer.

4. Turn on SCIM provisioning if the IdP should manage team membership. Create one
   high-entropy bearer token per tenant, store it in a root-readable secret file, and
   point the IdP at `/scim/v2`. The token is tenant-bound in trstctl config; SCIM
   payloads do not choose the tenant. Match the provisioned identity to the actual
   login principal: by default SCIM `userName` must equal the OIDC `sub` (or the
   configured SAML/LDAP subject). If the IdP uses an email for `userName`, explicitly
   configure `subject_attribute: externalId` and map the exact login subject into
   `externalId` at the IdP. An arbitrary directory ID or email is not equivalent.
   See [the subject-binding and migration contract](../configuration.md#scim-provisioning).

   ```yaml
   auth:
     scim:
       enabled: true
       tokens:
         - name: okta-payments
           tenant_id: 22222222-2222-2222-2222-222222222222
           token_file: /etc/trstctl/scim/okta-payments.token
   ```

   Configure IdP groups to match trstctl role names (`admin`, `operator`, `viewer`,
   `auditor`, `ra-officer`). When the IdP adds Alice to the `viewer` group, SCIM writes
   that role into Alice's tenant membership; when the IdP sends `active:false` or
   DELETE, Alice is offboarded and her session loses access on the next request.

   -> membership changes in the IdP become live trstctl RBAC changes without a manual
   role edit. Prove the mapping with one test user: grant a group, observe the
   permission in that user's real session, then disable the user and verify both
   the existing session and an issued API token are denied. Removing a group after
   disabling the user must keep access denied.

5. Decide who can do what with roles. trstctl ships `admin`, `operator`, `viewer`,
   `auditor`, and `ra-officer` (which can request but not self-issue certificates). For
   people who only work with secrets, `secrets-developer` (reads and writes secrets, no
   management of access) and `secrets-reader` (reads them) keep one team's developers out
   of another team's restricted projects; see "Two teams in one tenant" in
   [Secrets](../features/secrets.md#two-teams-in-one-tenant). The required permission is checked on every route and returns `403` on failure. See
   [Policy & governance](../features/policy-and-governance.md).

   -> a `viewer` can read inventory but not mint or read secret values; an
   `ra-officer` can request a certificate but cannot issue it — the
   registration-authority separation, enforced, not assumed.

   The default bootstrap token from step 1 cannot assign member roles. It lacks
   `access:role.assign`; trying to add even a viewer returns 403. An administrator
   who already holds that permission can use **Operations → People and roles**.
   For the first member of a new tenant, the deployment administrator can instead
   create a separate role-provisioning token inside the same custody boundary:

   ```sh
   umask 077
   docker compose -f deploy/docker/docker-compose.yml exec -T trstctl \
     /usr/local/bin/trstctl token create \
     --tenant 22222222-2222-2222-2222-222222222222 \
     --subject team-role-provisioner \
     --scopes access:read,access:write,access:role.assign \
     > ./team-role-provisioner-token
   ```

   This credential can assign privileged roles. Give it only to the administrator
   doing this setup, and revoke it when the handoff is complete. It has no direct
   certificate-issuance permission. Do not add these permissions to the default
   bootstrap token or use a wildcard scope.

   It can grant every role except `admin`: only a caller that already holds every
   permission can create an administrator, so an `operator` cannot either. Make the
   tenant's first administrator through the step 3 mapping, for example a subject
   or group mapping with `roles: [admin]`; that administrator can then grant
   `admin` to others in **People and roles**.

   Obtain the new member's exact subject from the configured identity provider.
   An email address is correct only if that provider uses it as the subject. The
   member's tenant must match the claim or mapping from step 3. Create the member
   through `PUT /api/v1/access/members/{subject}` with an `Idempotency-Key`; the
   caller needs both `access:write` and `access:role.assign`. URL-encode the subject
   in the path. The provisioning subject and target subject must differ because
   self-assignment is refused. For example, the request body for a reader is:

   ```json
   {"display_name":"Team reader","roles":["viewer"]}
   ```

   Use `admin` only for the person explicitly authorized to administer the team.
   Roles set on a member replace the roles that person would otherwise receive at
   sign-in from a tenant mapping or `default_roles`, and a change applies on their
   next request. If projection is delayed, the pending role command temporarily
   grants that browser session no permissions; it never falls back to the old
   cookie roles. A failed authority read returns an error. A member record
   without roles keeps the sign-in roles after projection completes.
   In **People and roles**, open **SSO groups and role bindings** and choose
   **Edit roles** on the person's row. The dialog locks the exact sign-in
   subject, shows the current roles, and reads the roster back after saving.
   A SCIM-managed row directs you to change the source identity provider;
   an operator cannot silently replace its SCIM binding with a manual edit.
   Verify the member through `GET /api/v1/access/members`, then have that person
   sign in with the configured identity provider; `GET /auth/me` in that session
   returns the roles it actually holds. A successful member creation does not
   itself prove the sign-in subject and tenant mapping are correct.

   If SSO verifies the account but no tenant mapping matches, the browser returns
   to sign-in with an explanation. Check the exact IdP subject, tenant mapping and
   membership before trying again. This failure grants no application session;
   API clients continue to receive a 403 problem response.

   `POST /api/v1/access/api-tokens` accepts only your authenticated subject and
   scopes you already hold. Each approver signs in or mints their own token.
   To provision a service identity, authenticate as that identity through its
   configured machine method before minting its key, or use the local
   custody-bound bootstrap command. API tokens expire after
   90 days unless the request asks for sooner (`auth.api_tokens.max_lifetime`).

   Finally, list `GET /api/v1/access/api-tokens`, identify the bootstrap token
   by its exact subject and id, and revoke that id with
   `DELETE /api/v1/access/api-tokens/{id}` and a new `Idempotency-Key`. The original
   bootstrap token can perform this cleanup. Confirm 204, then confirm the revoked
   credential receives 401 on its next protected request. Keep the audit event;
   remove the local token file only after the revocation is confirmed.

6. Turn on default-deny policy for the dangerous actions and require a second approver.
   With the policy gate enabled, every issue, deploy, and revoke is denied unless your
   Rego explicitly allows it, and a privileged action needs a *distinct* approver
   (self-approval is rejected). See [Policy & governance](../features/policy-and-governance.md).

   ```yaml
   ca:
     policy:
       enabled: true
       require_approval: true
   ```

   A minimal default-deny policy:

   ```rego
   package trstctl.policy

   default allow := false

   allow if input.action == "revoke"

   allow if {
   	input.action == "issue"
   	input.profile != ""
   }
   ```

   -> issuance now requires both a bound profile and a second person, and an approval is
   recorded via `POST /api/v1/identities/{id}/approvals`.

7. Add an ABAC deny overlay for runtime guardrails. RBAC says who may issue; ABAC says
   whether this exact request is allowed right now. Use it for attributes such as
   environment, identity tags, current UTC hour, or an operator-set change-window flag.

   ```yaml
   auth:
     abac:
       enabled: true
       environment:
         change_window: "false"
       module: |
         package trstctl.abac
         default deny := false
         default reason := ""
         deny if {
           input.permission == "certs:issue"
           input.resource.env == "prod"
           input.env.change_window != "true"
         }
         reason := "prod certificates may issue only during a change window" if {
           deny
         }
   ```

   -> a caller with `certs:issue` can still issue staging credentials, but a prod
   identity tagged `env=prod` is denied until `change_window=true` is set in
   `auth.abac.environment`. The ABAC module is deny-only and fail-closed.

8. Confirm the trail. Every action is recorded as an immutable, hash-chained event, and
   you can export a signed evidence bundle for a reviewer. See
   [Policy & governance](../features/policy-and-governance.md).

   ```sh
   trstctl-cli audit events --type policy.abac.decision --since 2026-01-01T00:00:00Z --limit 100
   trstctl-cli audit export --since 2026-01-01T00:00:00Z --until 2026-06-01T00:00:00Z
   ```

   -> you can show exactly who did what, when, and that the record was not altered
   (any tampering breaks the chain).

## A second organization, from its first token to its first administrator in the console

Local sign-in (a user name and a passphrase) belongs to the installation's first
organization. People of every further organization sign in through an identity provider
(OIDC, SAML or LDAP) that maps them to it. There is no local sign-in for them:
an invitation needs a session of the organization it is for, `trstctl admin local-signin
reset` needs an existing passphrase, and `trstctl setup-link` ends once the installation is
set up. This example takes a second organization, `payments`, from nothing to its first
administrator in the console. It assumes two control-plane replicas that read one settings
file (see [What replicas share](../operations.md#what-replicas-share)), the first
organization already set up, and an OIDC provider whose id token carries a claim or a
group that names the people of `payments`. Every `trstctl` command below reads that
same file; run them with the same environment as the replicas.

1. **Name the organizations.** The first organization's ID is on the line that
   `trstctl token create --claimed` prints on standard error. Make an ID for the new one.

   ```sh
   trstctl token create --claimed --subject ops 2>&1 >/dev/null | head -1
   second="$(uuidgen | tr 'A-Z' 'a-z')"; echo "$second"
   ```

2. **Assign each organization its DNS names, and map the provider's people.** With two
   organizations the built-in CA signs only the names that are assigned
   ([Tenant names under the platform CA](../configuration.md#tenant-names-under-the-platform-ca)),
   and `token create` refuses the second organization while the first has live
   certificates from that CA and no names are assigned. `redirect_uri` is part of the
   settings file, because the host commands read the same file and refuse an enabled
   provider without one.

   ```yaml
   ca:
     tenant_dns_namespaces:
       <first organization ID>: [apps.example.com]
       <second organization ID>: [payments.example.com]
   auth:
     oidc:
       enabled: true
       issuer: https://login.example.com/
       client_id: trstctl-web
       client_secret_ref: file:/etc/trstctl/oidc/client-secret
       redirect_uri: https://trstctl.example.com/auth/callback
       groups_claim: groups
       tenant_mappings:
         - {group: payments-admins, tenant_id: <second organization ID>, roles: [admin]}
   ```

   The secret file must be readable by the trstctl user only (mode `0600`); a looser
   one is refused when somebody signs in. Some providers send the groups only when they
   are asked for: add `scopes: [groups]`. For a provider whose token carries a claim
   instead of groups, set `tenant_claim: tenant` and use a row such as
   `{claim: payments, tenant_id: <second organization ID>, roles: [admin]}`.
   A subject row (`{subject: <the provider's exact sub>, ...}`) names one person.
   The row gives its roles to everyone it matches, so use a group that holds only the
   people who should administer the organization, then narrow the role later in
   **Operations → People and roles**.

3. **Restart one replica after the other.** Stop `a`, start it, wait until it is
   ready, and only then do the same to `b`. The other replica serves meanwhile, and
   browser sessions stay valid because the replicas share the session secret.

   ```sh
   trstctl --ready-check   # on the replica that was restarted; repeat until it succeeds
   trstctl-cli platform system | jq .replica   # both replicas name the same leader
   ```

4. **Check that the names are in force.** `trstctl --check-config` lists the names of
   each organization, one line each. It cannot tell whether an organization is
   registered, because that is in the database; compare the list with the IDs you
   made in step 1.

   ```sh
   trstctl --check-config | sed -n '/ca.tenant_dns_namespaces/,/^postgres/p'
   ```

5. **Make the organization's first token.** The command prints one more line on
   standard error: the people of this organization sign in through an identity
   provider.

   ```sh
   umask 077
   trstctl token create --tenant "$second" --tenant-name "Payments" --subject payments-bootstrap --scopes '*' > payments-token
   ```

   Now a request for a name that is not assigned to the organization is refused when it is
   made, with the code `builtin_ca_names_refused`:

   ```sh
   export TRSTCTL_TOKEN="$(cat payments-token)"
   trstctl-cli identities transition "$id" --csr apps.csr   # a name under apps.example.com: 409
   ```

6. **Sign in as the first administrator.** Open the console's sign-in page and choose
   **Continue with SSO**. A person of `payments-admins` lands in the new organization
   with the `admin` role; `GET /auth/me` in that session names the organization and the
   role. A person who matches no row returns to sign-in with
   `tenant_access_not_configured`, and the server log names the subject and the issuer.
   From here the administrator adds people in **Operations → People and roles**,
   and no further local account is needed.

   A reader who asks the other way sees the same pointer: the invitation route
   refuses a session of this organization, and `trstctl admin local-signin reset`
   refuses a name that has no local passphrase, with the line from step 5.

7. **With one administrator, turn on single-operator approval before the first certificate.** A certificate rule
   that asks for approval needs a second person, and a request waits until one decides. While the organization has
   only one person who can decide, that administrator opens **Approvals**, turns on **single-operator mode** and
   approves their own request with **Approve as the only operator**. The audit record says so. Add a second
   administrator when you can, and turn the mode off again.

## Where next

- [migrate-from-existing-ca.md](migrate-from-existing-ca.md) — bring the team's
  existing certificates under trstctl.
- [manage-secrets.md](manage-secrets.md) — give the team's apps managed secrets.

**Journey:** J6
**Steps through:** F40, F8, F13, SCIM 2.0, F28, F29, F9, F58
