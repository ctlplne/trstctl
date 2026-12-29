# Start here: managed service providers

<!-- edition-ledger:begin paid-provider_plane -->
> **Needs a Provider license:** Provider plane (`provider_plane`). Without one it is refused, and the message says that it needs a license.
> When a license ends, everything goes on for 30 days of grace; after that, the Provider console only reads. Each customer's own sign-in and its control over provider access keep working.
<!-- edition-ledger:end paid-provider_plane -->

Running trstctl for others as a hosted or managed service needs a Provider license. Everything
each customer uses to see and to end your access is free.

You operate machine identity for several customers and need one control plane that
keeps them apart, proves what was done for whom, and lets your operators work across
customers without a customer ever seeing another's records. This page names what
exists today, what is edition-gated, and how to evaluate it honestly.

## What exists today

- **Tenant isolation is the datastore's job, not the operator's discipline.** Every
  table is row-level-secured by tenant; a token is minted for one tenant and carries
  its scopes. A customer-B token asking for a customer-A identity, owner, target or
  transition gets `404`/`403` with no A data in the body.
- **People of a customer sign in through that customer's identity provider.** Local
  sign-in belongs to the installation's first organization. For every other customer,
  map the provider's group or claim to the customer and its administrator role:
  [A second organization, from its first token to its first administrator in the console](../journeys/onboard-a-team.md#a-second-organization-from-its-first-token-to-its-first-administrator-in-the-console).
- **Provider operations** (`/api/v1/managed-offering/tenants`, provider usage
  evidence, per-customer entitlement) need a Provider license; see
  [Plan and license](../editions.md) for what each edition includes and
  [Install, renew and move a license](../license-lifecycle.md) for how to apply one.
- **Per-customer operating loop**: the same journeys apply inside each customer
  tenant — [Keep your existing CA](../journeys/preserve-existing-ca.md),
  [Onboard a team as a tenant](../journeys/onboard-a-team.md),
  [Respond to a compromise](../journeys/respond-to-compromise.md).

## Evaluating as a provider

1. Mint one API token per customer tenant through the documented path
   (`trstctl token create --tenant <customer uuid>` inside the Compose custody
   boundary) and keep them in mode-0600 files; the CLI reads `TRSTCTL_TOKEN` from the
   environment, never from the command line.
2. Run the web-server or fleet journey inside customer A.
3. With customer B's token, read A's objects by id and try a write: expect refusal
   without leakage. Record both.
4. Route each customer's alerts to that customer's channel with an owner-level routing
   policy, and review the exact route before saving.

## What is not there yet

A provider-wide console workspace that switches customers without re-authentication,
delegation with expiry, and cross-customer reporting are Provider features;
their served state is listed in [Current limitations](../limitations.md). Do not
present a tenant switcher as a managed-service workflow until that page says it is
served.
