# Terraform provider

`terraform-provider-trstctl` lets Terraform and OpenTofu manage the parts of
trstctl that belong in code: owners, certificate profiles, application secrets,
notification channels and custom roles, and the main line of a certificate estate:
a destination on a host, a site with its certificate from your CA that renews itself,
the routes for warnings and a scan with its schedule. It also issues short-lived PKI
credentials for automation. It uses the same API as the CLI and the SDKs.

The provider is generated from the served OpenAPI contract where possible: the
route constants come from `clients/sdk/openapi.json`, and tests fail if those
operation ids drift.

| Name | Kind | What it manages |
| --- | --- | --- |
| `trstctl_owner` | resource | An owner of certificates and secrets. |
| `trstctl_profile` | resource | A certificate profile. Each change saves a new version. |
| `trstctl_secret` | resource | An application secret. |
| `trstctl_notification_channel` | resource | A notification destination, such as `slack` or `webhook`. |
| `trstctl_access_role` | resource | A custom role made of permissions you hold. |
| `trstctl_pki_certificate` | resource | A short-lived certificate for automation, with a key made where Terraform runs. |
| `trstctl_deployment_target` | resource | A destination: where trstctl installs a certificate, such as an NGINX file pair on a host with an agent. |
| `trstctl_endpoint` | resource | A site: a name on a destination, with its owner, CA and profile. trstctl issues, installs and renews its certificate. |
| `trstctl_discovery_segment` | resource | A named part of your network that scans name. |
| `trstctl_discovery_source` | resource | A place that trstctl scans for certificates, with the schedule of the scan. |
| `trstctl_notification_routing_policy` | resource | A route for warnings: which channels hear of the alerts of a scope. |
| `trstctl_owner` | data source | Finds an owner by name and returns its id. |
| `trstctl_profile` | data source | Reads the active version of a profile by name. |
| `trstctl_certificate_authority` | data source | Finds a CA by name and returns what a site needs to name it. |
| `trstctl_agent` | data source | Finds an agent by name and returns its id. |
| `trstctl_deployment_target` | data source | Finds a destination by name. |
| `trstctl_endpoint_certificate` | data source | The certificate that a site serves now: serial, end and issuer. It never returns a key. |

## Install from a release archive

Terraform and OpenTofu install the provider from a folder on disk, so you need
no registry. Download these files from the GitHub release of the version you
want: `terraform-provider-trstctl_<version>_<os>_<arch>.zip` for your platform
(Linux and macOS on amd64 and arm64, Windows on amd64) and
`terraform-provider-trstctl_<version>_SHA256SUMS`. The release also carries
`terraform-provider-trstctl.intoto.jsonl`, the provenance for the files, and a
detached signature for the checksums when a registry signing key was configured;
the release notes say which.

1. Check the archive against the checksums, then put it, still zipped, in a
   mirror folder. The path under the mirror is the provider address.

   ```bash
   VERSION=0.1.0
   PLATFORM=darwin_arm64
   shasum -a 256 -c --ignore-missing "terraform-provider-trstctl_${VERSION}_SHA256SUMS"
   mkdir -p "$HOME/.trstctl-mirror/registry.terraform.io/trstctl/trstctl"
   cp "terraform-provider-trstctl_${VERSION}_${PLATFORM}.zip" \
      "$HOME/.trstctl-mirror/registry.terraform.io/trstctl/trstctl/"
   ```

2. Tell the tool to use that folder for this provider only. Save this as
   `trstctl.tfrc`. It leaves every other provider untouched.

   ```hcl
   provider_installation {
     filesystem_mirror {
       path    = "/home/you/.trstctl-mirror"
       include = ["registry.terraform.io/trstctl/trstctl"]
     }
     direct {
       exclude = ["registry.terraform.io/trstctl/trstctl"]
     }
   }
   ```

3. Name the provider with its full address, because OpenTofu looks in its own
   registry for a short name, then run `init` with the file.

   ```hcl
   terraform {
     required_providers {
       trstctl = {
         source  = "registry.terraform.io/trstctl/trstctl"
         version = "0.1.0"
       }
     }
   }
   ```

   ```bash
   TF_CLI_CONFIG_FILE="$PWD/trstctl.tfrc" tofu init
   ```

   Use `terraform init` the same way. `init` writes `.terraform.lock.hcl` with the
   hash of the archive. Commit it so every run uses the same build.

From a source checkout, this installer builds the provider for your platform and
writes the mirror, the configuration file and the `required_providers` block:

```bash
./scripts/install-terraform-provider-local.sh "$HOME/.local/share/trstctl/terraform-provider"
```

`make build` also builds the provider next to the other programs.

No published archive is needed for this way: the source checkout of the version you run is
enough. It needs Go (the version in `clients/terraform/go.mod` or newer) and, the first time,
a download of the Go modules. OpenTofu reads the same mirror: use the same
`TF_CLI_CONFIG_FILE` with `tofu init`.

## Provider configuration

The provider uses the same connection contract as `trstctl-cli`:

| Terraform field | Environment fallback | Sent as |
| --- | --- | --- |
| `endpoint` | `TRSTCTL_SERVER` | Base URL, for example `https://trstctl.example.com` |
| `token` | `TRSTCTL_TOKEN` | `Authorization: Bearer <token>` |
| `tenant` | `TRSTCTL_TENANT` | `X-Tenant-ID` for header/dev auth |
| `ca_file` | `TRSTCTL_CA_FILE` | Local PEM CA bundle used to verify control-plane HTTPS |
| `approval_wait` | `TRSTCTL_APPROVAL_WAIT` | How long a change that needs a second approver waits for the decision, for example `10m`. Unset, the change fails at once. |

Bearer API tokens carry their own tenant in normal production use, so `tenant` is
usually only needed in local/dev header-auth environments.

For a control plane with a private CA, set `ca_file` to its public trust bundle or
export `TRSTCTL_CA_FILE=/path/to/control-plane-ca.pem`. An explicit Terraform field
overrides the environment. The bundle replaces system roots for this provider
client only; certificate-chain and URL-hostname verification remain enabled. A
missing or invalid bundle fails provider configuration. Leave the setting empty to
use system trust. Configured bundles require HTTPS and reject redirects to HTTP.
The provider continues to honor `HTTPS_PROXY` and `NO_PROXY` with a custom bundle.
No host-wide trust-store change is required.

```hcl
variable "trstctl_endpoint" {
  type = string
}

variable "trstctl_token" {
  type      = string
  sensitive = true
}

provider "trstctl" {
  endpoint = var.trstctl_endpoint
  token    = var.trstctl_token
}
```

Every Terraform mutation sends an `Idempotency-Key`. If you do not set one, the
provider derives a stable seed from the resource identity and operation. That means
a retry returns the original trstctl result instead of creating a duplicate remote
object.

## Credential

Give the provider its own API token for a service identity, not a person's token.
The token needs only the scopes of the resources you manage:

| You manage | Scopes |
| --- | --- |
| `trstctl_owner`, owner data source | `owners:write`, `owners:read` |
| `trstctl_profile`, profile data source | `profiles:write`, `profiles:read` |
| `trstctl_secret` | `secrets:write`, `secrets:read` (a read returns the value) |
| `trstctl_notification_channel` | `notifications:write`, `notifications:read`, and `secrets:read` when `credential_ref` names a secret |
| `trstctl_access_role` | `access:write`, `access:read`, and every permission the role grants |
| `trstctl_pki_certificate` | `certs:issue`, `secrets:write`, `certs:read`, and `owners:write` with `owner_id` |
| `trstctl_deployment_target`, its data source | `connectors:write`, `connectors:read` |
| `trstctl_endpoint` | `connectors:write`, `certs:issue`, `identities:read`; with `on_destroy = "close"`, and when a certificate is replaced, also `identities:write` |
| `trstctl_endpoint_certificate` data source | `identities:read` |
| `trstctl_discovery_segment`, `trstctl_discovery_source` | `discovery:write`, `discovery:read` |
| `trstctl_notification_routing_policy` | `notifications:write`, `notifications:read` |
| `trstctl_certificate_authority` data source | `certs:request` |
| `trstctl_agent` data source | `agents:read` |

`approval_wait` also needs the scope that lets the token see its own waiting requests,
which any of the write scopes above gives.

An API token lives 90 days at most, unless the deployment sets another limit. Set a
shorter life with `--expires-in`, and renew the token before it ends. On the control
plane host, create one for the first service identity with
`trstctl token create --claimed --subject terraform --expires-in 720h --scopes owners:write,owners:read,profiles:write,profiles:read` (add the scopes of the resources you manage);
the command prints the token once. With a token you already hold, `trstctl-cli access
tokens create` mints one for your own subject with scopes you hold. Keep the token in your
CI secret store and pass it as `TRSTCTL_TOKEN` or a sensitive variable, never in a file
in the repository. See [the CLI guide](cli.md#bootstrapping-or-recovering-a-local-api-token) for both commands.

## Owners

`trstctl_owner` manages an owner: the team, person or service that certificates and
secrets name. `kind` is `user`, `team`, `workload`, `service` or `vendor`. A change
replaces the owner, so a field you remove from the configuration is cleared. Destroy
deletes the owner; trstctl refuses while the owner still owns identities, and the error
says how many.

```hcl
resource "trstctl_owner" "platform" {
  kind             = "team"
  name             = "platform-team"
  email            = "platform@example.test"
  escalation_chain = ["oncall@example.test"]
}
```

Import an owner by its id or by its name:

```bash
tofu import trstctl_owner.platform platform-team
```

The `trstctl_owner` data source finds an owner that something else created, by exact
name. The owner must exist when Terraform plans, so create it in an earlier run or
another configuration. It fails when no owner or more than one has the name; set
`kind` to choose.

```hcl
data "trstctl_owner" "platform" {
  name = "platform-team"
  kind = "team"
}

output "platform_owner_id" {
  value = data.trstctl_owner.platform.id
}
```

## Certificate profiles

`trstctl_profile` calls `POST /api/v1/profiles`. Profiles are versioned facts: a
change saves a new active version and the old one stays in the history.

```hcl
resource "trstctl_profile" "web_server" {
  name = "web-server"

  spec_json = jsonencode({
    allowed_key_algorithms = ["ECDSA-P256"]
    allowed_ekus           = ["serverAuth"]
    default_validity       = "12h"
    max_validity           = "24h"
  })
}
```

`default_validity` is the lifetime of a certificate when the request names none; leave
it out to keep 30 days, or `max_validity` when that is shorter.

Import a profile by name. The next refresh reads its active version:

```bash
tofu import trstctl_profile.web_server web-server
```

The `trstctl_profile` data source reads the active version of a profile by name:

```hcl
data "trstctl_profile" "web_server" {
  name = "web-server"
}

output "web_server_version" {
  value = data.trstctl_profile.web_server.version
}
```

Destroying the Terraform resource removes only the Terraform state binding. trstctl
keeps the profile version in its event-sourced history so audit replay remains
complete.

## Application secrets

`trstctl_secret` manages `/api/v1/secrets/store`. Create writes version 1, update
rotates to the next version, read explicitly reveals the current value, and destroy
purges the stored secret. The deployment must turn on the secrets API first.

```hcl
variable "database_password" {
  type      = string
  sensitive = true
  default   = "change-me"
}

resource "trstctl_secret" "database_password" {
  name  = "apps/payments/database_password"
  value = var.database_password
}
```

The secret value is sealed at rest inside trstctl, but Terraform state still holds
the configured value. Treat the Terraform state backend as a secret store: encrypt
it, restrict readers, and avoid logging plans that show sensitive values.

## Notification channels

`trstctl_notification_channel` manages the tenant's destination for one channel type,
such as `slack`, `msteams`, `pagerduty` or `webhook`. The endpoint must be a public
HTTPS address, or one the operator allowed. trstctl never shows the endpoint again, so
the provider keeps what you configured; a changed endpoint outside Terraform is not
detected, but a channel that was disabled or lost its endpoint is.

```hcl
resource "trstctl_notification_channel" "slack" {
  channel_type = "slack"
  label        = "Platform alerts"
  endpoint_url = "https://hooks.slack.com/services/T000/B000/replace-me"
}
```

Email and SMS deliver only through the control plane's own configuration, so they
have no resource. Import with the channel type, then set `endpoint_url` and apply once.

## Custom roles

`trstctl_access_role` manages a tenant custom role. The token that applies it must hold
every permission the role grants.

```hcl
resource "trstctl_access_role" "cert_reader" {
  name        = "cert-reader"
  description = "Reads certificates and profiles"
  permissions = ["certs:read", "profiles:read"]
}
```

Import with the role name.

## Destinations

`trstctl_deployment_target` manages a destination: the connector that installs a certificate, and
its settings. The settings are a JSON object that depends on the connector, so you write them with
`jsonencode`. Read the id of the agent on the host with the `trstctl_agent` data source.

```hcl
data "trstctl_agent" "web" {
  name = "web-1"
}

resource "trstctl_deployment_target" "shop" {
  name      = "web-1-shop"
  connector = "nginx"
  config_json = jsonencode({
    executor            = "agent"
    required_agent_role = "host"
    required_agent_id   = data.trstctl_agent.web.id
    cert_path           = "/etc/nginx/tls/shop.crt"
    key_path            = "/etc/nginx/tls/shop.key"
    verify_address      = "127.0.0.1:443"
    verify_server_name  = "shop.example.test"
  })
}
```

`plan` refuses settings that are no JSON object, and an agent id that is no id, before it asks the
server. Spacing and key order do not count, and neither does a default that trstctl adds. A change
in the console shows as a difference in `config_json`, and `apply` puts your settings back. Moving a
destination that sites already use needs the same rights as in the console. Import a destination by its
id or its name. Destroy deletes the destination. The provider refuses while a site in service uses it, and
trstctl refuses while a job runs on it; the errors say so.

## Sites

`trstctl_endpoint` manages a site: a name on a destination, with the owner who answers for it, the CA
that signs it and, if you want one, a profile. trstctl issues the certificate, the agent installs and
checks it, and trstctl renews it before it ends. Renewal has no setting: it is on for every site, and
`renewal_next_action` says what it does next. Find the CA with the `trstctl_certificate_authority` data
source, which returns the two values that a site names it by.

```hcl
data "trstctl_certificate_authority" "issuing" {
  name = "Corp Issuing CA"
}

resource "trstctl_endpoint" "shop" {
  name                 = "shop.example.test"
  owner_id             = trstctl_owner.web_ops.id
  target_id            = trstctl_deployment_target.shop.id
  issuer_source        = data.trstctl_certificate_authority.issuing.source
  issuer_id            = data.trstctl_certificate_authority.issuing.id
  profile_name         = trstctl_profile.web_short.name
  wait_for_certificate = "4m"
}
```

Each create is a review followed by the change: the provider asks trstctl for the preview of exactly this
site, then sends the change with the preview's fingerprint and one `Idempotency-Key` that comes from the
fingerprint. A site that trstctl would refuse later is refused by the preview, with the reason. The name
must equal the `verify_server_name` of the destination, and the owner needs a current attestation.
`wait_for_certificate` holds the apply until the host serves the new certificate. Without it the apply ends
when trstctl accepts the site, and the certificate arrives within a minute or two. The attributes `status`,
`inventory_state`, `certificate_serial`, `certificate_not_after` and `renewal_next_action` follow the site
on every refresh.

What a change does:

| You change | What happens |
| --- | --- |
| `owner_id`, `issuer_source`, `issuer_id`, `profile_name`, `subject_key_algorithm` | A new certificate replaces the old one without a gap. trstctl sets up a second identity for the same name and destination. The apply waits until the host serves the new certificate, for `wait_for_certificate` or 5 minutes, and only then closes the first identity, which revokes the old certificate. The `id` changes. |
| `name`, `target_id` | The site is replaced: Terraform destroys it and creates it again, and `on_destroy` decides what the destroy does. |
| `reason`, `on_destroy`, `wait_for_certificate` | Terraform keeps them. trstctl is not asked. |

When the host does not serve the new certificate in time, for example because its agent is offline, the
apply ends with an error and the old certificate stays valid. `replaced_identity_ids` names what is still
open, the next plan shows it as a change, and the next apply finishes it.

### What a destroy does

Taking a site out of service is a decision, so the plan says what it will do. `on_destroy` chooses:

- `keep` (the default) forgets the site and changes nothing in trstctl. Renewal goes on and the
  certificate stays valid. Import the site again by its name to manage it again. The destination
  stays too: the provider refuses to delete a destination while a site in service uses it, because the
  site would stop renewing, and the destroy plan warns about it. A destroy of the whole configuration then
  ends with that error, and everything else is gone; remove the destination from the state with
  `tofu state rm`, or set `on_destroy` to `close` first.
- `close` takes the site out of service with the command of [Close a site](start-here/close-a-site.md):
  renewal stops, the certificate is revoked with the reason `cessationOfOperation`, the identity is
  retired and its destination is removed when no other site uses it. The history stays.

For `close`, the plan asks trstctl for a preview and lists the steps in a warning, with what stays yours:
the configuration of the web server and the files on the host.

```text
Warning: The site shop.example.test will be taken out of service

- Renewal stops.
- The certificate is revoked with the reason cessationOfOperation.
- The identity is retired. Its endpoint check and the warnings about the site end; its history stays.
- The destination web-1-shop is removed, because nothing else uses it.
Stays yours: Remove the site from the configuration of its web server.
Stays yours: Delete the certificate and key files of the site on the host.
```

Change `on_destroy` and apply that change first, then destroy. A destroy that closes the site also removes
the destination, so the `trstctl_deployment_target` can go in the same change: Terraform destroys the site
first, and the destination is gone by the time it is asked. The history of a closed site names its owner,
so trstctl keeps the owner: a destroy forgets it with a warning. Where another person approves revocations,
the destroy stops with the request, and you run it again after the approval (see [Approvals](#approvals)).

Import a site by its id, or by its name when exactly one site in service has it. The import sets
`on_destroy` to `keep`.

```bash
tofu import 'trstctl_endpoint.shop' shop.example.test
```

A site that someone closed or revoked outside Terraform shows as a resource to create.

## Discovery sources and schedules

`trstctl_discovery_source` manages a place that trstctl scans, and the schedule that scans it again and
again. A `network` or `ssh` source names a segment, which `trstctl_discovery_segment` declares.

```hcl
resource "trstctl_discovery_segment" "lan" {
  name   = "lan"
  ranges = ["10.0.0.0/24"]
}

resource "trstctl_discovery_source" "lan" {
  name              = "lan-tls"
  kind              = "network"
  config_json       = jsonencode({ segment = trstctl_discovery_segment.lan.name, cidr = "10.0.0.0/24", ports = [443, 8443] })
  schedule_interval = "24h"
}
```

`schedule_interval` is at least `1m`; leave it out to scan only when someone starts a run. A new interval
retires the schedule and starts another one, because trstctl cannot change an interval.
`schedule_enabled = false` pauses the schedule. A schedule that someone retired in the console shows as a
difference, and `apply` starts a new one. A new `name` or `config_json` changes the source where it is, so
it keeps its findings; a new `kind` starts another source. A create refuses a name that another source has, so the provider
never changes a source that you did not write; it takes back the one that a destroy of the same settings left.
Import a source by its id or name; the import takes over its schedule when it has exactly one that is active.

A segment takes `ranges`, `staleness_hours` (168 unless you say otherwise) and, to leave it out of discovery on
purpose, `excluded = true` with an `exclusion_reason`. A new `name` declares another segment. A create refuses a
name that a segment with other settings has. Import a segment by its id or name.

trstctl cannot delete a segment or a source. Destroying a segment leaves it declared. Destroy retires the schedule, so nothing scans by itself any more, and
leaves the source with its findings.

## Routes for warnings

`trstctl_notification_routing_policy` sends the alerts of one scope to channels. The channels must exist
and be enabled, so name the `id` of a `trstctl_notification_channel`. Before it saves, the provider asks
trstctl for the review of the exact policy and stops with the channels that are missing.

```hcl
resource "trstctl_notification_routing_policy" "warnings" {
  name             = "certificate warnings"
  scope_kind       = "global"
  default_channels = [trstctl_notification_channel.slack.id]
  channels_by_severity = {
    critical = [trstctl_notification_channel.pagerduty.id]
  }
}
```

`scope_kind` is `global`, `workspace`, `owner`, `asset` or `manual`; `workspace`, `owner` and `asset` take a
`scope_ref`. `plan` refuses an unknown severity, a scope without its reference, a digest interval outside
3600 to 604800 seconds and a policy without a channel. trstctl writes channel names in lowercase and calls
the Teams channel `msteams`; a name that means the same does not show as a difference. Import a policy by
its id or name.

## How drift appears

`plan` and `apply` read the current state from trstctl first, so a change made in the
console, the CLI or the API shows as a difference in the attributes that changed:

- A profile saved as a new version outside Terraform shows its active `spec_json` against
  your configuration. Only a real difference in the spec counts; spacing, key order and
  defaults that trstctl adds do not.
- An owner, a custom role or a secret that someone changed shows the attributes that differ.
  A secret shows `value (sensitive value)` and a new `version`.
- A notification channel shows a changed `enabled` or `label`, or a lost endpoint.
- A destination whose settings someone changed shows `config_json` as trstctl holds it. A route for
  warnings shows the channels or the digest that differ. A scan shows its settings, and a schedule that
  someone paused, changed or retired.
- A site shows a new owner, CA or profile that someone gave its identity. A site whose certificate was
  revoked or whose identity was retired shows as a resource to create. The certificate attributes change on
  every renewal and are no difference.
- A resource that someone deleted shows as a resource to create.

```text
  # trstctl_profile.web_server will be updated in-place
  ~ resource "trstctl_profile" "web_server" {
        name            = "web-server"
      ~ spec_json       = jsonencode(
          ~ {
              ~ max_validity           = "72h" -> "24h"
                # (2 unchanged attributes hidden)
            }
        )
      ~ version         = 2 -> (known after apply)
    }
```

`apply` brings the resource back to your configuration. For a profile that saves a new
version, so the history keeps the outside change. The provider sends the version it
read as `expected_active_version`, so a version saved between your `plan` and `apply`
is refused instead of overwritten. Run `plan` again.

## Approvals

When the deployment requires a second person for a change, `apply` stops that change and
tells you what to do. These changes wait: a rotation or deletion of an existing secret,
a new version of an existing profile, the issuance for a site whose profile asks for approval,
and the revocation that closing a site makes. The first version of a profile and the first
write of a secret do not.

```text
Error: Rotate trstctl secret

This change waits for a second person to approve request
c2cd3794-072b-5cec-9e57-9269ba44c073; once it is approved, run apply again
(or set approval_wait on the provider to wait for the decision).
```

Nothing of that change was applied; the other resources in the run were. Ask the approver to approve
the request in the console or with the CLI, then run `apply` again. The second run sends the
same `Idempotency-Key` as the first, because the provider derives it from the resource and
the change; it never makes a new key to retry. The approval belongs to that exact change. A site gets its key
from the fingerprint of its preview, and closing a site always uses one key for that site.

To wait inside one run, set `approval_wait`. The provider then checks the request every two
seconds, sends the same change again with the same key once the approver has decided, and
stops with the request id when the time ends. A denied or expired request fails the change
with `nothing was applied`.

```hcl
provider "trstctl" {
  endpoint      = var.trstctl_endpoint
  token         = var.trstctl_token
  approval_wait = "10m"
}
```

Terraform has its own limit for a run; keep `approval_wait` below the timeout of your CI job.

## Short-lived PKI certificates

`trstctl_pki_certificate` takes a signing request (`csr_pem`) for a key that you
make where Terraform runs, and sends it to `POST /api/v1/secrets/pki`, so the control
plane never has the key. `role` names the
certificate rule, which decides names, lifetime and approval, and `owner_id` says
who answers for the certificate. A certificate that was revoked or has ended shows
as a difference and is issued again. `server_side_key = true` with `common_name`
asks the control plane for the key instead; that is deprecated and needs
server-side key generation to be on. An earlier configuration with only
`common_name` needs one of the two before it can issue again.

```hcl
variable "release_id" {
  type    = string
  default = "release-1"
}

resource "tls_private_key" "deploy_hook" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_cert_request" "deploy_hook" {
  private_key_pem = tls_private_key.deploy_hook.private_key_pem
  dns_names       = ["deploy-hook.internal.example"]

  subject {
    common_name = "deploy-hook.internal.example"
  }
}

resource "trstctl_pki_certificate" "deploy_hook" {
  csr_pem       = tls_cert_request.deploy_hook.cert_request_pem
  ttl_seconds   = 900
  reissue_nonce = var.release_id
}
```

Terraform stores resource attributes in state, the key of `tls_private_key` or the
sensitive `private_key_pem` of `server_side_key` among them. Use an encrypted remote
backend with tight access controls, and prefer short TTLs.

A tenant may refuse `server_side_key` with a `409`; an administrator turns control-plane key
generation on for the tenant first (`PUT /api/v1/tenant/key-generation`, or Platform →
Configuration in the console).

Destroying this resource does not revoke the certificate. Revocation is a lifecycle
or incident-response action in trstctl, not a delete of the issued artifact.

## A full example

This is the whole line for two sites on one host: a CA that exists, an owner, a profile, a destination
and a site for each name, a channel with a route for warnings, and a scan with a schedule. The same
file is `clients/terraform/examples/web-sites/main.tf` in the source tree, and a test keeps the two
equal and checks every setting in it against the provider.

```hcl
# Two sites on one host: each has a certificate from your CA, installed by the
# host's agent and renewed by trstctl before it ends. Warnings go to Slack, and
# a scan looks for certificates that nobody manages.

terraform {
  required_providers {
    trstctl = {
      source  = "registry.terraform.io/trstctl/trstctl"
      version = "0.1.0"
    }
  }
}

variable "trstctl_endpoint" {
  type = string
}

variable "trstctl_token" {
  type      = string
  sensitive = true
}

# The name of the CA, as the console shows it. The built-in CA is the default.
variable "ca_name" {
  type    = string
  default = "trstctl built-in issuing CA"
}

# The name that you gave the agent on the host.
variable "agent_name" {
  type    = string
  default = "web-1"
}

# Where NGINX reads its certificate files. The host profile of the agent allows this folder.
variable "tls_dir" {
  type = string
}

# The address that NGINX listens on, which trstctl checks after each installation.
variable "listen_address" {
  type    = string
  default = "127.0.0.1:443"
}

# The sites, each with the name of its certificate files.
variable "sites" {
  type = map(string)
  default = {
    "shop.example.test" = "shop"
    "blog.example.test" = "blog"
  }
}

# How long a certificate lives. Use 30m to watch a renewal.
variable "certificate_lifetime" {
  type    = string
  default = "720h"
}

variable "slack_webhook" {
  type      = string
  sensitive = true
  default   = "https://hooks.slack.com/services/T000/B000/replace-me"
}

provider "trstctl" {
  endpoint = var.trstctl_endpoint
  token    = var.trstctl_token
}

data "trstctl_certificate_authority" "issuing" {
  name = var.ca_name
}

data "trstctl_agent" "web" {
  name = var.agent_name
}

resource "trstctl_owner" "web_ops" {
  kind           = "team"
  name           = "web-ops"
  email          = "web-ops@example.test"
  application_id = "shop"
  environment    = "production"
}

resource "trstctl_profile" "web_short" {
  name = "web-short"
  spec_json = jsonencode({
    allowed_key_algorithms = ["ECDSA-P256"]
    allowed_ekus           = ["serverAuth"]
    default_validity       = var.certificate_lifetime
    max_validity           = "2160h"
  })
}

# One destination for each site, so that one site's problem never holds back
# another's renewal.
resource "trstctl_deployment_target" "site" {
  for_each  = var.sites
  name      = "${var.agent_name}-${each.value}"
  connector = "nginx"
  config_json = jsonencode({
    executor            = "agent"
    required_agent_role = "host"
    required_agent_id   = data.trstctl_agent.web.id
    cert_path           = "${var.tls_dir}/${each.value}.crt"
    key_path            = "${var.tls_dir}/${each.value}.key"
    verify_address      = var.listen_address
    verify_server_name  = each.key
  })
}

# The owner needs a current attestation before the sites can be set up:
# apply once, run `trstctl-cli owners attest` for the owner, apply again.
resource "trstctl_endpoint" "site" {
  for_each             = var.sites
  name                 = each.key
  owner_id             = trstctl_owner.web_ops.id
  target_id            = trstctl_deployment_target.site[each.key].id
  issuer_source        = data.trstctl_certificate_authority.issuing.source
  issuer_id            = data.trstctl_certificate_authority.issuing.id
  profile_name         = trstctl_profile.web_short.name
  wait_for_certificate = "4m"

  # Destroying the resource keeps the site in service. Set "close" to take the
  # site out of service when it is destroyed; the plan then lists the steps.
  on_destroy = "keep"
}

resource "trstctl_notification_channel" "ops" {
  channel_type = "slack"
  label        = "Web operations"
  endpoint_url = var.slack_webhook
}

resource "trstctl_notification_routing_policy" "warnings" {
  name             = "certificate warnings"
  scope_kind       = "global"
  default_channels = [trstctl_notification_channel.ops.id]
}

resource "trstctl_discovery_segment" "lan" {
  name   = "lan"
  ranges = ["127.0.0.1/32"]
}

resource "trstctl_discovery_source" "lan" {
  name              = "lan-tls"
  kind              = "network"
  config_json       = jsonencode({ segment = trstctl_discovery_segment.lan.name, cidr = "127.0.0.1/32", ports = [tonumber(split(":", var.listen_address)[1])] })
  schedule_interval = "24h"
}

data "trstctl_endpoint_certificate" "site" {
  for_each    = var.sites
  endpoint_id = trstctl_endpoint.site[each.key].id
}

output "owner_id" {
  value = trstctl_owner.web_ops.id
}

output "certificate_serials" {
  value = { for name, cert in data.trstctl_endpoint_certificate.site : name => cert.serial }
}

output "certificate_ends" {
  value = { for name, cert in data.trstctl_endpoint_certificate.site : name => cert.not_after }
}
```

Before you apply, you need what Terraform cannot make for you:

1. A control plane with its agent channel on, and `endpoint.renew` and `endpoint.verify` among the
   jobs that agents may claim. Follow [NGINX on one computer](start-here/web-servers.md#nginx-on-one-computer-start-to-finish)
   up to step 3: it ends with an agent named `web-1` that is online, and a host profile that allows
   `tls_dir` and the NGINX commands. NGINX needs some certificate at the paths of each site to start; a
   temporary self-signed one is fine.
2. The segment that the scan names: `trstctl-cli discovery segments create` with the name `lan` and the range.
3. A token with the scopes of [Credential](#credential) for the resources in the file, in `TRSTCTL_TOKEN`.

Then run it. The first apply creates everything except the sites, which stop at the owner's missing
attestation and say so. Attest the owner and apply again:

```bash
export TF_VAR_trstctl_endpoint="$TRSTCTL_SERVER" TF_VAR_trstctl_token="$TRSTCTL_TOKEN" TF_VAR_tls_dir=/etc/nginx/tls
tofu init
tofu apply                                    # stops at the sites: the owner needs an attestation
trstctl-cli owners attest "$(tofu output -raw owner_id)"
tofu apply                                    # the sites, their certificates, installed and served
```

Check from outside, with a fresh connection, that the host serves what trstctl says it issued:

```bash
openssl s_client -connect 127.0.0.1:443 -servername shop.example.test </dev/null 2>/dev/null |
  openssl x509 -noout -serial -enddate
tofu output certificate_serials
```

The two serials are the same. Set `certificate_lifetime` to `30m` to watch a renewal: in the last third of
the lifetime the serial changes by itself, and the next `tofu apply` reports it as a refresh, not as a
change. A second `tofu apply` that follows an apply without a change in between has nothing to do.

To see a difference, change something in the console: the notification route's digest, the ports of the
scan, or a destination's settings. `tofu plan` lists exactly those attributes, and `tofu apply` puts your
configuration back.

## What stays outside Terraform

The provider leaves these to people, on purpose:

- **Keys.** The host makes the key of a site and sends a CSR, so no private key reaches the control plane,
  Terraform or its state. The data source `trstctl_endpoint_certificate` shows the serial, the end and the
  issuer, never a key.
- **Attestation of an owner.** An owner whose accountability nobody confirmed cannot own a deployed
  certificate. A person attests it (`trstctl-cli owners attest`, or **Ownership** in the console), so a
  first apply stops once at the sites.
- **Approvals.** The provider never approves anything, not even for the person who runs it. It stops and names
  the request, or waits for the decision with `approval_wait`.
- **Ceremonies.** Creating a CA, a root key or a rekey is a ceremony with custodians. A site names a CA
  that exists. The provider does not create one.
- **Segments of a scan.** A segment is declared once with `trstctl-cli discovery segments create`, and
  `trstctl-cli discovery segments list` shows them.
- **The host.** The agent, its host profile, the NGINX configuration and the files on the host are yours. A
  site that is taken out of service leaves the web server's configuration and the files in place.
- **Deleting a discovery source.** trstctl has no command for it.
- **Reasons and evidence.** Revocation reasons other than the one that closing a site uses, incident
  response and the evidence bundle are commands, not state.

### With a second person

A change that needs another person's approval stops with the request, as described in
[Approvals](#approvals): a site whose profile asks for approval, the revocation of a site that you close,
a new version of a profile and a secret rotation. The second person can be someone else, or you in
single-operator mode if the workspace allows it. The other changes of the run go on.

### With a read-only token

A token with the read scopes of a resource is enough for `plan`, `refresh`, `import` and the data
sources. Any change answers `403` and names the missing scope, and the resource stays as it was. For a
site with `on_destroy = "close"`, the destroy plan needs `identities:write` to ask for the preview; without
it the plan warns that the preview failed and still lists the steps that closing takes.

### With an older server

Each resource uses the routes that its server has. A server older than this provider answers a route it
lacks with `404`; the provider then says that the server is older and names the route, and it does not take
the answer for an object that is gone, so a refresh never drops a resource from the state for it. Resources
that use only older routes (owners, profiles, secrets, channels, roles, destinations, scans) keep working. A
site and a close need the close command and the endpoint preview; upgrade the server before you manage sites.

## GitOps, Pulumi, and GitLab CI

The distribution includes ready-to-copy IaC examples under `deploy/iac/`:

- `deploy/iac/gitops/base/` is a Kustomize base containing a Terraform
  ConfigMap and apply Job. The Terraform config provisions a `trstctl_owner`,
  a `trstctl_profile`, and a `trstctl_secret`.
- `deploy/iac/gitops/argocd/application.yaml` points ArgoCD at that base.
- `deploy/iac/gitops/flux/kustomization.yaml` points Flux at the same base.
- `deploy/iac/pulumi/trstctl-resources/` is a Pulumi TypeScript dynamic-provider
  example that provisions the same owner, profile, and secret through the served
  REST API. It creates and deletes them; set the secret's value with
  `pulumi config set --secret secretValue ...`. Its tests need only Node.js and
  need no Pulumi account: `npm test` in that folder, or `go test ./deploy/iac -count=1`.
- `deploy/iac/gitlab/trstctl-iac.gitlab-ci.yml` provides GitLab CI plan/apply
  jobs for the Terraform base.

All examples read `TRSTCTL_ENDPOINT` and `TRSTCTL_TOKEN` from the cluster or CI
environment. A test compares every field that they set with the provider's schema and the
API contract:

```bash
go test ./deploy/iac -count=1 -v
```

## Acceptance test

The provider has a real Terraform apply acceptance test. It runs against a local
fake trstctl HTTP server that enforces the same routes, headers, and idempotency
contract as the served API:

```bash
TRSTCTL_RUN_TERRAFORM_ACC=1 \
TRSTCTL_TERRAFORM_PATH=/path/to/terraform \
go test ./... -run TestTerraformApplyCreatesProfileCertificateAndSecret -count=1 -v
```

That test creates a profile, issues a PKI certificate, creates and reads a secret,
then lets Terraform destroy the managed secret.
