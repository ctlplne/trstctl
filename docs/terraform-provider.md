# Terraform provider

`terraform-provider-trstctl` lets Terraform and OpenTofu manage the parts of
trstctl that belong in code: owners, certificate profiles, application secrets,
notification channels and custom roles. It also issues short-lived PKI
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
| `trstctl_pki_certificate` | resource | A short-lived certificate and key for automation. |
| `trstctl_owner` | data source | Finds an owner by name and returns its id. |
| `trstctl_profile` | data source | Reads the active version of a profile by name. |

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
| `trstctl_pki_certificate` | `certs:issue` |

`approval_wait` also needs the scope that lets the token see its own waiting requests,
which any of the write scopes above gives.

An API token lives 90 days at most, unless the deployment sets another limit. Set a
shorter life with `--expires-in`, and renew the token before it ends. On the control
plane host, create one for the first service identity with
`trstctl token create --claimed --subject terraform --expires-in 720h --scopes owners:write,owners:read,profiles:write,profiles:read`;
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

## How drift appears

`plan` and `apply` read the current state from trstctl first, so a change made in the
console, the CLI or the API shows as a difference in the attributes that changed:

- A profile saved as a new version outside Terraform shows its active `spec_json` against
  your configuration. Only a real difference in the spec counts; spacing, key order and
  defaults that trstctl adds do not.
- An owner, a custom role or a secret that someone changed shows the attributes that differ.
  A secret shows `value (sensitive value)` and a new `version`.
- A notification channel shows a changed `enabled` or `label`, or a lost endpoint.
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
and a new version of an existing profile. The first version of a profile and the first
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
the change; it never makes a new key to retry. The approval belongs to that exact change.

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

## What has no resource yet

Use the CLI or the API for these until a resource exists:

- Discovery sources: the API creates and lists them, with no update or delete, so
  Terraform could not keep one in step with its configuration.
- Discovery schedules: the API creates, pauses, resumes and retires them, with no update.
- Deployment targets: the API has full create, read, update and delete, but each
  connector type has its own free-form `config`, and a target acts on a live endpoint.
  A safe plan needs a schema per connector type.
- Notification routing policies: the API has full create, read, update and delete.
  They are next after channels.

## Short-lived PKI certificates

`trstctl_pki_certificate` currently calls the deprecated `common_name` mode of
`POST /api/v1/secrets/pki`. The response contains the issued leaf certificate and
its matching private key, and the server records `issuance.server_side_keygen`
before generating it. For requester-key custody, generate a CSR outside Terraform
and call the route's `csr_pem` mode (or Vault/OpenBao `pki/sign`); that response
contains no private key.

```hcl
variable "release_id" {
  type    = string
  default = "release-1"
}

resource "trstctl_pki_certificate" "deploy_hook" {
  common_name   = "deploy-hook.internal.example"
  ttl_seconds   = 900
  reissue_nonce = var.release_id
}

output "deploy_hook_certificate" {
  value = trstctl_pki_certificate.deploy_hook.certificate_pem
}

output "deploy_hook_private_key" {
  value     = trstctl_pki_certificate.deploy_hook.private_key_pem
  sensitive = true
}
```

Terraform stores resource attributes in state. The provider marks
`private_key_pem` as sensitive, but the bytes still exist in the state backend. Use
an encrypted remote backend with tight access controls, and prefer short TTLs.

A tenant may refuse this mode with a `409`; an administrator turns control-plane key
generation on for the tenant first (`PUT /api/v1/tenant/key-generation`, or Platform →
Configuration in the console).

Destroying this resource does not revoke the certificate. Revocation is a lifecycle
or incident-response action in trstctl, not a delete of the issued artifact.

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
