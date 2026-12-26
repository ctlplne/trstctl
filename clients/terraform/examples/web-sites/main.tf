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
