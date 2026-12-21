# Start here: an enterprise-wide evaluation of the free core

You want to judge trstctl as one place for machine identities: certificates,
secrets, SSH, workload identities, a cryptographic inventory and automation
through MCP, run by a small team. This page lists what to switch on before you
start and how many people each control needs. Enterprise-edition capabilities
need a signed license; see [Plan and license](../editions.md).

## Switch on what you will evaluate

Most of these surfaces are off on a new installation. Each is a server setting:
set it, run `trstctl --check-config` with the same environment, and restart.
For the protocols, `TRSTCTL_PROTOCOLS_PROFILE=eval` with
`TRSTCTL_PROTOCOLS_EVAL_TENANT_ID` set to your workspace's ID turns on ACME, EST,
SCEP, CMP, SSH, TSA and SPIFFE together; activate them in the setup wizard or
with `POST /api/v1/setup/protocols/activate`
([Served protocol listeners](../configuration.md#served-protocol-listeners)).

| Capability | Setting | Read first |
| --- | --- | --- |
| Secret store | `TRSTCTL_SECRETS_ENABLE_API=true` | [Secrets](../features/secrets.md), [settings](../configuration.md#secrets-credentials-at-rest) |
| MCP tools and the AI surface | `TRSTCTL_AI_ENABLE_API=true` | [The trstctl MCP server](../features/graph-query-ai.md#the-trstctl-mcp-server-f78), [settings](../configuration.md#served-ai-surface-and-model-adapter) |
| SSH certificate authority | `TRSTCTL_PROTOCOLS_SSH_ENABLED=true` and `TRSTCTL_PROTOCOLS_SSH_TENANT_ID` | [SSH](../features/ssh.md) |
| SPIFFE Workload API | `TRSTCTL_PROTOCOLS_SPIFFE_ENABLED=true`, `…_TENANT_ID` and `TRSTCTL_PROTOCOLS_SPIFFE_TRUST_DOMAIN` | [Workload identity](../features/workload-identity.md) |
| Attested workload issuance | `TRSTCTL_ATTESTED_ISSUANCE_ENABLED=true` | [Workload identity](../features/workload-identity.md) |
| Two-person issuance control | `TRSTCTL_CA_POLICY_ENABLED=true` and `TRSTCTL_CA_POLICY_REQUIRE_APPROVAL=true`; one reviewer besides the requester is the default (`TRSTCTL_CA_POLICY_REQUIRED_APPROVALS` raises it) | [Configuration](../configuration.md) |

## Enterprise edition first steps

- **License**: follow the first-start order in
  [Signed deployment environment entitlement](../editions.md#signed-deployment-environment-entitlement):
  the license names the installation ID minted at first start.
- **Regulated governance**: startup refuses regulated mode until every
  prerequisite listed in [Regulated CA governance mode](../configuration.md#regulated-ca-governance-mode)
  is set: the policy gate, four-eyes approval with at least two approvers, a
  default profile and revocation publication. Set them together.
- **Single sign-on**: OIDC and SAML each need a `session_secret_file`
  (created on first start) besides the provider settings; see the provider
  examples in [Configuration](../configuration.md).

## How many people each control needs

- **Approvals**: every gate takes the two-person way by default, the requester
  plus one approver: issuance and revocation, certificate requests (the
  reviewer's approval also covers signing), privileged access, short-lived
  credentials, managed keys, device check-ins, Windows CA decisions, SSH trust
  changes, cloud changes and secret changes. Regulated governance keeps two
  approvers, so it needs three people: the requester and two others. A
  requester never approves their own request, and a token a host
  administrator minted for a name is a different principal from the person who
  signs in with that name. Use people's own sign-ins for both sides.
- **One person**: a workspace's only operator turns on single-operator mode
  ("Just me" in setup) and approves their own marked requests at every gate; it
  stops applying once a second operator joins, and regulated governance refuses
  it. The mark belongs to your own sign-in: a CLI token a host administrator
  minted for your name is a different principal, so it cannot use the mark, and
  a request it makes is approved from your console sign-in like anyone else's.
  An issuance under single-operator mode asks for the marked approval twice, at
  the request and again at signing.
- **Keys under your own KMS or HSM (BYOK)**: the KMS and HSM key-store wrap runs
  in the signer, so the signer runs as its own process or container (the
  standalone single binary's child signer takes no KMS settings); see
  [An external signer over mTLS](../configuration.md#an-external-signer-over-mtls)
  and [Evaluating with SoftHSM](../configuration.md#evaluating-with-softhsm).
- **CA key ceremonies**: the console asks the server's floor, one approver
  besides the opener, so two people can create a CA. A workspace's only
  operator approves alone in single-operator mode ("Just me" in setup), which
  stops applying once a second person joins. Regulated governance, or
  `ca.ceremony_min_approvals`, raises the floor.
- **Secrets**: per-person access comes from a secrets project's restricted
  environment. Grant each person membership of the environment they may read;
  approvers of a rotation there must be members too.
- **Responders**: accepting a personal expiry request needs
  `notifications:write` (see [Custom roles](../configuration.md#custom-roles)
  for a narrow responder role).

## What the free core records today

- Secret reads are counted per token and hour, without the secret's name, and
  refused reads are counted too.
- The MCP tool list shows the tools the caller's permissions allow, and each
  call is checked and audited. With writes off, the default, write tools are not
  listed; a call to one is refused as an unknown tool and recorded as
  `mcp.tool.denied` with the reason `unlisted`.
- A SPIFFE identity is verified by a workload client such as go-spiffe against
  the trust bundle; the docs show that client, not a command-line one.

## Back up before you change versions

Take the [offline evaluation backup](../disaster-recovery.md#offline-evaluation-backup)
of the stopped installation, verify it, run the new version's preflight and
restore into a new directory before relying on an upgrade.
