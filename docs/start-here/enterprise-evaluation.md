# Start here: an enterprise-wide evaluation of the free core

You want to judge trstctl as one place for machine identities: certificates,
secrets, SSH, workload identities, a cryptographic inventory and automation
through MCP, run by a small team. This page lists what to switch on before you
start and how many people each control needs. Enterprise-edition capabilities
need a signed license; see [Plan and license](../editions.md).

## Switch on what you will evaluate

Most of these surfaces are off on a new installation. Each is a server setting:
set it, run `trstctl --check-config` with the same environment, and restart.

| Capability | Setting | Read first |
| --- | --- | --- |
| Secret store | `TRSTCTL_SECRETS_ENABLE_API=true` | [Secrets](../features/secrets.md), [settings](../configuration.md#secrets-credentials-at-rest) |
| MCP tools and the AI surface | `TRSTCTL_AI_ENABLE_API=true` | [The trstctl MCP server](../features/graph-query-ai.md#the-trstctl-mcp-server-f78), [settings](../configuration.md#served-ai-surface-and-model-adapter) |
| SSH certificate authority | `TRSTCTL_PROTOCOLS_SSH_ENABLED=true` and `TRSTCTL_PROTOCOLS_SSH_TENANT_ID` | [SSH](../features/ssh.md) |
| SPIFFE Workload API | `TRSTCTL_PROTOCOLS_SPIFFE_ENABLED=true`, `…_TENANT_ID` and `TRSTCTL_PROTOCOLS_SPIFFE_TRUST_DOMAIN` | [Workload identity](../features/workload-identity.md) |
| Attested workload issuance | `TRSTCTL_ATTESTED_ISSUANCE_ENABLED=true` | [Workload identity](../features/workload-identity.md) |
| Two-person issuance control | `TRSTCTL_CA_POLICY_ENABLED=true`, `TRSTCTL_CA_POLICY_REQUIRE_APPROVAL=true`, and `TRSTCTL_CA_POLICY_REQUIRED_APPROVALS=1` for one reviewer besides the requester (the default is two) | [Configuration](../configuration.md) |

## How many people each control needs

- **Approvals**: a requester never approves their own request, and a token a
  host administrator minted for a name is a different principal from the person
  who signs in with that name. Use people's own sign-ins for both sides.
- **CA key ceremonies**: the console asks two approvals besides the opener,
  so creating the first CA takes three people. A workspace's only operator
  can approve alone in single-operator mode ("Just me" in setup), which stops
  applying once a second person joins. A two-person team can start the
  ceremony from the CLI with `"threshold": 1`, which the server allows outside
  regulated governance, and have the other person approve.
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
  listed, and a call to one is refused as an unknown tool without an audit
  record.
- A SPIFFE identity is verified by a workload client such as go-spiffe against
  the trust bundle; the docs show that client, not a command-line one.

## Back up before you change versions

Take the [offline evaluation backup](../disaster-recovery.md#offline-evaluation-backup)
of the stopped installation, verify it, run the new version's preflight and
restore into a new directory before relying on an upgrade.
