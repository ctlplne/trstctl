# Start here: an enterprise-wide evaluation of the free core

You want to judge trstctl as one place for machine identities: certificates,
secrets, SSH, workload identities, a cryptographic inventory and automation
through MCP, run by a small team. This page lists what to switch on before you
start and how many people each control needs. Enterprise-edition capabilities
need a signed license; see [Plan and license](../editions.md) and
[Install, renew and move a license](../license-lifecycle.md). Nothing else on this
page needs one.

## The first hour, in order

1. [Install](../install.md) the control plane, open the setup link and claim it.
2. Open **Account and preferences** and copy the UUID under your name. It is your
   workspace's ID, which several settings below need.
3. Stop the server, set the settings from the next section, run
   `trstctl --check-config` with the same environment, and start it again.
4. Turn on the evaluation protocols: in the setup wizard, or with
   `trstctl-cli setup protocols activate`.
5. Invite your colleagues under **Operations → People and roles → Invite a local
   user**. Each opens their own link and chooses their own passphrase.
6. For the CLI, each person creates their own key under **Operations → People and
   roles → Access keys → Create access key**, with the scopes they
   need. Nobody can grant a scope they do not hold.
7. With two-person issuance on, create a certificate rule before the first
   request: see [Certificates need a rule](#certificates-need-a-rule).

## Switch on what you will evaluate

Most of these surfaces are off on a new installation. Each is a server setting.
For the protocols, `TRSTCTL_PROTOCOLS_PROFILE=eval` with
`TRSTCTL_PROTOCOLS_EVAL_TENANT_ID` set to your workspace's ID turns on ACME, EST,
SCEP, CMP, SSH, TSA and SPIFFE together
([Served protocol listeners](../configuration.md#served-protocol-listeners)).
SPIFFE needs a Unix socket path (`TRSTCTL_PROTOCOLS_SPIFFE_SOCKET_PATH`) in a
private `0700` directory: at most 103 bytes on macOS and 107 on Linux, and by its
real location, so `/private/tmp/...` rather than `/tmp/...` on macOS. If you start
the server from a deep working directory, the profile stops at startup with a
path-too-long error until you set that variable to a short path, for example
`/private/tmp/trstctl-spiffe/workload.sock`.

| Capability | Every setting the start asks for | Limited in an evaluation | Read first |
| --- | --- | --- | --- |
| Host agents (deploy, renew, contain, move to another CA) | `TRSTCTL_AGENT_CHANNEL_ENABLED=true`, its addresses, and `TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS=discovery.run,endpoint.verify,connector.test,connector.deploy,connector.rollback,endpoint.renew,endpoint.contain,endpoint.purge,trust.distribute,revocation.probe` | Work whose job is missing from the list waits and says so. | [One settings file for an evaluation](../getting-started.md#one-settings-file-for-an-evaluation-from-the-archive) |
| Secret store | `TRSTCTL_SECRETS_ENABLE_API=true` | | [Secrets](../features/secrets.md), [settings](../configuration.md#secrets-credentials-at-rest) |
| MCP tools and the AI surface | `TRSTCTL_AI_ENABLE_API=true` | Write tools stay off until you turn them on. | [The trstctl MCP server](../features/graph-query-ai.md#the-trstctl-mcp-server-f78), [settings](../configuration.md#served-ai-surface-and-model-adapter) |
| SSH certificates | `TRSTCTL_PROTOCOLS_SSH_ENABLED=true` and `TRSTCTL_PROTOCOLS_SSH_TENANT_ID` (or the evaluation profile above), and the names a certificate may carry: `TRSTCTL_PROTOCOLS_SSH_USER_PRINCIPALS` for logins and `TRSTCTL_PROTOCOLS_SSH_HOST_PRINCIPALS` for hosts | No certificate carries a name that is not listed. The lists cover the whole installation and change only with a restart. | [SSH](../features/ssh.md) |
| SPIFFE Workload API | `TRSTCTL_PROTOCOLS_SPIFFE_ENABLED=true`, `TRSTCTL_PROTOCOLS_SPIFFE_TENANT_ID`, `TRSTCTL_PROTOCOLS_SPIFFE_TRUST_DOMAIN` and a short `TRSTCTL_PROTOCOLS_SPIFFE_SOCKET_PATH` | Use a host agent's socket for workloads on other machines. | [Workload identity](../features/workload-identity.md) |
| Attested workload issuance | `TRSTCTL_ATTESTED_ISSUANCE_ENABLED=true` and `TRSTCTL_ATTESTED_ISSUANCE_TRUST_DOMAIN` | A workload gets a certificate only after you add a trusted source for its proof. | [Workload identity](../features/workload-identity.md) |
| Privileged access | In the settings file: `"pam": {"enabled": true, "allow_empty_targets": true}`. You register targets and templates in the console afterwards. | PostgreSQL and SSH sessions work directly. Session recording and the other target types need a gateway agent. | [Privileged access](../features/incident-and-jit.md) |
| Code signing | `TRSTCTL_CODE_SIGNING_ENABLED=true`, at least one key in the settings file (below), and either `TRSTCTL_CODE_SIGNING_TRANSPARENCY=off` or your log's `TRSTCTL_CODE_SIGNING_REKOR_LOG_PUBLIC_KEY_FILE` | With `off`, each signature is recorded as not logged and no outsider can check that it was not made in secret. A key in the isolated signer is for evaluation; hold release keys in a KMS or HSM. | [Code signing](../configuration.md#code-signing) |
| Two-person issuance control | `TRSTCTL_CA_POLICY_ENABLED=true` and `TRSTCTL_CA_POLICY_REQUIRE_APPROVAL=true`; one reviewer besides the requester is the default (`TRSTCTL_CA_POLICY_REQUIRED_APPROVALS` raises it) | | [Configuration](../configuration.md) |

### One file with every switch

[`deploy/evaluation/enterprise.env`](https://github.com/ctlplne/trstctl/blob/main/deploy/evaluation/enterprise.env)
holds all of the settings above, commented out, and
[`enterprise.json`](https://github.com/ctlplne/trstctl/blob/main/deploy/evaluation/enterprise.json)
holds the two that exist only in the settings file. The Linux packages install both in
`/usr/share/doc/trstctl/evaluation/`. Replace the zero workspace ID with yours, remove
the `# ` before each setting you want, and run `trstctl --check-config` before you start.

### Code signing with one key

This is a complete example for a network with no transparency log. Save it as
`trstctl.json`, replace the workspace ID, and start with
`TRSTCTL_CONFIG_FILE=trstctl.json`:

```json
{
  "code_signing": {
    "enabled": true,
    "transparency": "off",
    "keys": [
      {
        "tenant_id": "00000000-0000-0000-0000-000000000000",
        "id": "release",
        "algorithm": "ecdsa-p256",
        "create_if_missing": true
      }
    ]
  }
}
```

The key `release` then appears on **Software trust**, where you can sign a digest with it.
To use a log of your own, remove the `transparency` line and add `rekor` with its
`endpoint`, `log_public_key_file` and, for a private address, `allow_private_cidrs`
([Your own log](../configuration.md#your-own-log)).

## Certificates need a rule

Two-person issuance control switches on the policy gate, and its default policy
refuses to issue without a certificate profile ("issuance and deployment require
a bound certificate profile"). Create one under **Certificate rules → Create
rule** ([Authoring certificate profiles](../guides/profile-authoring.md)); a rule
that itself requires approval needs a second person before it is active. Then
either name it for every request with `TRSTCTL_CA_DEFAULT_PROFILE=<rule name>`, or
on one identity when you create it:

```sh
trstctl-cli identities create -f - <<'JSON'
{"kind": "x509_certificate", "name": "payments.svc", "owner_id": "<owner UUID>",
 "attributes": {"profile_name": "<rule name>"}}
JSON
```

## Check the results yourself

[`trstctl evaluate`](../operations/evaluate.md) checks the surfaces from outside
the product's own records, so you need no other client to judge them. With
`TRSTCTL_SERVER`, `TRSTCTL_TOKEN` and `TRSTCTL_CA_FILE` set as for `trstctl-cli`:

```sh
trstctl evaluate --journeys secrets,ssh,workload \
  --workload-socket /path/to/workload.sock --out evaluation-pack.json
```

The workload journey fetches an identity from a SPIFFE Workload API socket as a
workload would and verifies the certificate, its chain and its key. Point it at
the socket of a host agent (`trstctl-agent --workload-api-socket`), which makes
each workload's key on its own host. The control plane's own socket issues
certificates only after an administrator turns on control-plane key generation
for the workspace, with a reason.

## Enterprise edition first steps

- **License**: follow the first-start order in
  [Signed deployment environment entitlement](../editions.md#signed-deployment-environment-entitlement):
  the license names the installation ID minted at first start.
- **Regulated governance**: startup refuses regulated mode until every
  prerequisite listed in [Regulated CA governance mode](../configuration.md#regulated-ca-governance-mode)
  is set: the policy gate, four-eyes approval with at least two approvers, a
  default profile and revocation publication. Set them together.
- **Single sign-on**: OIDC needs the issuer, client and callback address; start from the
  [runbook for your provider](../operator/oidc-runbooks/index.md). SAML, LDAP, Kerberos
  and NTLM examples are in [Configuration](../configuration.md#browser-sso).

## Rehearse operations on one computer

Each page has every command and needs nothing but Docker:

| What you want to see | Page |
| --- | --- |
| One of two replicas dies while certificates are issued; the signing keys move under a KMS | [Rehearse failover and key custody](../runbooks/failover-rehearsal.md) |
| The Helm chart on kind, minikube or k3s | [Evaluate on a small cluster](../install.md#evaluate-on-a-small-cluster) |
| Backup, upgrade and rollback of the Compose evaluation | [Compose evaluation runbook](../runbooks/compose-upgrade.md) |
| A certificate on your own web server, renewed without you | [Web servers](web-servers.md) |

## How many people each control needs

- **Approvals**: every gate takes the two-person way by default, the requester
  plus one approver: issuance and revocation, certificate requests (the
  reviewer's approval also covers signing), privileged access, short-lived
  credentials, managed keys, device check-ins, Windows CA decisions, SSH trust
  changes, cloud changes and secret changes. Regulated governance keeps two
  approvers, so it needs three people: the requester and two others. A
  requester never approves their own request, and a token a host
  administrator minted for a name is a different principal from the person who
  signs in with that name. Use people's own sign-ins for both sides. The
  [table of queues](../cli.md#which-queue-holds-which-approval) says where each
  approval waits, and why a certificate request in regulated governance is
  approved once more before it is signed.
- **One person**: a workspace's only operator turns on single-operator mode
  ("Just me" in setup) and approves their own marked requests at every gate; it
  stops applying to a kind of request once a second person who can decide it joins, and regulated governance refuses
  it. A token that you create in the console counts as you. A CLI token that a host
  administrator minted for your name is a different principal, so it cannot use the
  mark, and a request it makes is approved from your console sign-in like anyone else's.
  The marked approval of a certificate request also covers its signature, as long
  as you are still the only operator when you ask for it.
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
  approvers of a rotation there must be members too. A non-member's read answers
  "no such secret"; their write or approval names the restricted environment, the
  same for every name in it whether or not the secret exists.
- **SSH certificates**: issuing one needs no second person. It is short-lived, tied to the
  caller's `certs:issue` permission and audited; changing which hosts trust the
  SSH CA is the step that asks for a reviewer.
- **Responders**: accepting a personal expiry request needs
  `notifications:write` (see [Custom roles](../configuration.md#custom-roles)
  for a narrow responder role; it needs read access to certificates, identities
  and connectors too, so the person can check the replacement).

## What the free core records today

- Each read of a secret's value is an audit event with the reader, the secret's name
  and the outcome: read, denied or not found
  ([who read a secret](../features/secrets.md#who-read-a-secret)). Frequent reads of
  one secret are summarized within the hour.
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
