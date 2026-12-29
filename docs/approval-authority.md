# The approval authority

A production installation does not let the control plane approve its own signatures. The
approval authority, `trstctl-authority`, does that. It runs on its own host or container and holds
the signer's authorization secret. For every privileged signature the control plane sends it the
content to be signed. The authority reads the content, checks that it is what the digest covers,
and decides by a rule file that you write. The signer signs only with the authority's answer.

The older way, [a command of your own](configuration.md#the-approval-token-command), still works.
Set one of the two.

## What it protects against, and what it does not

Somebody who takes over the control plane, or misuses an administrator of it, can ask for
signatures. With the authority they get only what your rules allow:

- certificates for the names, usages and lifetimes in the rules, up to the count per hour;
- no new CA certificate and no destroyed key without a person at the authority's host.

It does **not** protect against these:

- Misuse inside the rules. A certificate for any allowed name is approved, whoever asked.
- False revocation information. The authority reads a revocation list and a status answer, and
  checks their lifetime. It cannot know which certificates were really revoked.
- Code signatures. The signer never sees the artifact, only its hash. A code signing rule allows a
  key and a count, nothing more.
- Keys that need no approval: the delegated OCSP responder, the timestamp and protocol helper
  keys, and the key that signs audit exports.
- The tenant, person and operation shown in the log. The control plane states them.
- Somebody who controls the authority's host. They have the secret. To use it they must also get
  the control plane's key for the signer channel, or the signer's socket.
- Somebody who controls the signer's host. They have the keys.

## Set it up

On the authority's host:

```bash
sudo install -d -o trstctl -g trstctl -m 700 /var/lib/trstctl-authority
sudo -u trstctl trstctl-authority init --address authority.internal.example:9450
sudo -u trstctl trstctl-authority check
```

`init` writes `/var/lib/trstctl-authority` (another folder with `--dir`):

| Path | What it is | Where it goes |
| --- | --- | --- |
| `secret/sign-auth.bin` | The authorization secret. | The signer's `--auth-secret` file. |
| `control-plane/` | The control plane's key for this channel, and `settings.env`. | Move it to each replica. Delete it here. |
| `tls/` | The authority's key for this channel. | Stays. |
| `rules.yaml` | Your rules. It starts in mode `watch`. | Stays. |
| `state/` | The decision log, its signing key, waiting requests. | Stays. Back it up. |

If the signer already has a secret, give it to `init` with `--secret-file`.

Run the other commands on this page the same way, as the `trstctl` account. Start the service (the Linux
package installs the unit):

```bash
sudo systemctl enable --now trstctl-authority
```

On each control-plane replica, apply `control-plane/settings.env`:

| Setting | Meaning |
| --- | --- |
| `TRSTCTL_SIGNER_AUTHORITY_ADDRESSES` | One `host:port`, or two separated by a comma. |
| `TRSTCTL_SIGNER_AUTHORITY_CERT_FILE`, `..._KEY_FILE` | The control plane's certificate and key. |
| `TRSTCTL_SIGNER_AUTHORITY_CA_FILE` | The CA that the authority's certificate chains to. |
| `TRSTCTL_SIGNER_AUTHORITY_PIN` | The SHA-256 of the authority's public key. |
| `TRSTCTL_SIGNER_AUTHORITY_SERVER_NAME` | Only if you made your own certificate. Default `trstctl-authority`. |

Both ends use TLS 1.3 and accept only the other's pinned key. Do not mount the authorization
secret into the control plane. With a signer of its own, the control plane does not start while it can
read it, at `signer.auth_secret_file` or as `sign-auth.bin` beside its own keys and certificates.

Then ask the authority with the control plane's files, from any host that has them:

```bash
trstctl-authority check --address authority.internal.example:9450 --client /etc/trstctl/authority-client
```

The certificates end after two years. `check` warns 60 days before. Renew them with
`trstctl-authority init --tls-only`, copy `control-plane/` again, and restart both sides.

## Write the rules

Start from the certificate rules that the control plane already has:

```bash
trstctl-cli profiles list > profiles.json
trstctl-authority draft-rules --profiles profiles.json > rules.yaml
```

The draft has one rule for each certificate rule, and a `TO CHECK` line for everything it could not
decide. A certificate rule that allows any name gets no rule: you write the names.

Read every line. Put the file in `/var/lib/trstctl-authority/rules.yaml`. The authority reads a changed
file by itself. A file with a mistake is not used: the earlier rules stay in force, and `check` and
System health say what is wrong.

```yaml
version: 1
mode: enforce
reviewed_by: "Dana Ruiz, PKI, 2027-01-12"
rules:
  - name: web servers
    allow: certificate
    keys: [issuing-ca]
    dns: ["*.apps.example.com"]
    usages: [server]
    max_lifetime: 90d
    per_hour: 500
  - name: workload clients
    allow: certificate
    keys: [issuing-ca]
    uris: ["spiffe://example.com/payments/"]
    common_names: ["payments-*"]
    usages: [client]
    max_lifetime: 24h
    per_hour: 2000
  - name: revocation lists
    allow: revocation_list
    keys: [issuing-ca]
    max_lifetime: 30d
  - name: status answers
    allow: status_answer
    keys: [issuing-ca]
    max_lifetime: 7d
  - name: status responder certificate
    allow: status_responder
    keys: [issuing-ca]
    max_lifetime: 90d
  - name: admin SSH
    allow: ssh_certificate
    keys: [ssh-ca]
    ssh_types: [user]
    principals: [deploy, "app-*"]
    max_lifetime: 8h
  - name: workload tokens
    allow: identity_token
    keys: [spiffe-jwt-ca]
    subjects: ["spiffe://example.com/*"]
    claims: [scope, act, client_id]
    max_lifetime: 1h
  - name: releases
    allow: code_signature
    keys: [release-signing]
    per_hour: 20
```

| Kind (`allow`) | What the authority reads | Fields |
| --- | --- | --- |
| `certificate` | names, usages, lifetime, extensions | `dns`, `ips`, `uris`, `emails`, `common_names`, `organizations`, `wildcard_certificates`, `usages`, `extensions`, `subject_attributes`, `max_lifetime` |
| `revocation_list`, `status_answer`, `status_responder` | how long it is valid | `max_lifetime` |
| `ssh_certificate` | user or host, principals, lifetime | `ssh_types`, `principals`, `max_lifetime` |
| `ssh_revocation_list` | the kind only | none |
| `identity_token` | subject, audience, lifetime, names of the other claims | `subjects`, `audiences`, `claims`, `max_lifetime` |
| `code_signature` | the key only | none; `keys` must be exact names |

Every rule takes `name`, `keys` (a name may end in `*`) and `per_hour`. The strict points:

- Every name of a certificate must be allowed. A common name that is not also an alternative name
  must match `dns` or `common_names`. Organization and unit names must be in `organizations`.
  Another subject attribute, such as an email address or a user ID, must be in
  `subject_attributes` by its object identifier; place names need no entry.
- A name with a `*` needs `wildcard_certificates: true`.
- A token's issuer, ID and times need no entry. Every other claim must be in `claims`. A token
  that holds a claim twice is refused. The token exchange writes `scope`, `act` and, for an
  access token, `client_id`.
- An alternative name of another form (a user principal name, for example) and, for extensions
  the authority does not understand, any extension not listed in `extensions` are refused.
- Content that the authority cannot read is refused.
- A repeated question for the same digest is answered again within a day and counted once.

## Watch first, then enforce

In `mode: watch` the authority approves everything and writes `would_refuse` for what `enforce`
would refuse. Run it through one renewal cycle, then look:

```bash
grep '"would_refuse"' /var/lib/trstctl-authority/state/decisions*.log
```

Add rules until only unwanted requests are left. Then set `mode: enforce` and your name in
`reviewed_by`. System health shows the authority as needing attention while it only watches.

## What needs a person

A CA certificate (a new intermediate, a cross-certificate, a renewed CA) and the end of a key
(destroy, erase, revoke) are never allowed by a rule. The request fails with an ID. A person at the
authority's host reads it and approves it:

```bash
trstctl-authority pending
trstctl-authority approve 3f9c0b1a2d4e5f60
```

Read the whole entry before you approve: for a destroyed key, the key is the last line; for a CA
certificate, the entry also names the key that signs, the policies and the addresses in the
certificate. A line that starts with a quote mark holds characters that are written out, such as
`\x1b`: find out who put them there before you approve it.

Then try the action again in the console or CLI. One approval is one signature, and it lasts one
hour. The ID comes from what the request says, so a second attempt has the same ID.

A new installation must make its own CA certificates before anybody can approve. `init` writes a
window of 24 hours for that:

```yaml
first_start:
  until: 2027-01-12T10:00:00Z
  self_signed_ca_keys: [issuing-ca, agent-ca, "spiffe-x509-ca-*"]
```

In that window each listed key gets one self-signed CA certificate without a person. During the
window the authority trusts the control plane for that one certificate. Start the control plane
soon, and delete the block afterwards.

## The decision log

`state/decisions.log` has one line for each decision: what was asked, the names, the rule, the
reason. Each line carries the hash of the line before it and a signature. The line is on disk before
the answer leaves. The same lines go to the service's standard output, so the journal or your log
collector holds a second copy. A very long name or a very long list of names is cut, and the line
says so.

```bash
trstctl-authority verify-log
trstctl-authority verify-log --expect 18342:5b1c...
```

`verify-log` finds a changed, removed or added line. It cannot find an end that was cut off, unless
you give it a position that you noted before (`--expect`, printed by `check --address` and by
`verify-log` itself). Note it daily, or keep the second copy.

## When it is away

No answer means no signature. The control plane tries for 10 seconds, so a restart is only a pause.
Issuance that fails is retried; renewals start well before the end of a certificate, so an outage of
hours delays nothing that matters. Reading, searching and the console keep working.

For no pause at all, run two. Copy `secret/`, `tls/` and `rules.yaml` to the second host (not
`state/`), start it, and list both addresses. The control plane uses the second when the first does
not answer. Each has its own log, its own hourly counts (so two together allow twice the count in the
worst case) and its own waiting requests: approve on the host that holds the request.
