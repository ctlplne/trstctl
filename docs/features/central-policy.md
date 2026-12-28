# Central policy for several installations

<!-- edition-ledger:begin paid-policy_fleet -->
> **Needs an Enterprise license:** central policy for several installations (`policy_fleet`). A Provider license includes it. Without one it is refused, and the message says that it needs a license.
> When a license ends, everything goes on for 30 days of grace; after that, a rollout that is running can be finished, stopped or taken back, and a site can still leave its center, but no release is published, no site is added and no rollout starts.
<!-- edition-ledger:end paid-policy_fleet -->

**Served** in the console, the API and the command line. Write the rules once, approve them once,
and bring them to several installations step by step. You can see at any time which installation
follows which release, and why one does not.

Change sets, their preview and their approval inside one installation are free and do not need
this feature. See [Policy and governance](policy-and-governance.md).

## Words

- **Center**: the installation where the security office writes releases.
- **Site**: an installation that accepted a center.
- **Release**: a named set of settings (a change set). Once published it never changes.
- **Rollout**: one release offered to sites, stage by stage.
- **Exemption**: a setting that a site keeps different for a limited time, with a person who
  answers for it.

The center never acts inside a site. It offers a release. The site fetches the offer, checks the
center's signature, previews the change and applies it itself, with the rights of the person who
applies it.

## What a release can hold

Everything that a change set can hold: certificate profiles, the rule for issue, deploy and
revoke, CA bindings, deployment targets, notification channels, report schedules, members and
their roles, owners, agent roles and secret projects. It never holds a secret value.

The settings of who must approve what (two people or one) are settings of each installation and
are not part of a release.

## Before you start

1. Both installations have an Enterprise license and run with their signer.
2. The center registered each site in its register of installations. Follow
   [One CBOM across several installations](several-installations.md), steps 1 and 2. Registering
   sends nothing by itself. A site only sends data when somebody fetches its export.
3. For sites that fetch over the network, the center has an HTTPS address that the site can reach.
   Without one, carry the files.

## Center: publish a release

1. Sign in to the center. Open **Central policy**.
2. Under **Draft a release**, give it a name and paste the change set, the same JSON that you use
   for [changes](policy-and-governance.md). Select **Draft release**. The center checks it as it
   checks its own changes, so you need the right to write everything in it.
3. Type why, and select **Publish**. Only the person who drafted it can ask. Where one
   person is enough, the release is published at once. Where your installation asks for two
   people, another person approves the request on the approvals page,
   then you select **Publish** again. In single-operator mode you approve your own request.

On the command line:

```sh
trstctl-cli policy-fleet releases create -f release.json
trstctl-cli policy-fleet releases publish <release-id> -f reason.json
```

`release.json` is `{"name": "web rules", "change_set": {"name": "web rules", "profiles": [...]}}`.
`reason.json` is `{"reason": "reviewed with the change board"}`.

## Center: add a site

1. Under **Add a site**, choose the registered installation, type what this center is called, and,
   for a site that fetches over the network, the account that the site's access key belongs to.
2. For a network site, make an access key for that account that has only the permission
   `policy_fleet:sync`. On the center's machine:
   `trstctl token create --claimed --subject site-berlin --scopes policy_fleet:sync`.
   The key can fetch this site's offer and send its report, and nothing else.
3. Select **Add site**. Copy the card. Send the card and the key to the site's administrator. Read
   them the fingerprint by phone or another way.

```sh
trstctl-cli policy-fleet sites add -f site.json
# {"installation_id": "<id from the register>", "center": "Security office", "reader": "site-berlin"}
```

## Site: accept the center

1. Sign in to the site. Open **Central policy**, then **Centers this installation follows**.
2. Paste the card. Type the fingerprint that the center's administrator read to you.
3. Choose the kinds of settings that this center may offer. Choose only what you want it to
   decide. A release that holds any other kind is refused as a whole.
4. To fetch over the network, type the center's address, paste the access key, and, if the
   address is private, name the network (needs the permission `egress:private` and the operator's
   allowed ranges). If the center uses your own certificate authority, paste its certificate.
   To carry files, leave these empty.
5. Select **Accept center**.

```sh
trstctl-cli policy-fleet centers accept -f accept.json
# {"card": {...}, "fingerprint": "ABCD-...", "kinds": ["profiles", "policy"],
#  "url": "https://center.example", "token": "<access key>"}
```

## Center: start a rollout

1. Under **Bring a release to sites**, choose the published release and give each site a stage.
   Put one site alone in stage 1.
2. Select **Start rollout**. Stage 1 is offered the release at once. Later stages are not.

```sh
trstctl-cli policy-fleet rollouts start -f rollout.json
# {"release_id": "<id>", "stages": [["<site id>"], ["<site id>", "<site id>"]]}
```

## Site: preview and apply

A network site looks for a new offer every five minutes. **Check now** looks at once. To carry
files, the center selects **Save offer file** for the site, and the site selects **Take offer
file**.

1. Select **Preview**. You see each change, what differs from what is here now, what somebody
   changed here since the last release, which objects need a second person, and, for the rule,
   how the requests of the last 30 days would have been decided.
2. For each setting that must stay as it is here, tick **Keep the local setting** and fill in the
   accountable person, the reason, what protects instead and the end date. This is an exemption.
3. Select **Apply**. You need the permission `changes:write` and the right to write each object.
4. If a setting needs a second person, such as a change to a certificate profile that already
   exists, the state is **Waits for a second person**. After another person approves it on the
   approvals page, preview and apply again. If you are the only administrator, turn on
   single-operator mode first.

To not apply a release, type why and select **Refuse release**.

```sh
trstctl-cli policy-fleet centers check <center-id>
trstctl-cli policy-fleet centers preview <center-id>
trstctl-cli policy-fleet centers apply <center-id> -f apply.json   # {"plan_digest": "<from the preview>"}
```

A site with an address sends its report by itself. A site that carries files selects **Save
report file**; the center selects **Take report file**.

## Center: watch and go on

The **Sites** list says for every site which release it follows and, if it does not follow what
is asked, why:

| State | What to do |
| --- | --- |
| Waits for its stage | Open the stage when the earlier ones follow. |
| Not heard from | Check that the site accepted the center and can reach it, or carry the files. |
| Newest offer not picked up | The site fetches it within five minutes, or carry the file. |
| Offered, not applied | Somebody at the site has to preview and apply, or refuse. |
| Waits for a second person | Somebody at the site has to approve. |
| Partly applied, Failed | The rollout is halted. The site sees which object failed. Fix the cause, resume, and the site applies again. Or take the release back. |
| Refused | Agree with the site, or leave it out with a reason. |
| Differs locally | The site puts the release back or records an exemption. |

- **Open next stage** works when every site of the open stages follows the release or was left
  out. It needs the same approval as publishing.
- **Pause** stops anything new from being applied. **Resume** lets it go on.
- A failure that a site reports halts the rollout.
- **Leave out** stops waiting for one site. Say why.

## Drift and exemptions

The site compares what it applied with what it holds every five minutes and on **Check now**.
A difference without an open exemption is **drift**: the site shows it, sends a notification
through its notification channels and tells the center.

To take drift back, preview and apply the release again. To keep it, record an exemption
(`trstctl-cli policy-fleet exemptions create -f exemption.json`). When an exemption ends, the
difference counts as drift again and the site is told once.

While an exemption is open, an apply leaves that setting as it is. To close the exemption,
first put the setting back: preview, untick **Keep the local setting** and apply (or wait for a
release that holds the local value). Then type the evidence and select **Close exemption**. The closure records who closed it,
when, your evidence, and that the setting was read back.

## Take a release back

1. Center: type why, then **Take release back from all**, or from one site.
2. Each site previews and selects **Put back**. It gets what it had before that release was
   applied there, including what it had changed itself.
3. A change set cannot remove an object. What the release **created** stays; the preview and the
   site's page name it. Remove it on its own page if you want it gone.

If a newer release was applied at the site, take that one back first.

## End taking part

At the site, select **End taking part**. It takes effect at once, needs no license, and the
center is told. What was applied stays. At the center, **Remove** stops offering releases to a
site.

## When the license ends

What exists can still be read and exported. A release that a site already started can be
finished, a release can be taken back, a site can end taking part, and a center can pause,
leave a site out and remove one. Nothing new can be drafted, published, offered or applied.

## Why it does not work

| Message | Cause and next step |
| --- | --- |
| This card was made for another installation | The center registered a different installation. Ask it to register this one and send its card. |
| The card's key fingerprint is ... | The fingerprint that you typed differs. Ask the center to read theirs again. Do not accept a card you cannot check. |
| The signature is not from the center | The file is not from this center, or the center changed its signing key. Accept a new card. |
| This offer is older than one that is already here | Use the newest offer file. |
| This offer is more than 14 days old | Ask the center for a new one. |
| ... did not answer | Check that the center runs and that this installation can reach its address. |
| ... no longer accepts the access key | Ask the center for a new key, end taking part, and accept a new card. |
| This installation does not accept ... | Change which kinds the center may offer, or refuse the release. |
| This installation or the offer changed after the preview | Preview again. |

## Limits

- Up to 500 releases, sites and rollouts are listed.
- A release holds at most 200 objects, as a change set does.
- A rollout has at most 20 stages of 100 sites.
- If somebody named in a release is erased for privacy, the release can no longer be offered.
  Publish a new one.
