# Recurring access reviews

<!-- edition-ledger:begin paid-access_campaigns -->
> **Needs an Enterprise license:** recurring access reviews (`access_campaigns`). A Provider license includes it. Without one it is refused, and the message says that it needs a license.
> When a license ends, everything goes on for 30 days of grace; after that, open rounds are finished, read and exported, but no new round, delegation or exception starts.
<!-- edition-ledger:end paid-access_campaigns -->

Served. Edition: Enterprise (`access_campaigns`). A review that you start yourself, its decisions, its
signed result and the check of that result stay free; see
[Access reviews](policy-and-governance.md).

An auditor asks every quarter who has which access, who looked at it, and whether what was taken
away really went. A recurring review answers that without anybody building a list by hand.

## What a round reviews

| Kind of access | Listed | Withdrawn by |
| --- | --- | --- |
| People | Active members | Removing the person, which ends their sessions and keys |
| Roles | Each role a member holds | Taking the role off the member record |
| Access keys | Keys that are not revoked or expired | Revoking the key |
| Machine access | Identities that are not revoked or retired | Revoking the identity and its certificate |
| Privileged accounts | Enabled brokered accounts | Disabling the account |
| Secrets projects | Members of each project | Removing the member from the project |

You choose a scope:

- **Everything**: the whole organization. In a definition file it is `{"type":"organization"}`.
- **One department**: the business unit on the owner records. It holds the members that those
  records name (a person's own address, or a team's contacts), their roles and keys, the machine
  identities and secrets projects those records own, the members of those projects, and brokered
  accounts that one of those people registered or that is assigned to one of those records.
- **One application**: the same, by the application ID on the owner records.
- **Administrators only**: members who can change access or assign roles, their roles of that
  kind, their keys, and the administrators of secrets projects.

## Before you start

1. **A license** with the `access_campaigns` feature.
2. **Reviewers need the permission `access:review`.** The built-in administrator and operator
   roles have it. For a manager who should decide and change nothing else, create a custom role
   with `access:review` and `access:read` (add `owners:read` to show them owner names), and give
   it to them.
3. **Member records with a mail address.** The console lists them under People and roles. Owner
   records name people by that address or by the account name.
4. **Owner records** with a business unit or application ID. For the manager rule, give each
   person an owner record of the kind "user" with their address, and name their manager first in
   its escalation list.
5. **Mail to named people**, so that reviewers hear of their rows. Set
   `TRSTCTL_NOTIFICATIONS_EMAIL_ENABLED=true`, `TRSTCTL_NOTIFICATIONS_EMAIL_NAMED_RECIPIENTS=true`,
   the SMTP address and the sender (see [Configuration](../configuration.md)). Without it, a
   reviewer finds their rows on the console page and the message shows as not delivered under
   Notifications.

## Set up a review

In the console, open **Recurring access reviews**, then **Reviews**, fill in **Create review**, and
use **Start a round now**. On the command line:

```json
{
  "name": "Payments quarterly",
  "scope": { "type": "department", "value": "Payments" },
  "reviewers": [{ "kind": "manager" }, { "kind": "owner" }],
  "every_months": 3,
  "window_days": 14,
  "remind_days": 7,
  "escalate_days": 3,
  "undecided": "leave",
  "escalate_to": "cfo"
}
```

```sh
trstctl-cli access campaigns create -f payments.json
trstctl-cli access campaigns list
trstctl-cli access campaigns start <campaign-id>
trstctl-cli access campaigns round <round-id>
```

`scope.kinds` limits a review to some kinds of access: `person`, `role`, `access_key`, `machine`,
`privileged_account`, `secrets_project`. `every_months` 0 runs once. A first round starts at
`first_start`, or at once.

### Who reviews

The rules are tried in order for each row. The first one that names an active member who holds
`access:review` and is independent of the row wins.

- `manager`: the next name after the holder on the holder's own owner record. For access that no
  person holds, the second name of its owner record.
- `owner`: the first name of the owner record, which is the first entry of its escalation list
  (for a record of one person, that person's address); then the others, and for a team or
  workload record its contact address. A row that goes to a later rule instead says that the
  owner record names nobody who can review it.
- `named`: the listed people (`"subjects": ["a", "b"]`), sharing the rows.
- `role`: members who hold a role (`"role": "operator"`), sharing the rows.

**Nobody reviews their own access.** A reviewer is skipped when they are the person concerned,
when they made the key under review, or when their account has the same mail address as the
person's. Nobody can make an API key for another member's account through the console, API or command
line, and no access bundle may carry `access:review`. Deciding, answering an exception, naming a
delegate, moving rows and ending a round take a person's own credential: a signed-in person, or a
key that the person made for themselves while signed in. Keys of access runs, machines, the server's
host and assistants are refused. Whoever administers the host can
(`trstctl token create --subject`), as they can do anything else on it. For a brokered account, everybody who had a
session on it in the last 90 days is concerned. The same check runs again when a row is decided,
when a delegate or the escalation contact decides it, and when a row is moved. Nobody moves a row
about their own access, and a delegate named by somebody whom a row concerns does not decide that
row, also when the delegation was made before the round. Somebody takes a row themselves only when
they could take that access away by hand. Two accounts of
one person that have different names and different addresses cannot be recognized: give each
person one account.

A row with no independent reviewer says why. Give it to somebody by hand (tick it in the round,
or `access campaigns reassign`).

## Decide your rows

Every reviewer gets one message with all their rows. On the console page, **Waiting for me**
shows each row with what a decision needs: what the access is, its risk, its last use, since when
it exists, the owner record, whether it is new, and what was decided last time.

Choose **Keep**, **Withdraw** (with a reason) or **Exception** for each row, or **Set all open
rows to keep** and change the ones that differ, then **Record decisions** once.

On the command line, `access campaigns queue` lists your rows and `access campaigns decide` takes
them all at once:

```json
{ "decisions": [
  { "item_id": "<row>", "decision": "keep" },
  { "item_id": "<row>", "decision": "withdraw", "reason": "left the project" },
  { "item_id": "<row>", "decision": "exception", "reason": "month end close",
    "accountable": "cfo", "control": "session recording", "ends_at": "2027-04-30T00:00:00Z" }
] }
```

```sh
trstctl-cli access campaigns decide <round-id> -f decisions.json
```

A decision is final for its round.

### A reviewer who is away

The reviewer, or somebody with `access:write`, names a delegate with a reason and an end
(**Away**, or `access delegations create`):

```json
{ "reviewer": "paylead", "delegate": "deputy", "until": "2027-01-31T00:00:00Z", "reason": "parental leave" }
```

The delegate gets the message and decides; the row says for whom. A delegate never decides a row
about themselves.

### Reminders and escalation

`remind_days` before the end, each reviewer with waiting rows is reminded once. `escalate_days`
before the end, the person in `escalate_to` hears which reviewers still wait, and from then on
may decide those rows themselves, except rows about their own access.

## Exceptions

An exception keeps access that was not approved by the rule. It has a person who answers for it
(not the holder), a reason, what protects instead, and an end at most one year ahead. Fourteen
days before the end, whoever granted it and whoever answers for it are asked again (**Waiting
for me** and **Exceptions**). Renew it with a new end and reason, or end it. If nobody answers,
it ends on its date and the access is withdrawn.

```sh
trstctl-cli access exceptions list
trstctl-cli access exceptions answer <exception-id> -f answer.json   # {"answer":"renew","reason":"...","ends_at":"..."}
```

## The proof that access went

A withdrawal counts only when trstctl has checked it. It records the check and its time:

- an access key: the sign-in check refuses it;
- a person: the member is removed and none of their keys is accepted;
- a role: the member record no longer holds it;
- a secrets project: no longer a member, and restricted environments refuse them;
- a machine identity: it is revoked or retired;
- a brokered account: it is disabled and no session on it is open.

A withdrawal runs with the rights that the person who decided it has at that moment, and with no
more than the access key that they used holds then. Nobody else's rights are borrowed. What they may
not take away by hand stays **still there**, with the reason, and the person who set up the review
and the escalation contact get a message. Somebody who has the right uses **Take away with my
rights** (`access campaigns withdraw` with `{"item_id":"<row>"}`), or does it on the product's own
page; the next check closes the row. For a secrets project, only an administrator of the project may
remove a member.

A withdrawal never gives more. These stay **still there** and say what to do:

- The only role in a member record, when the person can sign in through an identity provider or a
  directory: without a role in the record, the roles of that sign-in apply. Nothing is changed.
  Change their groups there, or remove the person.
- A role whose rights another of their roles still gives in full: withdraw that one too.
- Membership of a secrets project whose environments are all unrestricted, while their role still
  opens them: restrict the environments, or withdraw the role.

## The end of a round

At the end of the window, or when somebody with `access:write` ends it (**End this round now**),
rows that a reviewer did not decide are left as they are and listed as not reviewed. With
`"undecided": "withdraw"` they are withdrawn only when the round stayed open for its whole window,
with the rights of the person who set up the review (and of the key they set it up with, as it is
now). A shorter round, a row without a reviewer and an account for emergencies are never withdrawn
this way, and the last administrator cannot be removed. Withdrawals go on after the end until they
are proven. An exception that ends later keeps the row's decision at **exception** and withdraws the
access with the rights of whoever granted or ended it.

## Who reads a round

`access:read` shows rounds. The facts, reasons and proof of a row are shown to access administrators,
to readers of the audit log, to whoever decides the row and to the person it is about. A row about a
secrets project is shown only to those who may read that project, to whoever decides it and to access
administrators; others are told how many rows are left out, also in the signed result.

## The result

```sh
trstctl-cli access campaigns result <round-id> > q1.json
trstctl-cli audit verification-keys > audit.jwks.json   # pin this once, apart from the results
trstctl-cli access campaigns verify-result --result q1.json --audit-jwks audit.jwks.json
```

The result names every row with its reviewer, decision, who decided it for whom and when, the
exceptions, each withdrawal with its proof, a second check made at the moment of signing, what
stayed open and what nobody decided. Checking it needs no license and no server.

## The next quarter

The next round starts by itself and compares with the last: each row says whether it is new, was
reviewed before (and how), came back after a withdrawal, or still waits for an earlier withdrawal.
A running exception stands beside its row.

## When something does not work

| You see | Why | Do this |
| --- | --- | --- |
| "Recurring access reviews need an Enterprise license" | No license with this feature | Install one; a review you start yourself stays free |
| "... lacks the permission access:review" | A reviewer's role cannot decide | Give them a role with `access:review` |
| "No reviewer" on a row | Every candidate is the person concerned, inactive or without the right; the row says which | Move the row, or fix the owner record for the next round |
| The date of the next round passed and no round appears | The scope cannot be listed, for example it holds more than 2,000 rows | **Start a round now** says why |
| A round holds no rows | The department or application name matches no owner record | Compare the name with the owner records |
| No message arrives | No mail channel for named people, or no address on the member | Set up mail (above); the round lists reviewers without an address |
| "This row waits for ..." | It is somebody else's row | That reviewer decides, or an administrator moves it |
| "Still there" after a withdrawal | Nobody acting holds the right, or something still accepts it | Read the reason on the row; act with the right |

## Leaving

**Stop repeating** (`access campaigns stop`) starts no further rounds; an open round goes on to
its end. **End** a delegation at once on the **Away** tab. If the license ends, open rounds are
still decided, carried out, read and exported; no new round, delegation or exception starts. The
records stay in the audit history.

## Limits

- A round holds at most 2,000 rows; review a larger organization by department, application or
  kind.
- Rights that a sign-in provider grants at sign-in (group roles) are not member records and are
  not listed or withdrawn here.
- A secrets project member who is removed keeps what their organization role gives in
  environments that are not restricted.
