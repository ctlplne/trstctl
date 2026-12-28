# Cases for privileged access (Enterprise)

<!-- edition-ledger:begin paid-pam_cases -->
> **Needs an Enterprise license:** cases for privileged access (`pam_cases`). A Provider license includes it. Without one it is refused, and the message says that it needs a license.
> When a license ends, everything goes on for 30 days of grace; after that, cases that exist can be read, finished and exported, but no case is opened and no session, person or hold is added through a case.
<!-- edition-ledger:end paid-pam_cases -->

A database goes down on Tuesday night. Three administrators worked on it through two gateways, and
now somebody has to say what happened, with a second pair of eyes and a record that stands before
an auditor. A case holds that work in one place: who looks into it, which sessions belong to it, what
happened in order, notes, preserved recordings, a review and a signed export.

Free of charge, and without a case, you still open, replay, verify, export and hold every recording.
A security team can investigate alone with them.

## What you need

- A license with the `pam_cases` feature. Without it, every command and page of this feature answers
  that it needs an Enterprise license. After a license ends you can read, finish and export the cases
  that exist, but you cannot open a case, add a session or person, or hold a recording through a case.
- Privileged sessions through an access gateway, with recording turned on (see
  [privileged access](incident-and-jit.md)). A session without a recording can be in a case; the
  timeline then shows its record and no commands.
- For the signed export, the normal signing setup of the installation (its audit evidence key).

## Who can do what

A case gives nobody a right. These are the rights a person needs, and a case adds only membership.

| To do this | The person needs |
|---|---|
| Open a case, hold recordings, export | `recordings:export` (roles admin, operator, auditor) |
| Take part: read the case, notes and timeline | `recordings:read` and a role in the case |
| See a session's record (target, holder, times) | `access:read` for that session, at that moment |
| Read what a session's recording shows | `recordings:read` for that session, at that moment |
| Change the team | be the lead, or hold `access:write` |
| See who changed what around the targets, and download the verification keys | `audit:read` |
| See who approved a session | `access:approve` |

Rights are checked again at every look. Somebody who loses the right to one session keeps the rest of
the case and sees "You do not have the right to read this session now." in its place. An attribute
rule that refuses the address of one session (`/api/v1/access/sessions/<id>`) applies in a case too.

Roles in a case:

- **Lead**: one person. Runs the case and sends it to review.
- **Investigator**: links sessions, writes lines and notes, holds recordings.
- **Reviewer**: reads the case and decides on it. A reviewer who led, investigated, linked or wrote
  a line cannot review.
- **Subject**: a person the case looks into. A subject sees nothing of the case, not even that it
  exists, whatever their other rights. The same is true for whoever held or asked for a session in
  it: you cannot put them on the team, and you cannot link your own session.

An administrator who is not on the team sees the title, the lead and the team, and nothing else.

## Work a case

You find the pages in the console under **Access cases**, next to Privileged access. Every step also
works with `trstctl-cli`. The examples use `-f -` to read the request from the terminal.

### 1. Open it

```sh
trstctl-cli access cases open -f - <<'JSON'
{"title": "Orders database outage, Tuesday night",
 "reason": "The orders table was empty after 23:40. Find out what happened.",
 "investigators": ["ivo@example.com"]}
JSON
```

The answer holds the case `id`. You are the lead unless you name one with `"lead"`. Name people by the
name they sign in with. Add `"subjects": [...]` for people the case looks into.

### 2. Add sessions

Find session IDs with `trstctl-cli access sessions list`, or copy them from the console. Sessions
through any gateway of this installation belong to the same case.

```sh
trstctl-cli access cases sessions add <case-id> -f - <<'JSON'
{"session_id": "<session-id>"}
JSON
```

`trstctl-cli access cases sessions remove <case-id> <session-id> --force` takes one out again.

### 3. Read the timeline

```sh
trstctl-cli access cases timeline <case-id>
```

Each line names its source: the case record, a person, the session record, the recording (commands,
SQL statements and requests, with secrets masked), approvals, checked-out passwords, command rules,
emergency access, account flags, the audit log. What you may not read is listed under `left_out` with
the reason. Add `--output true` to include what the terminal printed.

An interactive shell records what was typed and printed as a stream. The timeline shows the commands
that were sent as commands; for a shell session use `--output true` or replay the recording. What was
typed at a hidden prompt is never read.

Add what the product cannot know, such as a phone call. The line is marked as yours:

```sh
trstctl-cli access cases lines add <case-id> -f - <<'JSON'
{"happened_at": "2026-03-03T23:35:00Z", "text": "On-call phoned: the reporting job was restarted by hand."}
JSON
```

### 4. Notes for a circle

A note without `readers` is for the whole team. With `readers`, only you and they read it.

```sh
trstctl-cli access cases notes add <case-id> -f - <<'JSON'
{"body": "The script was run from the jump host.", "readers": ["ivo@example.com"]}
JSON
```

Notes, the finding and your lines stay out of the audit log view. It shows that something was done in
a case, when and by whom, and not in which case, to which session or about whom. Counts in an export
about a person leave the case records out. A case takes at most 2,000 lines and 1,000 notes. Do not paste passwords or keys into them. Erasing a person also reaches what they wrote
and what names them.

### 5. Preserve the recordings

```sh
trstctl-cli access cases hold <case-id>
```

This adds the case's own legal hold to each recording, so retention keeps it. A recording is kept
while one hold is left, so a case ends only its own: never a person's, another case's, or one from
before an upgrade. The answer says for each session what is true. The recording itself says only
"Preserved", and only to people who may hold recordings; whoever held or asked for the session reads
no reason at all.

The lead or an access administrator releases the case's holds with
`trstctl-cli access cases release <case-id> --force` (`recordings:export`). Where a second person
releases legal holds, add `--reason` and have it approved. While the case is in review only the
reviewer's decision ends a hold, and after "keep" the lead opens the case again first.

Releasing a recording at its own address
(`DELETE /api/v1/access/sessions/<id>/recording/legal-hold`, `recordings:export`) ends every hold on
it, those of cases too. It is refused to whoever held or asked for the session, and during a review,
and the lead of each case that relied on it gets a message.

### 6. Review and close

The lead writes what was found, what was done and what stays open:

```sh
trstctl-cli access cases submit <case-id> -f - <<'JSON'
{"finding": "A cleanup script dropped the table.", "done": "Restored from the 23:00 backup.",
 "open_items": "Restrict who can run cleanup scripts."}
JSON
```

The case is now frozen. A reviewer who did not investigate it closes it or returns it. If the case
holds recordings, the reviewer says whether the holds stay (`keep`) or end (`release`): closing never
releases them without a word.

Reviewing is a person's own act: keys of access runs, machines, the server's host and assistants are
refused. To close a case the reviewer needs the right to read every linked session and its recording
now; the team list says what a reviewer cannot read.

```sh
trstctl-cli access cases people <case-id> -f - <<'JSON'
{"subject": "audra@example.com", "role": "reviewer"}
JSON
# as audra:
trstctl-cli access cases review <case-id> -f - <<'JSON'
{"accept": true, "holds": "keep", "comment": "Agreed."}
JSON
```

In an organization with one operator and single-operator mode on, the lead reviews their own case with
`"single_operator": true`. The case records that. It is not possible under regulated governance.

To open a closed case again, give a reason: `trstctl-cli access cases reopen <case-id> -f -` with
`{"reason": "..."}`.

### 7. Export for an auditor

```sh
trstctl-cli access cases export <case-id> --recipient "External audit 2026" > case.json
trstctl-cli audit verification-keys > audit.jwks.json
trstctl-cli access cases verify-export --package case.json --audit-jwks audit.jwks.json --document-out case-document.json
```

The export is signed and lists what was left out and why, including any list that reached its limit. It holds only what **you** may read at that
moment, and only the notes whose circle holds both you and the recipient. It is never made for a
subject of the case. Give the auditor the key file by another way than the export. Checking it needs
no server and no license. Recordings themselves are not inside: export each from its session.

## Sessions of another installation

If the other installation is registered under
[several installations](several-installations.md), somebody with `recordings:export` there saves a
recording (`trstctl-cli access sessions recording-export <session-id> > recording.json`, with this
version or later) and brings the file. Add the registered installation's ID to it:

```sh
jq --arg i "<installation-id>" '. + {installation_id: $i}' recording.json | \
  trstctl-cli access cases evidence add <case-id> -f -
```

Whoever receives a saved recording checks it without a server:

```sh
trstctl-cli access sessions verify-recording --export recording.json --audit-jwks audit.jwks.json
```

It checks the signature with the audit keys you pinned (`audit verification-keys`), that the frames
are the ones the signature covers, and prints the manifest's digest. A case export names each
sealed recording of its sessions with the same digest, and `access cases verify-export` prints them.

The signature is checked with the keys that installation registered, and the content against the
signature. A changed or cut file is refused. Commands and statements join the timeline, at most 500
of them. A case cannot tell who held a session elsewhere, so name those people as subjects yourself.

## When it does not work

| You see | Why | Do this |
|---|---|---|
| "need an Enterprise license" | The license has no `pam_cases`. | Install the license; the free recording tools still work. |
| "There is no such case." | You are not on the team, or the case looks into you. | Ask the lead. |
| "Only the people of this case read what is in it." | You look after the team but are not on it. | Have the lead add you. |
| "There is no such session, or you do not have the right to read it now." | Wrong ID, or no `access:read` or `recordings:read` for it. | Check your rights. |
| "... held or asked for this session, so cannot also look into it." | The person is on the team. | Take them off first, or leave the session out. |
| "A reviewer of this case who did not investigate it decides." | You investigated, or have no reviewer role. | The lead names somebody else. |
| "This case holds ... recording(s)." | Closing needs a word about the holds. | Add `"holds": "keep"` or `"release"`. |
| "Somebody changed the case since you read it." | Two people worked at once. | Read it again, then decide. |

## Leave it

Close the open cases (step 6), export what you must keep, and release holds you no longer need. After
the license ends, cases stay readable and exportable; recordings stay as their holds and the retention
period say.
