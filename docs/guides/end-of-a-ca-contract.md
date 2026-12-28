# Our contract with a CA ends

Move every site that the old CA serves to another CA, check each one, and only then
revoke what is left. Until you revoke something, every step can be taken back.

## Before you start

- Connect the new CA and test it (**Certificate authorities**, or
  `trstctl-cli external-cas check NEW_CA`). Check the configuration of both first:
  `trstctl --check-config --expect-external-ca OLD_CA --expect-external-ca NEW_CA`.
- Keep the old CA connected until the last step. Going back and revoking both need it.

## 1. Find its sites

Console: **Certificates**, choose a certificate of the old CA, then **Move these to another
authority**. On the command line, take the issuer name exactly as trstctl records it (the
`issuer` field below, or the certificate page). Other tools can print the same name in another
order, and that finds nothing.

```sh
trstctl-cli certificates list
trstctl-cli lifecycle issuer-moves sites --issuer 'CN=Old CA Intermediate,O=Old CA'
```

A site listed as `cannot_move` has a reason beside it. Those sites stay your job: note them.

## 2. Preview

The request file names the old issuer and the new CA:

```json
{"issuer": "CN=Old CA Intermediate",
 "to_issuer": {"source": "external", "id": "NEW_CA"},
 "owner_id": "OWNER_ID",
 "reason": "our contract with the old CA ends"}
```

```sh
trstctl-cli lifecycle issuer-moves preview --file move.json
```

The preview changes nothing. It says what happens on each host and gives a `digest`.

One move takes up to 100 sites. With more, the list of sites comes 100 at a time: the console has
**Next sites**, and `issuer-moves sites` takes the answer's `next_cursor` as `--cursor`. A request
that names no site moves the first 100; a site of a later page moves when the request names it.

## 3. Move in groups

Start with a few sites by naming them in the request (`"sites": [{"key": "..."}]`), preview
again, put that answer's `digest` in the request as `preview_digest`, and start:

```sh
trstctl-cli lifecycle issuer-moves start --file move.json
```

## 4. Check

```sh
trstctl-cli lifecycle issuer-moves get MOVE_ID
openssl s_client -connect HOST:443 -servername HOST </dev/null | openssl x509 -noout -issuer -enddate
```

A site is done when its state is `served`. **Renewals** shows when each is renewed next.

## 5. Go back if something is wrong

```sh
echo '{"reason": "a client does not trust the new CA", "sites": [0]}' > back.json
trstctl-cli lifecycle issuer-moves rollback MOVE_ID --file back.json
```

The host puts back the certificate it had. It counts as the current one again, the site can be
moved a second time, and the taken-back certificate is listed as left over. That certificate is
renewed from the old CA again,
as before the move; the new one is no longer renewed. A site whose new certificate was never
installed can be taken back the same way.

Rolling back one destination (**Destinations**, or `trstctl-cli connector target rollback`) is different:
it pauses automatic renewal there on purpose. The site says so, and **Resume renewal** (or
`trstctl-cli identities renewal-resume` with the `target_id`) starts it again.

## If a CA stops answering

This can happen to the old CA during the move or to the new one afterwards. A site keeps the
certificate that it serves. The site, **Home**, the mail and `trstctl-cli identities get` name
the CA and the error, say when the next attempt is, and until when a repair is in time. Test
the connection from there (**Test connection**, or `trstctl-cli external-cas check CA_ID`).
Nothing on the host needs repair. trstctl tries again by itself. One case needs you: when the
CA may have received a request and never answered it for certain (a token refused halfway, a
lost connection), the site says that an earlier attempt is unconfirmed. Choose **Retry
renewal** then.

## 6. Revoke what is left at the old CA

When no site has to go back any more, list the certificate of each site that nothing renews.
Console: open the move and choose **Show what is left** under **Revoke what is left**, then
**Revoke these certificates**. Command line:

```sh
trstctl-cli lifecycle issuer-moves leftovers MOVE_ID
echo '{"digest": "DIGEST_OF_THAT_ANSWER"}' > revoke.json
trstctl-cli lifecycle issuer-moves revoke-leftovers MOVE_ID --file revoke.json --force
```

The digest names exactly the certificates that you reviewed. The answer has a result for each
of them. The reason sent is `cessationOfOperation` unless the file has a `reason`. Where
two-person approval covers revocation, the command asks for it first: repeat it, with the same
`--idempotency-key`, once it is approved. Revocation cannot be undone.

A CA can refuse. Run `leftovers` again a minute later: `refused` lists each certificate that
the old CA would not revoke, with its answer. Revoke those at the CA itself.

Certificates that trstctl did not move (step 1, `cannot_move`) stay valid until you replace
and revoke them where they live.

## 7. Remove the connection

Remove the old CA's entry from `external_cas` in the configuration file, restart the control
plane, and delete its credential files. A certificate rule or profile that still names the old
CA issues nothing from then on; point it at the new one.
