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
authority**. Command line, with the issuer name exactly as the certificate states it:

```sh
trstctl-cli lifecycle issuer-moves sites --issuer 'CN=Old CA Intermediate'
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

The host puts back the certificate it had. That certificate is renewed from the old CA again,
as before the move; the new one is no longer renewed. A site whose new certificate was never
installed can be taken back the same way.

Rolling back one destination (**Destinations**, or `trstctl-cli connector target rollback`) is different:
it pauses automatic renewal there on purpose. The site says so, and **Resume renewal** (or
`trstctl-cli identities renewal-resume` with the `target_id`) starts it again.

## 6. Revoke what is left at the old CA

When no site has to go back any more, the move lists the certificate of each site that nothing
renews (`unused_certificate`, with its serial, issuer and the identity that holds it). The move
revokes none of them. For each one:

```sh
echo '{"to": "revoked", "reason": "cessationOfOperation"}' > revoke.json
trstctl-cli identities transition IDENTITY_ID --file revoke.json
```

Certificates that trstctl did not move (step 1, `cannot_move`) stay valid until you replace
and revoke them where they live.

## 7. Remove the connection

Remove the old CA's entry from `external_cas` in the configuration file, restart the control
plane, and delete its credential files. A certificate rule or profile that still names the old
CA issues nothing from then on; point it at the new one.
