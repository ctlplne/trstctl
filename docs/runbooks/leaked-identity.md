# What to do when an identity leaked

A leaked credential is a copy that somebody else holds. Each kind below says what
ends it, when the copy is worthless, and how to prove that. Do the steps in order:
stop new ones, end the ones that exist, then check from the receiving side.

Revocation by certificate only works against receivers that check it. See
[Check revocation with standard software](../configuration.md#check-revocation-with-standard-software)
for the commands for OpenSSL, NGINX, Apache and HAProxy.

## API token

```sh
trstctl-cli access tokens list --subject <who>
trstctl-cli --force access tokens revoke <id>
```

**Worthless:** at once. **Prove it:** a request with the token answers `401`.

## Exchanged token (JWT from the token exchange)

A signed token cannot be called back. It ends when its `exp` time passes, five
minutes after it was made. Stop new ones at their source: end the trust that let
the leaking job exchange (its machine sign-in method or its trust source).

**Worthless:** at `exp`, at most 5 minutes. A receiver that uses token
introspection for opaque tokens learns of an ended tenant or trust sooner.
**Prove it:** present the token after `exp`; the receiver refuses it.

## Attested certificate

```sh
trstctl-cli certificates list --q <subject or SPIFFE ID>
echo '{"certificate_ids":["<id>"],"reason":"keyCompromise"}' > revoke.json
trstctl-cli --force certificates bulk-revoke -f revoke.json
```

Then stop new ones: revoke or narrow the trust source whose proof the thief can
repeat.

**Worthless:** for receivers that check revocation, when they next fetch the list
(or at once by OCSP). For receivers that only check the CA, at the certificate's
end time, at most one hour. **Prove it:** `openssl verify -crl_check` with the
new list prints `certificate revoked`.

## Agent identity

```sh
trstctl-cli broker agents preview-withdrawal <agent-id>
echo '{"reason":"keyCompromise"}' > withdraw.json
trstctl-cli --force broker agents withdraw <agent-id> -f withdraw.json
```

Withdrawal revokes every certificate and key of the agent and refuses new ones
until a person registers or releases the ID. The preview names the agents that
asked for identities as this one; withdraw them too (`also_agent_ids`).

**Worthless:** the agent's published key set is empty at once. A customer's
authorization server refuses new tokens when it next reads the key set. Access
tokens it already issued stay valid until they expire. Certificates are refused
as soon as a receiver checks the list, and end within one hour in any case.
**Prove it:** `curl <server>/agent-keys/<tenant>/<agent-id>/jwks.json` lists no key.

## Workload API identity

```sh
trstctl-cli workloads identities list
echo '{"spiffe_id":"spiffe://example.org/orders","reason":"keyCompromise"}' > revoke.json
trstctl-cli workloads identities preview-revocation -f revoke.json
trstctl-cli --force workloads identities revoke -f revoke.json
```

Revoking does three things. The serial numbers go on the revocation list of the
Workload API CA. Host agents stop serving the identity, close the streams that
carry it and forget the key, at their next heartbeat (30 seconds or less). An
agent from an earlier release does not do that: upgrade or stop it, and check in
the list that each host took the change. All live certificates of the identity
are revoked, also one handed out while you decided, and both certificates of a
hybrid pair.
No new certificate or token follows until a person releases the identity:

```sh
echo '{"spiffe_id":"spiffe://example.org/orders","reason":"host rebuilt"}' > release.json
trstctl-cli workloads identities release -f release.json
```

Add `"serial"` to revoke one certificate; the identity is held all the same.

**Worthless:** receivers that check the list refuse the copy as soon as they
fetch it. Receivers that only check the trust domain, which is what most SPIFFE
libraries do by default, accept it **until it expires**: one hour unless you set
a shorter lifetime. To end that sooner for later leaks, set
`protocols.spiffe.x509_svid_ttl` (or `x509_svid_ttl` on one entry) down to `5m`.
To end it now for every receiver, move the trust domain to a new CA and give
receivers the new trust bundle.
A JWT identity already handed out lives at most five minutes.
**Prove it:** `openssl verify -crl_check` with the list from the certificate's
CRL address prints `certificate revoked`; the workload's next request on the host
socket is refused with `held`.
