# Runbook: failover

What fails over by itself, how to confirm it did, and what to do when it does
not. The design is in
[High availability](../disaster-recovery.md#high-availability-multi-replica-by-default).

## A control-plane replica or the leader stops

Every replica serves reads and API requests. One replica, the leader, runs the
continuous workers (projection tailer, outbox dispatcher, GC sweeps, CRL
scheduler, audit retention, snapshots) while it holds a PostgreSQL
session-scoped advisory lock. When the leader's process or connection dies,
PostgreSQL releases the lock and a follower takes it within
`TRSTCTL_HA_LEADER_CAMPAIGN_INTERVAL` (3 s by default). It goes on at once with what the
old leader had in hand inside this installation: issuing and renewing from your own CAs
and publishing revocation. What the old leader was sending to another system starts again
when its lease runs out (30 s). Confirm:

1. `trstctl-cli platform system`, asked at any replica, names the new leader in
   `replica.leader`. That replica also logs `leader election: this replica is now the
   leader (running continuous background workers)`; the others log that they follow and
   whom.
2. `/readyz` answers `200` on the remaining replicas.
3. `trstctl_projection_lag_events` returns toward zero, and the oldest pending
   outbox command on **Deployment health** stops aging.
4. A delivery the old leader had sent without a recorded outcome becomes an
   *uncertain delivery*: the receiver may have acted on it. It keeps its normal
   retries with the same idempotency key (an idempotent receiver ignores the
   repeat; a notification channel may show it twice), and its uncertainty
   marker stays even after a later success. `GET /api/v1/uncertain-deliveries` (or
   `trstctl-cli uncertain-deliveries list`) lists them. Check each receiver (for
   a `ca.issue`, whether the identity is `issued`), then release it with
   `POST /api/v1/uncertain-deliveries/{ref}/release`. Make the request with a console
   sign-in, or a token that an administrator made in the console. Once the organization
   has members, a token made on the host with `trstctl token create` is refused. The release follows the
   tenant's approval rule (one approver besides the requester by default, or the
   only operator alone in single-operator mode). Until released they block
   offboarding, suspension, erasure and an in-place restore.
5. Other work that the old leader had started stays open until the new one knows
   what became of it. It asks the event log once a minute, and logs `settled
   operations that a stopped control plane had left open`. This takes a minute or
   two; a change that never reached the event log takes five minutes and waits for
   the next event. Until then, migrating or rotating that tenant's keys answers
   `503` with `"code": "tenant_activity_unresolved"`, and an in-place restore is
   refused. Try again later; there is nothing to clear by hand.

If `replica.leader` stays empty: check that `TRSTCTL_HA_LEADER_ELECTION` is not
`false` (with more than one replica that reintroduces double projection), and that
the replicas reach PostgreSQL. Do not delete the lock by hand; a lock is held only
by a live session.

## PostgreSQL or NATS fails over

A managed PostgreSQL failover drops every session, including the leader's lock:
replicas reconnect and a leader is elected again. Requests in flight during the
gap can fail; one refused with `503` and `Retry-After` is safe to retry with the
same `Idempotency-Key`.
A NATS node loss is absorbed by JetStream replication (`TRSTCTL_NATS_REPLICAS`,
3 by default).

1. `/readyz` returns to `200`. With one NATS node of three down, `/readyz` stays
   ready (a quorum still serves the streams); `trstctl_event_log_replicas_actual`
   below the desired count shows the lost replica.
2. During a PostgreSQL restart, requests answer `503` with
   `"code": "datastore_unavailable"` and `Retry-After`; retry them. They are never
   a `401`: credentials stay valid.
3. A leader is logged again, as above.
4. If the datastore was lost rather than failed over, this is a restore:
   [Disaster recovery drill](disaster-recovery-drill.md) and
   [Restoring](../disaster-recovery.md#restoring).

## The signer stops

Nothing signs without the signer, and nothing is lost by waiting for it:

- Requests, renewals and revocations that were accepted wait for it, however long it
  takes, and go on within about five seconds after it answers. Meanwhile an identity
  stays `issuing` or `renewing` with the reason `signer_unavailable`, and the log says
  `outbox delivery waits for a system of this installation`.
- A revocation made meanwhile shows `revoked` at once, on the identity and in the
  inventory. What the signer has to sign does not change until it answers: the
  revocation list and the OCSP answers carry the revocation within about five seconds
  after it is back. Until then a relying party that checks them still sees the
  certificate as good. The identity's page says so under **Revocation report**, where the
  CA's status does not read confirmed until then. Where that matters, take the certificate out of
  service at its destination as well.
- ACME, EST, SCEP and CMP clients get an answer that tells them to come back: `503` with
  `Retry-After`.
- `/readyz` answers `503` with the signer as the failed check. `/healthz` stays `200`,
  because restarting the control plane would not help. **System health** names the signer.

On Kubernetes with the default sidecar, each control-plane pod has its own signer over a
shared, read-write-many key store; Kubernetes restarts a stopped signer and
`trstctl_signer_up` returns to `1`.

On a host:

1. A child signer (`TRSTCTL_SIGNER_MODE=child`) is restarted by the control plane. If it
   does not stay up, its last lines in the control plane's log say why.
2. An external signer is a process of your own. Start it the way you do at boot, and read
   its log if it stops again: a missing key-encryption key, a disabled KMS key and a
   socket that it may not create are each named there.
3. Check `trstctl-cli platform system`, or `/readyz`. Nothing needs to be repeated.

If the key store or its KEK is lost, follow [Signer recovery](signer-recovery.md); never
generate a new issuing key to get through an outage.

## Another region

Cross-region failover (federation of a passive region) is an edition
capability: [Cross-cluster federation](../configuration.md#cross-cluster-federation).
Do not promote until the peer cursor and projection lag are inside
`TRSTCTL_FEDERATION_RPO`. **The other region** on System health, and `region` in
`trstctl-cli platform system`, show how far behind each peer is, the last import and
the organizations that are held back.
