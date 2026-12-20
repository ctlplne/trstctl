import assert from "node:assert/strict";
import test from "node:test";
import { dryRunResultMatches, matchingAlertReceipt, retainedListenerReceipt, verifiedDeliveryMatches } from "./delivery-selection.mjs";

test("fresh and retained dry runs accept only this request's target-vantage plan", () => {
  const queued = { destination: "connector.test", target: "site", connector: "nginx", status: "dry_run_queued", idempotency_key: "current" };
  const plan = { ...queued, status: "dry_run_planned", idempotency_key: "current:result" };
  const matches = (item, request = queued) => dryRunResultMatches(item, request, "site", "nginx");
  assert.equal(matches(plan), true);
  for (const changed of [
    { idempotency_key: "old:result" }, { idempotency_key: "current" }, { status: "dry_run_failed" },
    { target: "different" }, { connector: "apache" }, { destination: "connector.deploy" },
  ]) assert.equal(matches({ ...plan, ...changed }), false);
  for (const changed of [
    { idempotency_key: "" }, { idempotency_key: undefined }, { status: "validated" },
    { target: "different" }, { connector: "apache" }, { destination: "connector.deploy" },
  ]) {
    const request = { ...queued, ...changed };
    assert.equal(matches({ ...plan, idempotency_key: `${request.idempotency_key}:result` }, request), false);
  }
});

test("retained renewal selects only the current verified transition receipt", () => {
  const expected = {
    targetName: "lab apache", connector: "apache", excludedID: "old-id",
    excludedFingerprint: "sha256:aa:bb", key: "host-renew:renew:transition:new-run",
  };
  const current = {
    id: "new-id", target: "lab apache", connector: "apache", status: "verified",
    fingerprint: "CC:DD", idempotency_key: "host-renew:renew:transition:new-run:verified",
  };
  assert.equal(verifiedDeliveryMatches(current, expected), true);
  assert.equal(verifiedDeliveryMatches({ ...current, idempotency_key: "host-renew:renew:transition:older-run:verified" }, expected), false);
  assert.equal(verifiedDeliveryMatches({ ...current, status: "delivered" }, expected), false);
  assert.equal(verifiedDeliveryMatches({ ...current, fingerprint: "aabb" }, expected), false);
  assert.equal(verifiedDeliveryMatches({ ...current, id: "old-id" }, expected), false);
  assert.equal(verifiedDeliveryMatches({ ...current, target: "other target" }, expected), false);
});
test("only the current authenticated operator alert counts on a busy sink", () => {
  const subject = "TLS expiry 20261216112233678";
  const current = {
    channel: "opsgenie", priority: "P1", authentication: "exact GenieKey matched; value discarded",
    entity: "[tenant 11111111-1111-4111-8111-111111111111 test by demo-seeder] " + subject,
  };
  const noise = [
    { ...current, channel: "pagerduty" },
    { ...current, entity: current.entity.replace("11111111", "22222222") },
    { ...current, entity: current.entity.replace("demo-seeder", "operator") },
    { ...current, entity: current.entity + "0" },
    { ...current, entity: subject },
    { ...current, priority: "P2" },
    { ...current, authentication: "" },
    null, {},
  ];
  assert.equal(matchingAlertReceipt([current, ...noise], 1, subject), null);
  assert.equal(matchingAlertReceipt([current], 1, subject), null);
  assert.equal(matchingAlertReceipt([], 0, subject), null);
  assert.deepEqual(matchingAlertReceipt([current, ...noise, current, ...noise], 1, subject), {
    number: noise.length + 2, channel: "opsgenie", priority: "P1",
  });
});

test("a retained listener must match the latest completed deployment or rollback for that identity", async () => {
  const old = "ab".repeat(32);
  const current = "cd".repeat(32);
  const expected = { identityID: "id", targetName: "site", connector: "nginx", servedFingerprint: current };
  const receipt = { id: "latest", identity_id: "id", target: "site", connector: "nginx",
    destination: "connector.deploy", status: "verified", fingerprint: "sha256:" + current };
  const certificate = { id: "leaf", identity_ids: ["id"], lifecycle_status: "active", fingerprint: current };
  const latest = { identity_id: "id", receipt, certificate };
  const restored = {
    identity_id: "id",
    receipt: { ...receipt, id: "restored", destination: "connector.rollback", status: "rolled_back", fingerprint: old },
    certificate: { ...certificate, id: "previous", lifecycle_status: "superseded", fingerprint: old },
  };
  const check = (evidence, servedFingerprint = current) => retainedListenerReceipt(async (method, path) => {
    assert.equal(method, "GET");
    assert.equal(path, "/api/v1/identities/id/deployment-evidence");
    return evidence;
  }, { ...expected, servedFingerprint });
  const mismatch = /latest confirmed deployment or rollback/;
  assert.equal(await check(latest), receipt);
  assert.equal(await check(restored, Array(32).fill("AB").join(":")), restored.receipt);
  await assert.rejects(check(latest, old), mismatch);
  await assert.rejects(check(restored, current), mismatch);
  for (const absent of [null, {}, { receipt }, { ...latest, identity_id: "other" }, { ...latest, receipt: null },
    { ...latest, certificate: null }]) await assert.rejects(check(absent), mismatch);
  for (const changed of [
    { id: "" }, { identity_id: "other" }, { target: "other" }, { connector: "apache" }, { status: "delivered" },
    { status: "rolled_back" }, { destination: "connector.rollback" }, { fingerprint: old },
  ]) await assert.rejects(check({ ...latest, receipt: { ...receipt, ...changed } }), mismatch);
  for (const changed of [
    { id: "" }, { identity_ids: ["other"] }, { identity_ids: undefined }, { lifecycle_status: "revoked" }, { fingerprint: old },
  ]) await assert.rejects(check({ ...latest, certificate: { ...certificate, ...changed } }), mismatch);
  for (const fingerprint of ["", "ff", "z".repeat(64)]) {
    await assert.rejects(check({ ...latest, receipt: { ...receipt, fingerprint },
      certificate: { ...certificate, fingerprint } }, fingerprint), mismatch);
  }
});
