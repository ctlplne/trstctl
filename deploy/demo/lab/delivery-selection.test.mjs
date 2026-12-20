import assert from "node:assert/strict";
import test from "node:test";
import { dryRunResultMatches, matchingAlertReceipt, verifiedDeliveryMatches } from "./delivery-selection.mjs";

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
