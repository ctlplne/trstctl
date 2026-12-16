import assert from "node:assert/strict";
import test from "node:test";
import { matchingAlertReceipt, verifiedDeliveryMatches } from "./delivery-selection.mjs";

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
