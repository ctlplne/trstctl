function fingerprint(value) {
  return String(value ?? "").replace(/^sha256:/i, "").replaceAll(":", "").toLowerCase();
}

// A planned dry run must answer this exact queued request. Local validation,
// a failed attempt or an earlier check on the same listener proves nothing.
export function dryRunResultMatches(item, queued, targetName, connector) {
  const key = queued?.idempotency_key;
  return typeof key === "string" && key.trim() !== "" &&
    queued.status === "dry_run_queued" && queued.destination === "connector.test" &&
    queued.target === targetName && queued.connector === connector &&
    item?.destination === "connector.test" && item.target === targetName &&
    item.connector === connector && item.status === "dry_run_planned" &&
    item.idempotency_key === `${key}:result`;
}

// UUID-sorted history is not chronological. A retained lab must bind its
// successor proof to this transition, never to an older verified receipt.
export function verifiedDeliveryMatches(item, expected) {
  const current = fingerprint(item.fingerprint);
  return item.id !== expected.excludedID && item.target === expected.targetName &&
    item.connector === expected.connector && item.status === "verified" &&
    (!expected.key || item.idempotency_key === `${expected.key}:verified`) &&
    current !== "" && current !== fingerprint(expected.excludedFingerprint);
}

// The shared sink also receives background alerts. Its length alone cannot
// identify the notification just submitted by this lab's bootstrap principal.
export function matchingAlertReceipt(records, baseline, subject) {
  const entity = "[tenant 11111111-1111-4111-8111-111111111111 test by demo-seeder] " + subject;
  const index = records.findIndex((item, i) => i >= baseline &&
    item?.channel === "opsgenie" && item.priority === "P1" &&
    item.authentication === "exact GenieKey matched; value discarded" && item.entity === entity);
  if (index < 0) return null;
  return { number: index + 1, channel: records[index].channel, priority: records[index].priority };
}
