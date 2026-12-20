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

// A UUID-ordered history can still contain a verified receipt for an old
// certificate after the listener has drifted. Ask for the last completion
// on this identity, then compare both records with the trusted live probe.
export async function retainedListenerReceipt(api, { identityID, targetName, connector, servedFingerprint }) {
  const evidence = await api("GET", `/api/v1/identities/${encodeURIComponent(identityID)}/deployment-evidence`);
  const receipt = evidence?.receipt;
  const leaf = evidence?.certificate;
  const served = fingerprint(servedFingerprint);
  const completed = (receipt?.destination === "connector.deploy" && receipt.status === "verified") ||
    (receipt?.destination === "connector.rollback" && receipt.status === "rolled_back");
  // Rollback can restore a superseded predecessor while the new leaf remains active in inventory.
  if (!completed || !receipt.id || !identityID || evidence.identity_id !== identityID || receipt.identity_id !== identityID ||
      receipt.target !== targetName || receipt.connector !== connector ||
      !/^[a-f0-9]{64}$/.test(served) || fingerprint(receipt.fingerprint) !== served ||
      !leaf?.id || !Array.isArray(leaf.identity_ids) || !leaf.identity_ids.includes(identityID) ||
      !["active", "superseded"].includes(leaf.lifecycle_status) || fingerprint(leaf.fingerprint) !== served) {
    throw new Error(`${connector} listener does not match the latest confirmed deployment or rollback and its certificate. Inspect identity deployment evidence before renewing.`);
  }
  return receipt;
}
