// The relay and the control plane share the lab's loopback hostname map.
// Scanning by IP alone can inventory a different default certificate on a
// virtual host. Use the service name for the TLS Server Name Indication.
export function discoveryAddress(target) {
  return target.dns + ":" + target.port;
}

export function discoveryAddresses(targets) {
  return targets.map(discoveryAddress);
}

export function validateDiscoverySource(source, targets) {
  const expected = discoveryAddresses(targets);
  const config = source.config ?? {};
  if (source.kind !== "network" || config.segment !== "partner-lab-loopback-v3" ||
      config.allow_loopback !== true || !Array.isArray(config.targets) ||
      config.targets.length !== expected.length || !expected.every((addr) => config.targets.includes(addr))) {
    throw new Error("partner lab discovery source must cover exactly the lab listeners on loopback");
  }
}

// A late reload can undo an earlier rollback. Discovery and a fresh TLS
// client can then agree on the same wrong leaf. Use this run's verified
// predecessor for each exact listener as the independent expectation.
function restoredByAddress(targets, rollbacks) {
  const refs = discoveryAddresses(targets);
  if (refs.length !== 6 || new Set(refs).size !== 6 ||
      !Array.isArray(rollbacks) || rollbacks.length !== 6) {
    throw new Error("final discovery requires six distinct listeners and six completed rollbacks");
  }
  const expected = new Map();
  const receipts = new Set();
  for (const target of targets) {
    const ref = discoveryAddress(target);
    const matches = rollbacks.filter((row) => row?.listener === ref);
    const [row] = matches;
    if (matches.length !== 1 || row.id !== `${target.connector}-renew-and-rollback` ||
        row.status !== "pass" || row.rollback_status !== "rolled_back" ||
        !row.rollback_receipt_id || receipts.has(row.rollback_receipt_id) ||
        !/^[a-f0-9]{64}$/.test(row.restored_fingerprint) ||
        row.restored_fingerprint !== row.predecessor_fingerprint ||
        !/^[a-f0-9]{64}$/.test(row.successor_fingerprint) ||
        row.successor_fingerprint === row.restored_fingerprint) {
      throw new Error(`missing or inconsistent rollback evidence for ${ref}`);
    }
    receipts.add(row.rollback_receipt_id);
    expected.set(ref, row.restored_fingerprint);
  }
  return expected;
}

export async function verifyDiscoveredListeners(targets, source, run, findings, probe, phase = "baseline", rollbacks) {
  if (phase !== "baseline" && phase !== "after-deploy") throw new Error("unknown listener discovery phase");
  const restored = phase === "after-deploy" ? restoredByAddress(targets, rollbacks) : null;
  const count = targets.length;
  if (run.status !== "succeeded" || run.dry_run !== false || run.source_id !== source.id ||
      run.targets !== count || run.discovered !== count || run.target_results?.length !== count ||
      findings.length !== count) {
    throw new Error(`discovery expected ${count} successful listener results and findings, got ${run.target_results?.length ?? 0} and ${findings.length}`);
  }
  const verified = [];
  for (const target of targets) {
    const ref = discoveryAddress(target);
    const outcome = run.target_results.find((item) => item.target === ref);
    const finding = findings.find((item) => item.ref === ref);
    if (outcome?.kind !== "network" || outcome.status !== "succeeded" ||
        finding?.kind !== "x509_certificate" || finding.run_id !== run.id || finding.source_id !== source.id) {
      throw new Error(`${target.connector} discovery is missing a matching successful outcome and certificate finding for ${ref}`);
    }
    const fingerprint = String(finding.fingerprint ?? "").replace(/^sha256:/i, "").replaceAll(":", "").toLowerCase();
    const live = await probe(target);
    if (!/^[a-f0-9]{64}$/.test(fingerprint) || fingerprint !== live.fingerprint_sha256) {
      throw new Error(`${target.connector} discovery fingerprint differs from the certificate served at ${ref}`);
    }
    if (restored && (!live.authorized || fingerprint !== restored.get(ref))) {
      throw new Error(`${target.connector} no longer serves the trusted restored certificate at ${ref}`);
    }
    verified.push({ ref, fingerprint });
  }
  return verified;
}
