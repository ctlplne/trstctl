// The relay and the control plane share the lab's loopback hostname map.
// Scanning by IP alone can inventory a different default certificate on a
// virtual host. Use the service name for the TLS Server Name Indication.
function address(target) {
  return target.dns + ":" + target.port;
}

export function discoveryAddresses(targets) {
  return targets.map(address);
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

export async function verifyDiscoveredListeners(targets, source, run, findings, probe) {
  const count = targets.length;
  if (run.status !== "succeeded" || run.dry_run !== false || run.source_id !== source.id ||
      run.targets !== count || run.discovered !== count || run.target_results?.length !== count ||
      findings.length !== count) {
    throw new Error(`discovery expected ${count} successful listener results and findings, got ${run.target_results?.length ?? 0} and ${findings.length}`);
  }
  const verified = [];
  for (const target of targets) {
    const ref = address(target);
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
    verified.push({ ref, fingerprint });
  }
  return verified;
}
