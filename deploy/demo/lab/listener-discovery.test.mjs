import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { discoveryAddresses, validateDiscoverySource, verifyDiscoveredListeners } from "./listener-discovery.mjs";

const connectors = ["apache", "nginx", "haproxy", "caddy", "traefik", "postgresql"];
const listeners = connectors.map((connector, i) => ({ connector, dns: connector + ".partner-lab.example.com", port: 10443 + i }));
const addresses = connectors.map((name, i) => name + ".partner-lab.example.com:" + (10443 + i));
const source = { id: "lab", kind: "network", config: {
  segment: "partner-lab-loopback-v3", allow_loopback: true, targets: addresses,
} };
const run = {
  id: "run-1", source_id: source.id, targets: addresses.length, discovered: addresses.length,
  status: "succeeded", dry_run: false,
  target_results: addresses.map((target) => ({ target, kind: "network", status: "succeeded" })),
};
const fingerprint = (port) => port.toString(16).padStart(64, "0");
const findings = listeners.map(({ port }, i) => ({
  ref: addresses[i], fingerprint: "sha256:" + fingerprint(port), kind: "x509_certificate",
  run_id: run.id, source_id: source.id,
}));
const probe = async ({ port }) => ({ fingerprint_sha256: fingerprint(port) });

test("the published matrix requires discovery on all six listeners including PostgreSQL", () => {
  const matrix = JSON.parse(readFileSync(new URL("./journey-matrix.json", import.meta.url)));
  assert.deepEqual(matrix.classes.real_local, connectors);
  for (const name of connectors) {
    const journey = matrix.journeys.find((item) => item.id === name);
    assert.ok(journey.stages.includes("discover"), name);
    assert.equal(journey.remaining_stage, undefined);
  }
  assert.deepEqual(discoveryAddresses(listeners), addresses);
});

test("an old five-port source, substituted address or expanded scope fails before scanning", () => {
  validateDiscoverySource(source, listeners);
  for (const config of [
    { targets: addresses.slice(0, -1) },
    { targets: [...addresses.slice(0, -1), addresses[0]] },
    { targets: [...addresses.slice(0, -1), "127.0.0.1:10449"] },
    { targets: [...addresses, "127.0.0.1:10449"] },
    { targets: listeners.map(({ port }) => "127.0.0.1:" + port) },
    { segment: "other" }, { allow_loopback: false },
  ]) {
    assert.throws(() => validateDiscoverySource({ ...source, config: { ...source.config, ...config } }, listeners));
  }
});

test("each finding and outcome must match the same listener and live fingerprint, in any order", async () => {
  const checked = await verifyDiscoveredListeners(listeners, source, run, [...findings].reverse(), probe);
  assert.deepEqual(checked.map((row) => row.ref), addresses);
  assert.equal(checked[5].fingerprint, fingerprint(10448));
  for (const change of [
    { fingerprint: findings[0].fingerprint }, { fingerprint: "" }, { ref: addresses[0] },
    { run_id: "old" }, { source_id: "different" }, { kind: "ssh_host_key" },
  ]) {
    const wrong = [...findings.slice(0, -1), { ...findings[5], ...change }];
    await assert.rejects(verifyDiscoveredListeners(listeners, source, run, wrong, probe));
  }
  for (const change of [
    { target_results: run.target_results.slice(0, -1) }, { discovered: 5 }, { dry_run: true },
    { target_results: run.target_results.map((row, i) => i === 5 ? { ...row, status: "failed" } : row) },
    { target_results: [...run.target_results.slice(0, -1), run.target_results[0]] },
  ]) {
    await assert.rejects(verifyDiscoveredListeners(listeners, source, { ...run, ...change }, findings, probe));
  }
  await assert.rejects(verifyDiscoveredListeners(listeners, source, run, findings.slice(0, -1), probe));
  await assert.rejects(verifyDiscoveredListeners(listeners, source, run, findings, async () => {
    throw new Error("listener stopped");
  }), /listener stopped/);
});
