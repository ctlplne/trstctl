// SPDX-License-Identifier: BUSL-1.1

import assert from "node:assert/strict";
import test from "node:test";

import {
  apiAsSubject,
  advanceIdentity,
  buildDemoHistory,
  checkpointSource,
  checkpointDisposition,
  discoverySourceConfig,
  visibleDiscoverySourceConfig,
  demoServiceTokens,
  findUniqueLogicalRecord,
  seedInventoryDigest,
  seedCompletionSummary,
  stableDemoValue,
  stableKey,
  stableSeedSemantics,
} from "./seed.mjs";

test("demo mutation keys retain a public, stable format", () => {
  const first = stableKey("member-demo-admin");
  assert.equal(first, stableKey("member-demo-admin"));
  assert.notEqual(first, stableKey("member-demo-operator"));
  assert.match(first, /^demo-seed-v4-[0-9a-f]{64}$/);
  assert.doesNotMatch(stableKey("member:demo-admin"), /:/);
});

test("CR-020 demo API key creation authenticates as the exact service subject", async () => {
  const seen = [];
  const request = async (method, path, body, key, statuses, actorBearer) => {
    seen.push({ method, path, body, key, statuses, actorBearer });
    return { subject: body.subject };
  };
  const tokenFor = (subject) => `bootstrap-for:${subject}`;
  await apiAsSubject("ci-release-bot", "POST", "/api/v1/access/api-tokens",
    { subject: "ci-release-bot", scopes: ["certs:read"] }, "release-bot-token", request, tokenFor);
  await apiAsSubject("incident-rotator", "POST", "/api/v1/ephemeral/api-keys",
    { subject: "incident-rotator", scopes: ["keys:read"], ttl_seconds: 1800 }, "incident-key", request, tokenFor);
  assert.deepEqual(seen.map((call) => [call.path, call.body.subject, call.actorBearer]), [
    ["/api/v1/access/api-tokens", "ci-release-bot", "bootstrap-for:ci-release-bot"],
    ["/api/v1/ephemeral/api-keys", "incident-rotator", "bootstrap-for:incident-rotator"],
  ]);
  await assert.rejects(apiAsSubject("ci-release-bot", "POST", "/api/v1/access/api-tokens",
    { subject: "someone-else", scopes: ["certs:read"] }, "bad-key", request, tokenFor), /subject/);
  assert.equal(seen.length, 2, "mismatched subject must not reach the API");
});

test("demo service token replay distinguishes its served credential from the temporary actor", () => {
  const served = { id: "served", subject: "ci-release-bot", minted_by: "ci-release-bot" };
  const bootstrap = { id: "bootstrap", subject: "ci-release-bot", minted_by: "trstctl:local-token-create" };
  assert.deepEqual(demoServiceTokens([bootstrap, served]), { served, bootstrap });
  assert.deepEqual(demoServiceTokens([served, { ...bootstrap, revoked_at: "2026-12-02T00:00:00Z" }]),
    { served, bootstrap: undefined });
  assert.throws(() => demoServiceTokens([served, { ...served, id: "second" }]), /duplicated/);
  assert.throws(() => demoServiceTokens([served, { ...bootstrap, minted_by: "other" }]), /unexpected issuer/);
});

test("demo provider discovery configs retain their typed API fields", () => {
  const sources = buildDemoHistory().discoverySources;
  for (const kind of ["cloud_certificate", "cloud_secret"]) {
    const definition = sources.find((source) => source.kind === kind);
    assert.ok(definition, `the seeded ${kind} source must exist`);
    assert.deepEqual(discoverySourceConfig(definition), definition.config);
    assert.deepEqual(Object.keys(discoverySourceConfig(definition)), ["providers"]);
    assert.deepEqual(discoverySourceConfig({ ...definition, kind: "secret_store" }), definition.config);
    const visible = visibleDiscoverySourceConfig(definition);
    assert.ok(visible.providers.every((provider) => Object.keys(provider).every((key) => !key.endsWith("_ref"))));
    assert.ok(visible.providers.some((provider) => provider.endpoint === "https://localhost.localstack.cloud:4566"));
  }
  const network = discoverySourceConfig({ kind: "network", daysAgo: 49, config: { targets: ["trstctl:8443"] } });
  assert.deepEqual(network.targets, ["trstctl:8443"]);
  assert.match(network.demo_observed_at, /^\d{4}-\d{2}-\d{2}T/);
});

test("demo drift watch stays in its tenant directory", () => {
  const source = buildDemoHistory().discoverySources.find((item) => item.kind === "drift");
  assert.ok(source);
  assert.equal(source.config.watched[0].path,
    "/etc/trstctl/demo/11111111-1111-4111-8111-111111111111/edge-gateway.crt");
});

test("demo completion summary never renders one-time credential material", () => {
  const sentinel = "trst_should-never-reach-logs";
  const lines = seedCompletionSummary({
    url: "https://127.0.0.1:9443",
    tenant: "tenant-a",
    plannedEvents: 70,
    owners: 8,
    certificates: 17,
    secrets: 4,
    runs: 4,
    findings: 0,
    notifications: 1,
    oneTimeCredential: sentinel,
  });
  assert.ok(lines.some((line) => line.includes("Raw credential values: withheld")));
  assert.ok(lines.every((line) => !line.includes(sentinel)));
  assert.ok(lines.every((line) => !/One-time share token|Demo API token|Ephemeral incident token|Agent enrollment token/.test(line)));
});

test("AUD-66 stable demo request material survives process-level retries", () => {
  assert.equal(stableDemoValue("payments"), stableDemoValue("payments"));
  assert.notEqual(stableDemoValue("payments"), stableDemoValue("release"));
  assert.match(stableDemoValue("payments"), /^demo-payments-[0-9a-f]{64}$/);
});

test("AUD-66 duplicate logical records fail instead of selecting one", () => {
  const rows = [{ name: "Platform SRE" }, { name: "Platform SRE" }];
  assert.throws(
    () => findUniqueLogicalRecord(rows, (row) => row.name === "Platform SRE", "owner platform"),
    /duplicated 2 times/,
  );
});

test("AUD-66 semantic comparisons ignore only seed observation clocks", () => {
  const preserved = {
    protocol: "acme",
    demo_observed_at: "2025-01-01T00:00:00Z",
    nested: { observed_at: "2025-01-02T00:00:00Z", policy: "strict" },
  };
  const retried = {
    protocol: "acme",
    demo_observed_at: "2026-01-01T00:00:00Z",
    nested: { observed_at: "2026-01-02T00:00:00Z", policy: "strict" },
  };
  assert.deepEqual(stableSeedSemantics(preserved), stableSeedSemantics(retried));
  assert.notDeepEqual(
    stableSeedSemantics(preserved),
    stableSeedSemantics({ ...retried, nested: { ...retried.nested, policy: "permissive" } }),
  );
});

test("AUD-66 identity advancement observes state and reaches each transition once", async () => {
  let status = "requested";
  const transitions = [];
  const request = async (method, path, body, key) => {
    if (method === "GET") return { id: "identity-1", status };
    transitions.push({ to: body.to, key, csr: body.subject_csr_pem });
    status = body.to;
    return { id: "identity-1", status };
  };
  let polls = 0;
  const csrs = [];
  const csr = (name) => {
    csrs.push(name);
    return `CSR for ${name}`;
  };
  const item = { key: "edge", name: "edge.example", targetState: "deployed", connector: "envoy", daysAgo: 10 };
  await advanceIdentity(item, { id: "identity-1" }, 1, request, async () => { polls += 1; }, csr);
  assert.deepEqual(transitions.map((transition) => transition.to), ["issued", "deployed"]);
  assert.equal(new Set(transitions.map((transition) => transition.key)).size, 2);
  // The demo tenant's control-plane key generation is off: issuance carries
  // the seed's own request, and only issuance does.
  assert.deepEqual(transitions.map((transition) => transition.csr), ["CSR for edge.example", undefined]);
  assert.deepEqual(csrs, ["edge.example"]);
  assert.equal(polls, 1);

  transitions.length = 0;
  await advanceIdentity(item, { id: "identity-1" }, 1, request, async () => { polls += 1; }, csr);
  assert.deepEqual(transitions, []);
  assert.equal(polls, 2);
});

test("a populated inventory cannot stand in for this identity's signing result", async () => {
  const transitions = [];
  let status = "requested";
  let checks = 0;
  const request = async (method, path, body) => {
    if (method === "GET") {
      assert.equal(path, "/api/v1/identities/current");
      if (status === "issuing" && ++checks === 2) status = "issued";
    } else {
      transitions.push(body.to);
      if (body.to === "deployed") assert.equal(status, "issued");
      status = body.to === "issued" ? "issuing" : body.to;
    }
    return { id: "current", status };
  };
  const item = { key: "next", name: "next.example", targetState: "deployed", connector: "envoy", daysAgo: 1 };
  const result = await advanceIdentity(item, { id: "current" }, 6, request,
    async () => Array(20).fill({ id: "unrelated" }), () => "fixture CSR");
  assert.equal(result.status, "deployed");
  assert.deepEqual(transitions, ["issued", "deployed"]);
  assert.equal(checks, 2);
});

test("a resumed prepared target waits for its existing request without minting again", async () => {
  let reads = 0;
  const request = async (method, path) => {
    assert.equal(method, "GET");
    assert.equal(path, "/api/v1/identities/prepared");
    return { id: "prepared", status: ++reads === 1 ? "issuing" : "issued" };
  };
  const result = await advanceIdentity(
    { name: "prepared.example", targetState: "issued" }, { id: "prepared" }, 1, request,
    () => assert.fail("an inventory count is not proof of signing"),
    () => assert.fail("a pending request must not be replaced"),
  );
  assert.equal(result.status, "issued");
  assert.equal(reads, 2);
});

test("demo stops before inventory polling or deployment on failed or unconfirmed signing", async () => {
  for (const status of ["issuance_failed", "issuance_unconfirmed"]) {
    await assert.rejects(
      advanceIdentity(
        { name: "blocked.example", targetState: "deployed" }, { id: "current" }, 1,
        async (method) => {
          assert.equal(method, "GET");
          return { id: "current", status };
        },
        () => assert.fail("unrelated inventory cannot recover a failed signing job"),
      ),
      new RegExp(status),
    );
  }
});

test("AUD-66 identity convergence refuses an incompatible terminal state", async () => {
  const request = async () => ({ id: "identity-1", status: "revoked" });
  await assert.rejects(
    advanceIdentity(
      { key: "edge", name: "edge.example", targetState: "deployed", connector: "envoy", daysAgo: 10 },
      { id: "identity-1" },
      1,
      request,
      async () => {},
    ),
    /cannot converge it to deployed/,
  );
});

test("demo identity convergence accepts only the exact state that wins a transition race", async () => {
  let status = "issued";
  let transitionCalls = 0;
  const request = async (method) => {
    if (method === "GET") return { id: "identity-1", status };
    transitionCalls += 1;
    status = "deployed";
    throw new Error("POST transition returned 409: deployed -> deployed");
  };
  const result = await advanceIdentity(
    { key: "edge", name: "edge.example", targetState: "deployed", connector: "envoy", daysAgo: 10 },
    { id: "identity-1" },
    1,
    request,
    async () => {},
  );
  assert.equal(result.status, "deployed");
  assert.equal(transitionCalls, 1);
});

test("demo identity convergence retries only an active issuance fence with the same request key", async () => {
  let status = "issued";
  const attempts = [];
  const request = async (method, path, body, key) => {
    if (method === "GET") return { id: "identity-1", status };
    attempts.push({ to: body.to, key });
    if (attempts.length === 1) {
      throw new Error(`POST ${path} returned 409: {"detail":"certificate issuance is in progress for this identity; retry the same lifecycle request"}`);
    }
    status = body.to;
    return { id: "identity-1", status };
  };
  const result = await advanceIdentity(
    { key: "edge", name: "edge.example", targetState: "deployed", connector: "envoy", daysAgo: 10 },
    { id: "identity-1" }, 1, request, async () => {},
  );
  assert.equal(result.status, "deployed");
  assert.deepEqual(attempts.map(attempt => attempt.to), ["deployed", "deployed"]);
  assert.equal(attempts[0].key, attempts[1].key);
});

test("demo identity convergence keeps an unrelated transition conflict fatal", async () => {
  let writes = 0;
  const request = async (method, path) => {
    if (method === "GET") return { id: "identity-1", status: "issued" };
    writes += 1;
    throw new Error(`POST ${path} returned 409: {"detail":"approval is required"}`);
  };
  await assert.rejects(
    advanceIdentity(
      { key: "edge", name: "edge.example", targetState: "deployed", connector: "envoy", daysAgo: 10 },
      { id: "identity-1" }, 1, request, async () => {},
    ),
    /approval is required/,
  );
  assert.equal(writes, 1);
});

test("AUD-66 checkpoint digest is deterministic and binds manifest plus inventory", () => {
  const first = seedInventoryDigest({ owners: [{ id: "b" }, { id: "a" }], version: 1 });
  const same = seedInventoryDigest({ version: 1, owners: [{ id: "b" }, { id: "a" }] });
  const changed = seedInventoryDigest({ version: 1, owners: [{ id: "a" }, { id: "b" }] });
  assert.equal(first, same);
  assert.notEqual(first, changed);
  assert.equal(checkpointSource(first, changed), `demo-seed-v4:complete:${first}:${changed}`);
  assert.deepEqual(
    checkpointDisposition(`demo-seed-v4:complete:${first}:${changed}`, first),
    { kind: "current", inventoryDigest: changed },
  );
  for (const previous of ["demo-seed-v2", "demo-seed-v3"]) {
    assert.deepEqual(checkpointDisposition(`${previous}:complete:${first}:${changed}`, first), { kind: "migrate", previousVersion: previous });
  }
  assert.deepEqual(checkpointDisposition(`demo-seed-v5:complete:${first}:${changed}`, first), { kind: "conflict" });
  assert.deepEqual(checkpointDisposition(`demo-seed-v1:complete:not-a-digest:${changed}`, first), { kind: "conflict" });

  const firstObservation = stableSeedSemantics({
    discovery_sources: [{ config: { findings: [{ ref: "edge:443", metadata: { observed_at: "2025-01-01T00:00:00Z" } }] } }],
  });
  const retriedObservation = stableSeedSemantics({
    discovery_sources: [{ config: { findings: [{ ref: "edge:443", metadata: { observed_at: "2026-01-01T00:00:00Z" } }] } }],
  });
  assert.equal(seedInventoryDigest(firstObservation), seedInventoryDigest(retriedObservation));
});
