import assert from "node:assert/strict";
import test from "node:test";
import { ensureDNSProvider } from "./dns-provider.mjs";

test("registers the private fixture once and reuses the tenant's saved provider", async () => {
  const rows = [];
  const calls = [];
  async function api(method, path, body, key) {
    calls.push(method);
    if (method === "GET") {
      assert.equal(path, "/api/v1/acme/dns-01/provider-configs?limit=100");
      return { items: rows };
    }
    assert.equal(method, "POST");
    assert.equal(path, "/api/v1/acme/dns-01/provider-configs");
    assert.equal(body.config.propagation_timeout_seconds, 10);
    assert.equal(key, "partner-lab-dns-provider-v2-local-propagation");
    assert.equal(body.config.endpoint, "http://10.254.235.2:8056");
    assert.deepEqual(body.private_egress_cidrs, ["10.254.235.2/32"]);
    assert.equal(body.allow_private_endpoint, true);
    rows.push({ ...body, id: "saved-provider" });
    return rows[0];
  }
  const fresh = await ensureDNSProvider(api);
  assert.equal(fresh.id, "saved-provider");
  // A retained provider belongs to the operator, even with a different wait.
  fresh.config.propagation_timeout_seconds = 45;
  assert.equal(await ensureDNSProvider(api), fresh);
  assert.equal(fresh.config.propagation_timeout_seconds, 45);
  assert.deepEqual(calls, ["GET", "POST", "GET"]);
});

test("a retained loopback provider requires an explicit tenant update", async () => {
  const calls = [];
  await assert.rejects(ensureDNSProvider(async (method) => {
    calls.push(method);
    return { items: [{
      name: "Local Pebble DNS validation", provider: "webhook", config: { endpoint: "http://127.0.0.1:8056" },
    }] };
  }), /retained-lab DNS update/);
  assert.deepEqual(calls, ["GET"]);
});
