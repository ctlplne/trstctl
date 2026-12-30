import assert from "node:assert/strict";
import test from "node:test";
import * as binding from "./retained-binding.mjs";
const { validateRetainedBinding } = binding;
const profile = {
  name: "partner-lab-web-90d", id: "lab-web", version: 1, active: true,
  spec: { max_validity: "2160h", allowed_dns_suffixes: ["partner-lab.example.com"] },
};

const identity = {
  kind: "x509_certificate", status: "deployed", owner_id: "owner-a",
  attributes: {
    profile_name: profile.name, issuing_authority_source: "external", issuing_authority_id: "local-pebble",
    deployment_connector: "apache", deployment_target_id: "target-a", deployment_target: "lab apache",
  },
};
const target = {
  id: "target-a", name: "lab apache", connector: "apache", enabled: true,
  config: {
    executor: "agent", required_agent_role: "host", required_agent_id: "agent-a",
    cert_path: "/lab/tls/apache.crt", key_path: "/lab/tls/apache.key",
    verify_address: "127.0.0.1:10443", verify_server_name: "apache.partner-lab.example.com",
  },
};
const expected = { owner: "owner-a", connector: "apache", config: target.config };

test("retained lab binding accepts only the exact deployed target", () => {
  assert.doesNotThrow(() => validateRetainedBinding(identity, target, expected));
  for (const [field, value] of [["owner", "owner-b"], ["connector", "nginx"]]) {
    assert.throws(() => validateRetainedBinding(identity, target, { ...expected, [field]: value }));
  }
  for (const [field, value] of [["status", "revoked"], ["owner_id", "owner-b"]]) {
    assert.throws(() => validateRetainedBinding({ ...identity, [field]: value }, target, expected));
  }
  for (const [field, value] of [["profile_name", undefined], ["profile_name", "service-mtls-30d"],
    ["issuing_authority_id", "other-ca"], ["deployment_target_id", "other-target"]]) {
    assert.throws(() => validateRetainedBinding({ ...identity, attributes: { ...identity.attributes, [field]: value } }, target, expected));
  }
  for (const [field, value] of [["required_agent_id", "agent-b"], ["cert_path", "/other.crt"],
    ["verify_address", "127.0.0.1:19999"]]) {
    assert.throws(() => validateRetainedBinding(identity, { ...target, config: { ...target.config, [field]: value } }, expected));
  }
  assert.throws(() => validateRetainedBinding(identity, { ...target, enabled: false }, expected));
});

test("lab creates its own DNS rule once and reuses the active matching version", async () => {
  const items = [{ name: "internal-web-90d", active: true }, { name: "service-mtls-30d", active: true }];
  let writes = 0;
  const api = async (method, path, body, key) => {
    assert.equal(path, "/api/v1/profiles");
    if (method === "GET") return { items };
    assert.equal(method, "POST");
    assert.deepEqual(body, { name: profile.name, spec: profile.spec });
    assert.ok(key);
    writes++;
    items.push(profile);
    return profile;
  };
  assert.deepEqual(await binding.ensureLabProfile(api), profile);
  items.push({ ...profile, id: "retired", active: false });
  assert.deepEqual(await binding.ensureLabProfile(api), profile);
  assert.equal(writes, 1);
});

test("lab refuses to overwrite or use conflicting, inactive or pending certificate rules", async () => {
  for (const page of [
    {}, { items: [], next_cursor: "more" }, { items: [{ ...profile, active: false }] },
    { items: [profile, { ...profile, id: "ambiguous" }] },
    { items: [{ ...profile, spec: { max_validity: "2160h" } }] },
    { items: [{ ...profile, spec: { ...profile.spec, max_validity: "720h" } }] },
  ]) {
    await assert.rejects(binding.ensureLabProfile(async (method) => {
      assert.equal(method, "GET");
      return page;
    }), /certificate rule/);
  }
  await assert.rejects(binding.ensureLabProfile(async (method) =>
    method === "GET" ? { items: [] } : { status: "pending" }), /certificate rule/);
});

test("binding preview names the lab rule and must return that same active version and external CA", async () => {
  const details = { owner_id: identity.owner_id, identity_name: "apache.partner-lab.example.com", target };
  const issuer = { source: "external", id: "local-pebble" };
  const issuance = { profile_name: profile.name, profile_id: profile.id, profile_version: profile.version };
  const reviewed = { ready: true, effect_free: true, approval_required: false, request_fingerprint: "reviewed", issuer, issuance };
  const preview = (override) => binding.previewLabBinding(async (method, path, submitted) => {
    assert.equal(method, "POST");
    assert.equal(path, "/api/v1/lifecycle/endpoint-bindings/preview");
    assert.deepEqual(submitted, { ...details, issuer, profile_name: profile.name });
    return { ...reviewed, ...override };
  }, profile, details);
  const result = await preview({});
  assert.deepEqual(result.plan, { ...details, issuer, profile_name: profile.name });
  assert.deepEqual(result.preview, reviewed);
  for (const invalid of [
    { ready: false }, { effect_free: false }, { approval_required: true }, { request_fingerprint: "" },
    { issuer: { source: "platform", id: "other" } }, { issuance: undefined },
    { issuance: { ...issuance, profile_name: "service-mtls-30d" } },
    { issuance: { ...issuance, profile_version: 2 } }, { issuance: { ...issuance, profile_id: "other" } },
  ]) {
    await assert.rejects(preview(invalid), /preview/);
  }
});
