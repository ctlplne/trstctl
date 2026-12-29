import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { createRequest, deleteRequest, idempotencyKey, send, stateSafe } from "./requests.ts";

const plan = JSON.parse(readFileSync(new URL("./trstctl.resources.json", import.meta.url), "utf8"));
const golden = JSON.parse(readFileSync(new URL("../../../../internal/api/testdata/openapi.golden.json", import.meta.url), "utf8"));

function requestSchema(path) {
  const ref = golden.paths[path].post.requestBody.content["application/json"].schema.$ref;
  return golden.components.schemas[ref.replace("#/components/schemas/", "")];
}

test("the example creates an owner, a profile and a secret, with fields the API takes", () => {
  const kinds = ["owner", "profile", "secret"];
  assert.deepEqual(Object.keys(plan).sort(), ["ownerName", "profileName", "secretName"]);
  for (const kind of kinds) {
    const request = createRequest(kind, plan, "value-from-config");
    const schema = requestSchema(request.path);
    for (const field of Object.keys(request.body)) {
      assert.ok(schema.properties[field], `${request.path} takes no field ${field}`);
    }
    for (const field of schema.required ?? []) {
      assert.ok(field in request.body, `${request.path} needs ${field}`);
    }
  }
  assert.equal(createRequest("secret", plan, "value-from-config").body.value, "value-from-config");
});

test("an owner is removed by id and a secret by name; a profile stays in the history", () => {
  assert.equal(deleteRequest("owner", "o 1").path, "/api/v1/owners/o%201");
  assert.equal(deleteRequest("secret", "apps/a b/c").path, "/api/v1/secrets/store/apps/a%20b/c");
  assert.equal(deleteRequest("profile", "web"), undefined);
  for (const path of ["/api/v1/owners/{id}", "/api/v1/secrets/store/{name}"]) {
    assert.ok(golden.paths[path].delete, `${path} has no DELETE`);
  }
});

test("state never keeps key material", () => {
  const safe = stateSafe({ id: "1", private_key: "K", plaintext: "P", secret_ref: "S", serial: "01" });
  assert.deepEqual(safe, { id: "1", serial: "01" });
});

test("send carries the bearer and the idempotency key, and reports a refusal with its status", async () => {
  const seen = [];
  const fetchImpl = async (url, init) => {
    seen.push({ url, init });
    return seen.length === 1
      ? new Response(JSON.stringify({ id: "o-1" }), { status: 201 })
      : new Response('{"detail":"approval_required request_id=ap-1"}', { status: 403 });
  };
  const request = createRequest("owner", plan);
  const key = idempotencyKey("create", "owner", plan.ownerName, request);
  assert.deepEqual(await send("https://trstctl.test/", "tok", request, key, fetchImpl), { id: "o-1" });
  assert.equal(seen[0].url, "https://trstctl.test/api/v1/owners");
  assert.equal(seen[0].init.headers.Authorization, "Bearer tok");
  assert.equal(seen[0].init.headers["Idempotency-Key"], key);
  await assert.rejects(send("https://trstctl.test", "tok", request, key, fetchImpl), /403 .*ap-1/);
});

test("the idempotency key follows the request", () => {
  const a = createRequest("secret", plan, "one");
  const b = createRequest("secret", plan, "two");
  assert.equal(idempotencyKey("create", "secret", "n", a), idempotencyKey("create", "secret", "n", a));
  assert.notEqual(idempotencyKey("create", "secret", "n", a), idempotencyKey("create", "secret", "n", b));
});
