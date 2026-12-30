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

test("a failed request reports the operation and status without response text or secret names", async () => {
  const request = deleteRequest("secret", "sample/private-example-path");
  for (const [status, text] of [
    [403, JSON.stringify({ detail: "private-example-detail", title: "private-example-title", deciders: ["private-example-user"] })],
    [403, JSON.stringify({ approval_request_id: "private-example-id", detail: "approval_required request_id=private-example-id" })],
    [403, JSON.stringify({ detail: "approval_required request_id=ap-5-private-example-suffix" })],
    [502, "<html>private-example-proxy</html>"],
  ]) {
    const reply = async () => new Response(text, { status, statusText: "private-example-reason" });
    await assert.rejects(send("https://example.invalid", "private-example-token", request, "private-example-key", reply), (error) => {
      assert.match(error.message, new RegExp("DELETE .*secrets/store.*" + status));
      assert.doesNotMatch(error.stack, /private-example|ap-5/);
      assert.equal(error.cause, undefined);
      return true;
    });
  }
});

test("a waiting change reports only a valid approval reference and how to resume", async () => {
  const id = "0f8fad5b-d9cb-469f-a165-70867728950e";
  const request = createRequest("profile", plan);
  for (const [status, body] of [
    [403, { approval_request_id: id, detail: "private-example" }],
    [403, { detail: `dual control: approval_required:private-example request_id=${id} intent_digest=private-example` }],
    [202, { approval_id: id, approval_request_id: id, code: "profile_approval_required", resource: "private-example" }],
  ]) {
    const reply = async () => Response.json(body, { status });
    await assert.rejects(send("https://example.invalid", "fake", request, "same-key", reply), (error) => {
      assert.ok(error.message.includes(String(status)));
      assert.ok(error.message.includes(id));
      assert.match(error.message, /pulumi up/);
      assert.doesNotMatch(error.stack, /private-example/);
      return true;
    });
  }
});

test("an untrusted approval ID or incomplete 202 never prints the value or creates a resource", async () => {
  const request = createRequest("profile", plan);
  for (const value of ["private-example", "ap-7\nprivate-example", {}, null]) {
    const reply = async () => Response.json({ approval_id: value }, { status: 202 });
    await assert.rejects(send("https://example.invalid", "fake", request, "key", reply), (error) => {
      assert.match(error.message, /202 .*approv/i);
      assert.doesNotMatch(error.stack, /private-example|ap-7|\[object Object\]/);
      return true;
    });
  }
});

test("transport, response stream and JSON errors cannot leak input through the message or cause", async () => {
  const request = createRequest("secret", plan, "private-example-value");
  const broken = () => { throw new Error("private-example-network"); };
  for (const reply of [
    async () => broken(),
    async () => new Response(new ReadableStream({ start(controller) { controller.error(new Error("private-example-stream")); } }), { status: 201 }),
    async () => new Response("private-example-json", { status: 201 }),
  ]) {
    await assert.rejects(send("https://example.invalid", "fake", request, "key", reply), (error) => {
      assert.match(error.message, /POST .*secrets\/store/);
      assert.doesNotMatch(error.stack, /private-/);
      assert.equal(error.cause, undefined);
      return true;
    });
  }
});

test("a deletion can still finish with an empty response", async () => {
  const reply = async () => new Response(null, { status: 204 });
  assert.deepEqual(await send("https://example.invalid", "fake", deleteRequest("owner", "owner-id"), "key", reply), {});
});

test("an approval-shaped reference cannot echo a request credential or secret", async () => {
  const marker = "00000000-0000-4000-8000-000000000012";
  const reply = async () => Response.json({ approval_request_id: marker }, { status: 403 });
  for (const [request, token] of [
    [createRequest("owner", plan), marker],
    [createRequest("secret", plan, marker), "fake"],
    [deleteRequest("secret", "example/" + marker), "fake"],
  ]) {
    await assert.rejects(send("https://example.invalid", token, request, "key", reply), (error) => {
      assert.match(error.message, /403/);
      assert.ok(!error.message.includes(marker));
      return true;
    });
  }
});
