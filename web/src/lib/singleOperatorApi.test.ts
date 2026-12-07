// SPDX-License-Identifier: BUSL-1.1

import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, setAuthenticatedBrowserTenantID } from "@/lib/api";

// The single-operator mark is sent only from the distinct console action: it must
// appear as `single_operator: true` when asked for and be absent otherwise.

function stubJSON(status: number, body: unknown) {
  const fetchMock = vi.fn(async () => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function lastCall(fetchMock: ReturnType<typeof stubJSON>) {
  const [path, init] = fetchMock.mock.calls.at(-1) as unknown as [string, RequestInit];
  return { path, method: init.method, body: init.body === undefined ? undefined : JSON.parse(String(init.body)) };
}

afterEach(() => {
  setAuthenticatedBrowserTenantID(null);
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("approve calls with the single-operator mark", () => {
  const cases: Array<{
    name: string;
    path: string;
    call: (opts?: { singleOperator?: boolean }) => Promise<unknown>;
    baseBody: Record<string, unknown> | undefined;
  }> = [
    {
      name: "approveIssuanceRequest",
      path: "/api/v1/issuance-requests/req%2F1/approve",
      call: (opts) => api.approveIssuanceRequest("req/1", opts),
      baseBody: undefined,
    },
    {
      name: "approveApprovalRequest",
      path: "/api/v1/approval-requests/req%2F1/approvals",
      call: (opts) => api.approveApprovalRequest("req/1", "digest-1", opts),
      baseBody: { intent_digest: "digest-1" },
    },
    {
      name: "approveProfileEditApproval",
      path: "/api/v1/profiles/approvals/req%2F1/approvals",
      call: (opts) => api.approveProfileEditApproval("req/1", opts),
      baseBody: {},
    },
    {
      name: "approveCACeremony",
      path: "/api/v1/ca/ceremonies/req%2F1/approvals",
      call: (opts) => api.approveCACeremony("req/1", opts),
      baseBody: undefined,
    },
  ];

  for (const c of cases) {
    describe(c.name, () => {
      it("omits single_operator without options", async () => {
        const fetchMock = stubJSON(200, { id: "req/1" });
        await c.call();
        const sent = lastCall(fetchMock);
        expect(sent.path).toBe(c.path);
        expect(sent.method).toBe("POST");
        expect(sent.body).toEqual(c.baseBody);
        expect(sent.body?.single_operator).toBeUndefined();
      });

      it("omits single_operator when the option is false", async () => {
        const fetchMock = stubJSON(200, { id: "req/1" });
        await c.call({ singleOperator: false });
        const sent = lastCall(fetchMock);
        expect(sent.body).toEqual(c.baseBody);
        expect(sent.body?.single_operator).toBeUndefined();
      });

      it("sends single_operator: true when asked", async () => {
        const fetchMock = stubJSON(200, { id: "req/1" });
        await c.call({ singleOperator: true });
        const sent = lastCall(fetchMock);
        expect(sent.path).toBe(c.path);
        expect(sent.body).toEqual({ ...c.baseBody, single_operator: true });
      });

      it("surfaces a refusal as an ApiError", async () => {
        stubJSON(403, { error: "single operator not enabled" });
        await expect(c.call({ singleOperator: true })).rejects.toBeInstanceOf(ApiError);
      });
    });
  }
});

describe("tenant single-operator setting", () => {
  it("reads the setting", async () => {
    const fetchMock = stubJSON(200, { enabled: true });
    await expect(api.singleOperator()).resolves.toEqual({ enabled: true });
    const sent = lastCall(fetchMock);
    expect(sent.path).toBe("/api/v1/tenant/single-operator");
    expect(sent.method === undefined || sent.method === "GET").toBe(true);
  });

  it("writes the setting with an idempotency key", async () => {
    const fetchMock = stubJSON(200, { enabled: false });
    await expect(api.putSingleOperator({ enabled: false }, "key-1")).resolves.toEqual({ enabled: false });
    const [, init] = fetchMock.mock.calls.at(-1) as unknown as [string, RequestInit];
    const sent = lastCall(fetchMock);
    expect(sent.path).toBe("/api/v1/tenant/single-operator");
    expect(sent.method).toBe("PUT");
    expect(sent.body).toEqual({ enabled: false });
    expect(new Headers(init.headers).get("Idempotency-Key")).toBe("key-1");
  });

  it("generates an idempotency key when none is given and reports refusals", async () => {
    const fetchMock = stubJSON(200, { enabled: true });
    await api.putSingleOperator({ enabled: true });
    const [, init] = fetchMock.mock.calls.at(-1) as unknown as [string, RequestInit];
    expect(new Headers(init.headers).get("Idempotency-Key")).toBeTruthy();

    stubJSON(403, { error: "administrator required" });
    await expect(api.putSingleOperator({ enabled: true })).rejects.toBeInstanceOf(ApiError);
    stubJSON(500, { error: "boom" });
    await expect(api.singleOperator()).rejects.toBeInstanceOf(ApiError);
  });
});
