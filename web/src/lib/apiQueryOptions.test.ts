// SPDX-License-Identifier: BUSL-1.1

import { afterEach, describe, expect, it, vi } from "vitest";
import { api, setAuthenticatedBrowserTenantID } from "@/lib/api";

// Each optional query argument must appear in the request URL only when given.

function stubOK() {
  const fetchMock = vi.fn(async () => new Response(JSON.stringify({ items: [] }), { status: 200, headers: { "Content-Type": "application/json" } }));
  vi.stubGlobal("fetch", fetchMock);
  return () => {
    const [url] = fetchMock.mock.calls.at(-1) as unknown as [string];
    return new URL(url, "http://localhost");
  };
}

afterEach(() => {
  setAuthenticatedBrowserTenantID(null);
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("optional query arguments", () => {
  it("misuseFindings sends only the filters given", async () => {
    const last = stubOK();
    await api.misuseFindings();
    expect(last().pathname).toBe("/api/v1/misuse/findings");
    expect(last().search).toBe("");
    await api.misuseFindings({ rule: "secret_read_burst", credentialId: "c1", cursor: "cur", limit: 0 });
    expect(Object.fromEntries(last().searchParams)).toEqual({ rule: "secret_read_burst", credential_id: "c1", cursor: "cur", limit: "0" });
  });

  it("misuseIncidents filters by status only when given", async () => {
    const last = stubOK();
    await api.misuseIncidents();
    expect(last().search).toBe("");
    await api.misuseIncidents("open");
    expect(last().searchParams.get("status")).toBe("open");
  });

  it("discoveryCoverage sends only the filters given", async () => {
    const last = stubOK();
    await api.discoveryCoverage();
    expect(last().search).toBe("");
    await api.discoveryCoverage({ class: "tls", sourceKind: "network" } as never);
    expect(Object.fromEntries(last().searchParams)).toEqual({ class: "tls", source_kind: "network" });
  });

  it("requests the exact finding ID for a discovery alert", async () => {
    const last = stubOK();
    const id = "ae343794-bbf2-566a-a7bb-053cccf85c98";
    await api.discoveryFindings({ id, limit: 50 });
    expect(Object.fromEntries(last().searchParams)).toEqual({ id, limit: "50" });
  });

  it("sends the finding order together with the scoped cursor", async () => {
    const last = stubOK();
    await api.discoveryFindings({ order: "risk_desc", cursor: "opaque", runId: "r", fingerprint: "f" });
    expect(Object.fromEntries(last().searchParams)).toEqual({ order: "risk_desc", cursor: "opaque", run_id: "r", fingerprint: "f" });
  });

  it("discoveryFindings sends only the filters given", async () => {
    const last = stubOK();
    await api.discoveryFindings();
    expect(last().search).toBe("");
    await api.discoveryFindings({ limit: 25, cursor: "c", runId: "run", sourceKind: "network", kind: "tls", triageStatus: "new", fingerprint: "fp" } as never);
    expect(Object.fromEntries(last().searchParams)).toEqual({
      limit: "25",
      cursor: "c",
      run_id: "run",
      source_kind: "network",
      kind: "tls",
      triage_status: "new",
      fingerprint: "fp",
    });
  });

  it("searchPAMRecordings sends only the filters given", async () => {
    const last = stubOK();
    await api.searchPAMRecordings({ q: "sudo" });
    expect(Object.fromEntries(last().searchParams)).toEqual({ q: "sudo" });
    await api.searchPAMRecordings({ q: "sudo", since: "s", until: "u", targetType: "host", targetID: "t1", sessions: 1, limit: 5 } as never);
    expect(Object.fromEntries(last().searchParams)).toEqual({
      q: "sudo",
      since: "s",
      until: "u",
      target_type: "host",
      target_id: "t1",
      sessions: "1",
      limit: "5",
    });
  });

  it("pamSignIns defaults the limit and adds provider and unexplained filters on request", async () => {
    const last = stubOK();
    await api.pamSignIns();
    expect(Object.fromEntries(last().searchParams)).toEqual({ limit: "200" });
    await api.pamSignIns({ limit: 10, providerId: "p1", unexplained: true });
    expect(Object.fromEntries(last().searchParams)).toEqual({ limit: "10", provider_id: "p1", unexplained: "true" });
  });

  it("pamCommandActions adds a cursor only when given", async () => {
    const last = stubOK();
    await api.pamCommandActions("s/1");
    expect(last().searchParams.get("cursor")).toBeNull();
    await api.pamCommandActions("s/1", { cursor: "a b" });
    expect(last().searchParams.get("cursor")).toBe("a b");
  });
});
