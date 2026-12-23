import { describe, expect, it, vi } from "vitest";
import { ApiError } from "@/lib/api";
import { searchInventory, type SearchClient } from "@/lib/search";

const certificate = {
  id: "cert-1",
  subject: "payments-api",
  fingerprint: "SHA256:abc123",
  status: "active",
  tenant_id: "t1",
} as const;

const identity = {
  id: "id-1",
  kind: "workload_identity",
  name: "payments-worker",
  owner_id: "owner-1",
  status: "issued",
  tenant_id: "t1",
} as const;

const issuer = {
  id: "issuer-1",
  kind: "x509_ca",
  name: "payments-ca",
  internal: true,
  tenant_id: "t1",
} as const;

const secret = {
  name: "payments/db/password",
  version: 3,
} as const;

const agent = {
  id: "agent-1",
  name: "payments-agent",
  status: "online",
  version: "1.4.0",
} as const;

function client(overrides: Partial<SearchClient> = {}): SearchClient {
  return {
    certificatePage: vi.fn().mockResolvedValue({ items: [certificate] }),
    issuers: vi.fn().mockResolvedValue([issuer]),
    identityPage: vi.fn().mockResolvedValue({ items: [identity] }),
    secretPage: vi.fn().mockResolvedValue({ items: [secret] }),
    agentPage: vi.fn().mockResolvedValue({ agents: [agent] }),
    ...overrides,
  };
}

describe("global inventory search", () => {
  it("merges served certificate, identity, secret, and agent metadata results", async () => {
    const response = await searchInventory("payments", client());

    expect(response.unavailableSources).toEqual([]);
    expect(response.results).toEqual([
      expect.objectContaining({ kind: "certificate", label: "payments-api", to: "/certificates?fingerprint=SHA256%3Aabc123" }),
      expect.objectContaining({ kind: "issuer", label: "payments-ca", to: "/ca-hierarchy" }),
      expect.objectContaining({ kind: "identity", label: "payments-worker", to: "/identities?identity=id-1" }),
      expect.objectContaining({ kind: "secret", label: "payments/db/password", to: "/secrets" }),
      expect.objectContaining({ kind: "agent", label: "payments-agent", to: "/agents?agent=agent-1" }),
    ]);
  });

  it("does not query served lists for an empty query", async () => {
    const api = client();
    const response = await searchInventory("  ", api);

    expect(response.results).toEqual([]);
    expect(response.unavailableSources).toEqual([]);
    expect(api.certificatePage).not.toHaveBeenCalled();
    expect(api.issuers).not.toHaveBeenCalled();
    expect(api.identityPage).not.toHaveBeenCalled();
    expect(api.secretPage).not.toHaveBeenCalled();
    expect(api.agentPage).not.toHaveBeenCalled();
  });

  it("keeps healthy sources searchable when one served list fails", async () => {
    const response = await searchInventory(
      "payments",
      client({
        certificatePage: vi.fn().mockRejectedValue(new Error("certificates offline")),
      }),
    );

    expect(response.unavailableSources).toEqual(["certificates"]);
    expect(response.results.map((result) => result.kind)).toEqual(["issuer", "identity", "secret", "agent"]);
  });

  // Forty certificates and a list of twenty-five meant that a search found some of them.
  it("asks the server for the match instead of filtering one page, and says where the rest is", async () => {
    const api = client({ certificatePage: vi.fn().mockResolvedValue({ items: [certificate], next_cursor: "more" }) });
    const response = await searchInventory(" payments & co ", api);
    for (const list of [api.certificatePage, api.identityPage, api.secretPage, api.agentPage]) {
      expect(list).toHaveBeenCalledExactlyOnceWith({ limit: 5, query: "payments & co" });
    }
    expect(response.more).toEqual([{ source: "certificates", to: "/certificates?q=payments%20%26%20co" }]);
  });

  it("does not report a service that is switched off as an outage", async () => {
    const response = await searchInventory(
      "payments",
      client({
        secretPage: vi.fn().mockRejectedValue(new ApiError(404, '{"detail":"secrets surface is not enabled"}')),
        agentPage: vi.fn().mockRejectedValue(new ApiError(503, "{}")),
      }),
    );
    expect(response.unavailableSources).toEqual(["agents"]);
  });
});
