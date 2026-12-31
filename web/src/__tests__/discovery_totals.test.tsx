import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, renderHook, waitFor } from "@testing-library/react";
import { QueryClientProvider, type QueryClient } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { ApiError, type DiscoveryFindingListOptions } from "@/lib/api";
import { createAppQueryClient } from "@/lib/query";
import { useDiscoveryFindings } from "@/pages/discovery/useDiscoveryFindings";

const { discoveryFindings } = vi.hoisted(() => ({ discoveryFindings: vi.fn() }));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api: { discoveryFindings } }));

const clients: QueryClient[] = [];
const scope = ["tenant-a", "operator-a"];
const totals = { findings: 0, unmanaged: 0, high_risk: 0, kinds: 0, drift: 0 };

function mount(runId = "", fingerprint = "") {
  const client = createAppQueryClient();
  clients.push(client);
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>;
  const hook = renderHook(({ actor }) => useDiscoveryFindings(actor, runId, fingerprint), { wrapper, initialProps: { actor: scope } });
  return { client, ...hook };
}

function query(client: QueryClient, name: string) {
  return client.getQueryCache().find({ queryKey: [name, ...scope], exact: false });
}

describe("discovery optional totals", () => {
  beforeEach(() => {
    discoveryFindings.mockReset().mockResolvedValue({ items: [] });
  });
  afterEach(() => {
    for (const client of clients.splice(0)) client.clear();
    vi.restoreAllMocks();
  });

  it("treats an allowed response without totals as successful absence", async () => {
    const { client, result } = mount("run-one", "fingerprint-one");
    await waitFor(() => expect(query(client, "discovery-finding-totals")?.state.fetchStatus).toBe("idle"));
    await waitFor(() => expect(query(client, "discovery-trust-store-roots")?.state.fetchStatus).toBe("idle"));
    expect(query(client, "discovery-finding-totals")?.state.status).toBe("success");
    expect(query(client, "discovery-trust-store-roots")?.state.status).toBe("success");
    expect(query(client, "discovery-finding-totals")?.state.error).toBeNull();
    expect(query(client, "discovery-trust-store-roots")?.state.error).toBeNull();
    expect(result.current.totals).toBeUndefined();
    expect(result.current.trustStoreRoots).toBeUndefined();
    expect(discoveryFindings).toHaveBeenCalledWith({ limit: 1, totals: true, runId: "run-one", fingerprint: "fingerprint-one" });
    expect(discoveryFindings).toHaveBeenCalledWith({ limit: 1, totals: true, kind: "trust-store" });
  });

  it("keeps explicit zero totals and zero trust-store roots", async () => {
    discoveryFindings.mockResolvedValue({ items: [], totals });
    const { result } = mount();
    await waitFor(() => expect(result.current.totals).toEqual(totals));
    await waitFor(() => expect(result.current.trustStoreRoots).toBe(0));
  });

  it("keeps the finding filters and the separate trust-store count", async () => {
    const estate = { ...totals, findings: 23, unmanaged: 17, high_risk: 2 };
    discoveryFindings.mockImplementation(async (options: DiscoveryFindingListOptions) => ({
      items: [],
      ...(options.totals ? { totals: options.kind === "trust-store" ? { ...totals, findings: 7 } : estate } : {}),
    }));
    const { result } = mount();
    await waitFor(() => expect(result.current.totals).toEqual(estate));
    await waitFor(() => expect(result.current.trustStoreRoots).toBe(7));
    expect(discoveryFindings).toHaveBeenCalledWith({ limit: 1, totals: true, state: "open", excludeKind: "trust-store" });
  });

  it("preserves denied reads as errors and hides previously cached totals", async () => {
    discoveryFindings.mockResolvedValue({ items: [], totals });
    const { client, result } = mount();
    await waitFor(() => expect(result.current.trustStoreRoots).toBe(0));
    const denied = new ApiError(403, "forbidden");
    discoveryFindings.mockRejectedValue(denied);
    await act(async () => {
      await client.refetchQueries();
    });
    await waitFor(() => expect(result.current.error).toBe(denied));
    expect(query(client, "discovery-finding-totals")?.state.error).toBe(denied);
    expect(query(client, "discovery-trust-store-roots")?.state.error).toBe(denied);
    expect(result.current.totals).toBeUndefined();
    expect(result.current.trustStoreRoots).toBeUndefined();
  });

  it("keeps totals in their actor's cache when the actor changes", async () => {
    discoveryFindings.mockResolvedValue({ items: [], totals });
    const { client, result, rerender } = mount();
    await waitFor(() => expect(result.current.trustStoreRoots).toBe(0));
    discoveryFindings.mockResolvedValue({ items: [] });
    rerender({ actor: ["tenant-b", "operator-b"] });
    await waitFor(() =>
      expect(client.getQueryCache().find({ queryKey: ["discovery-trust-store-roots", "tenant-b", "operator-b"] })?.state.fetchStatus).toBe("idle"),
    );
    expect(result.current.totals).toBeUndefined();
    expect(result.current.trustStoreRoots).toBeUndefined();
    expect(query(client, "discovery-trust-store-roots")?.state.data).toBe(0);
  });
});
