import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AuditArchivePanel } from "@/pages/audit/AuditArchivePanel";
import { ApiError } from "@/lib/api";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    auditArchives: vi.fn(),
    downloadAuditArchive: vi.fn(),
  },
}));

vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

// jsdom has no download manager. Capture the actual links handed to it
// while retaining the byte and key checks on the corresponding blobs.
function observeDownloads() {
  const links: { name: string; url: string }[] = [];
  const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    links.push({ name: this.download, url: this.href });
  });
  return { links, click };
}

function renderPanel() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <AuditArchivePanel />
    </QueryClientProvider>,
  );
}

const segment = {
  id: "audit-archive-" + "a".repeat(64),
  first_record: 1,
  last_record: 42,
  boundary_sequence: 9,
  chain_head: "f".repeat(64),
  archived_at: "2026-10-31T12:00:00Z",
};

describe("A234 archived audit segments panel", () => {
  beforeEach(() => {
    for (const mock of Object.values(apiMock)) mock.mockReset();
  });

  it("lists the tenant's segments without a locator and downloads the exact signed bytes", async () => {
    apiMock.auditArchives.mockResolvedValue({ items: [segment] });
    apiMock.downloadAuditArchive.mockResolvedValue({
      segment_id: segment.id,
      format: "jws",
      bundle: "header.payload.signature",
      sha256: "0".repeat(64),
      first_record: 1,
      last_record: 42,
      prev_hash: "",
      chain_head: segment.chain_head,
    });
    const created: Blob[] = [];
    const createObjectURL = vi.fn((blob: Blob) => {
      created.push(blob);
      return "blob:segment";
    });
    const revokeObjectURL = vi.fn();
    vi.stubGlobal("URL", { ...URL, createObjectURL, revokeObjectURL });
    const { links, click } = observeDownloads();
    try {
      const user = userEvent.setup();
      renderPanel();
      expect(await screen.findByText("1–42")).toBeInTheDocument();
      expect(screen.getByText(/trstctl-cli audit verify --artifact/)).toHaveTextContent("--format retention-jws");
      await user.click(screen.getByRole("button", { name: "Download" }));
      await waitFor(() => expect(apiMock.downloadAuditArchive).toHaveBeenCalledWith(segment.id));
      await waitFor(() => expect(created).toHaveLength(1));
      const saved = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onerror = reject;
        reader.onload = () => resolve(String(reader.result));
        reader.readAsText(created[0]);
      });
      expect(saved).toBe("header.payload.signature");
      expect(created[0].type).toBe("application/jose");
      expect(links).toEqual([{ name: "audit-segment-1-42.jws", url: "blob:segment" }]);
      expect(revokeObjectURL).toHaveBeenCalledWith("blob:segment");
      expect(click).toHaveBeenCalledBefore(revokeObjectURL);
    } finally {
      click.mockRestore();
      vi.unstubAllGlobals();
    }
  });

  it("explains that live exports are separate when the deployment does not serve archives", async () => {
    apiMock.auditArchives.mockRejectedValue(new ApiError(404, JSON.stringify({ detail: "audit archive download is not served by this deployment" })));
    renderPanel();
    expect(await screen.findByText(/Live evidence exports work independently/)).toBeInTheDocument();
    expect(screen.queryByText("No segments have been archived for this tenant.")).not.toBeInTheDocument();
  });

  it("explains a refused list instead of showing an empty archive", async () => {
    apiMock.auditArchives.mockRejectedValue(new Error("forbidden: audit:archive.read required"));
    renderPanel();
    expect(await screen.findByText("Archived segments are unavailable")).toBeInTheDocument();
    expect(screen.queryByText("No segments have been archived for this tenant.")).toBeNull();
  });

  // A234-L1: a segment an earlier audit key signed is saved with that key.
  it("saves the earlier key beside a segment signed before the audit key rotated", async () => {
    apiMock.auditArchives.mockResolvedValue({ items: [segment] });
    const signerJWKS = { keys: [{ kty: "RSA", kid: "audit-export", n: "AQAB", e: "AQAB" }] };
    apiMock.downloadAuditArchive.mockResolvedValue({
      segment_id: segment.id,
      format: "jws",
      bundle: "header.payload.signature",
      sha256: "0".repeat(64),
      first_record: 1,
      last_record: 42,
      prev_hash: "",
      chain_head: segment.chain_head,
      signer_jwks: signerJWKS,
    });
    const created: Blob[] = [];
    const revokeObjectURL = vi.fn();
    vi.stubGlobal("URL", { ...URL, createObjectURL: vi.fn((blob: Blob) => `blob:segment-${created.push(blob)}`), revokeObjectURL });
    const { links, click } = observeDownloads();
    try {
      const user = userEvent.setup();
      renderPanel();
      await user.click(await screen.findByRole("button", { name: "Download" }));
      expect(await screen.findByRole("status")).toHaveTextContent("An earlier audit key signed this segment");
      await waitFor(() => expect(created).toHaveLength(2));
      const savedKey = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onerror = reject;
        reader.onload = () => resolve(String(reader.result));
        reader.readAsText(created[1]);
      });
      expect(JSON.parse(savedKey)).toEqual(signerJWKS);
      expect(created.map((blob) => blob.type)).toEqual(["application/jose", "application/json"]);
      expect(links).toEqual([
        { name: "audit-segment-1-42.jws", url: "blob:segment-1" },
        { name: "audit-segment-1-42.signer-jwks.json", url: "blob:segment-2" },
      ]);
      expect(revokeObjectURL.mock.calls).toEqual([["blob:segment-1"], ["blob:segment-2"]]);
      for (const i of [0, 1]) expect(click.mock.invocationCallOrder[i]).toBeLessThan(revokeObjectURL.mock.invocationCallOrder[i]);
    } finally {
      click.mockRestore();
      vi.unstubAllGlobals();
    }
  });
});
