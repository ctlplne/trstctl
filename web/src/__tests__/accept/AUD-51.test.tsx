import { asServed } from "@/test/asServed";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AuthProvider } from "@/auth/AuthProvider";
import { AppRoutes } from "@/App";

const { apiMock } = vi.hoisted(() => ({
  apiMock: { me: vi.fn(), authMethods: vi.fn().mockResolvedValue({ oidc: true, saml: false, ldap: false }), auditWindow: vi.fn(), exportAudit: vi.fn() },
}));

vi.mock("@/lib/bootstrapApi", async (orig) => {
  const actual = await orig<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: apiMock };
});

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: apiMock };
});

const envelope = {
  schema_version: 1,
  format: "jws" as const,
  bundle: "header.signed-payload.signature",
  chain_head: "sha256:aud-51-chain-head",
  anchor: {
    kind: "rfc3161" as const,
    chain_head: "sha256:aud-51-chain-head",
    anchored_at: "2026-08-12T11:30:00Z",
    token: {
      info: {
        version: 1,
        policy: "1.3.6.1.4.1.59551.2.1",
        hash_algorithm: "SHA-256",
        hashed_message: "aW1wcmludA==",
        serial_number: 51,
        gen_time: "2026-08-12T11:30:00Z",
      },
      signature: "c2lnbmF0dXJl",
      tsa_cert: "dHNhLWNlcnQ=",
      der: "cmZjMzE2MS10b2tlbg==",
    },
  },
};

function renderAudit() {
  return render(
    <ThemeProvider>
      <AuthProvider>
        <MemoryRouter initialEntries={["/audit"]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    </ThemeProvider>,
  );
}

describe("AUD-51 self-contained audit downloads", () => {
  beforeEach(() => {
    apiMock.me.mockReset().mockResolvedValue({ subject: "auditor", tenant_id: "t1", email: "auditor@example.test" });
    apiMock.auditWindow.mockReset().mockResolvedValue({ events: [] });
    apiMock.exportAudit.mockReset().mockResolvedValue(asServed(envelope));
  });

  it("shows the external timestamp and saves the complete canonical envelope", async () => {
    const user = userEvent.setup();
    renderAudit();
    await user.click(await screen.findByText("Signatures and evidence export", { exact: true }));
    await user.click(await screen.findByRole("button", { name: /Export evidence/i }));

    expect(await screen.findByText("Complete RFC 3161 token saved")).toBeInTheDocument();
    expect(screen.getByText("rfc3161")).toBeInTheDocument();
    expect(screen.getByText("2026-08-12T11:30:00Z")).toBeInTheDocument();
    expect(screen.getByText("sha256:aud-51-chain-head")).toBeInTheDocument();
    expect(screen.getByText(/Ready for offline verification/i)).toBeInTheDocument();

    const link = screen.getByRole("link", { name: "Download signed bundle" });
    expect(link).toHaveAttribute("download", "audit-evidence.jws.json");
    const href = link.getAttribute("href") ?? "";
    expect(href).toMatch(/^data:application\/json/);
    const saved = JSON.parse(decodeURIComponent(href.slice(href.indexOf(",") + 1)));
    expect(saved).toEqual(envelope);
    expect(saved.anchor.token.der).toBe("cmZjMzE2MS10b2tlbg==");
    expect(screen.getByText(/trstctl-cli audit verify --artifact/)).toHaveTextContent("--tsa-root tsa-root.pem --require-anchor");
  });

  it("puts the download ahead of a long compact signature, with no fictitious timestamp or actor", async () => {
    const user = userEvent.setup();
    const unanchored = {
      ...envelope,
      bundle: "header." + "A".repeat(56000) + ".signature",
      anchor: { kind: "", chain_head: envelope.chain_head, anchored_at: "0001-01-01T00:00:00Z", detail: "No authority configured — local signing only." },
    };
    apiMock.exportAudit.mockResolvedValue(asServed(unanchored));
    apiMock.auditWindow.mockResolvedValue({ events: [{ sequence: 74, type: "ca.crl.published", tenant_id: "t1", time: "2026-12-17T00:00:00Z" }] });
    renderAudit();
    await user.click(await screen.findByText("Signatures and evidence export"));
    await user.click(await screen.findByRole("button", { name: "Export evidence" }));
    const link = await screen.findByRole("link", { name: "Download signed bundle" });
    expect(link).toHaveFocus();
    const disclosure = screen.getByText("Inspect signed text").closest("details")!;
    expect(disclosure).not.toHaveAttribute("open");
    expect(disclosure).toHaveTextContent(unanchored.bundle);
    expect(link.compareDocumentPosition(disclosure) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.queryByText(/0001-01-01/)).not.toBeInTheDocument();
    expect(screen.getByText("No external timestamp")).toBeInTheDocument();
    expect(screen.getByText("No actor recorded")).toBeInTheDocument();
    expect(screen.getByText(unanchored.anchor.detail)).toBeInTheDocument();
    expect(screen.getByText(/trstctl-cli audit verify --artifact/)).not.toHaveTextContent("--tsa-root");
    const href = link.getAttribute("href")!;
    const contents = decodeURIComponent(href.slice(href.indexOf(",") + 1));
    expect(JSON.parse(contents)).toEqual(unanchored);
    expect(screen.getByText(String(new TextEncoder().encode(contents).length))).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Export format"), "ndjson");
    expect(screen.queryByRole("link", { name: "Download signed bundle" })).not.toBeInTheDocument();
  });

  it.each([
    ["a different chain", { ...envelope.anchor, chain_head: "different-head" }],
    ["a conflicting submillisecond time", { ...envelope.anchor, anchored_at: "2026-08-12T11:30:00.000001Z" }],
  ])("does not present a timestamp for %s as proof for this bundle", async (_, anchor) => {
    const user = userEvent.setup();
    apiMock.exportAudit.mockResolvedValue(asServed({ ...envelope, anchor }));
    renderAudit();
    await user.click(await screen.findByText("Signatures and evidence export"));
    await user.click(await screen.findByRole("button", { name: "Export evidence" }));
    await screen.findByRole("link", { name: "Download signed bundle" });
    expect(screen.queryByText(envelope.anchor.anchored_at)).not.toBeInTheDocument();
    expect(screen.getByText("Check timestamp evidence")).toBeInTheDocument();
    expect(screen.getByText(/trstctl-cli audit verify --artifact/)).toHaveTextContent("--require-anchor");
  });
});
