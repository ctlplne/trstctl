import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { CommandPalette } from "@/components/CommandPalette";

// CommandPalette filters its commands by the caller's permissions, and this test
// exercises a permission-gated quick action. It used to pass no user at all and
// relied on hasPermission failing open; auth_and_dashboards.test.tsx asserts the
// opposite direction (an unpermitted operator must NOT see this action), so the
// gating is deliberate and the operator here is stated explicitly.
const fullyPermittedOperator = {
  subject: "test-operator",
  tenant_id: "t1",
  email: "operator@example.test",
  roles: ["admin"],
  permissions: ["*"],
};

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    agentPage: vi.fn(),
    certificatePage: vi.fn(),
    discoverySources: vi.fn(),
    identityPage: vi.fn(),
    issuers: vi.fn(),
    secretPage: vi.fn(),
    startDiscoveryRun: vi.fn(),
  },
}));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

function Destination() {
  const location = useLocation();
  return <output aria-label="current destination">{location.pathname + location.search}</output>;
}

function renderPalette(onClose = vi.fn(), operator = fullyPermittedOperator) {
  return render(
    <MemoryRouter initialEntries={["/"]}>
      <Destination />
      <Routes>
        <Route path="/" element={<CommandPalette open onClose={onClose} user={operator} />} />
        {["/certificates", "/admin/access", "/posture"].map((path) => (
          <Route path={path} element={<div />} key={path} />
        ))}
        <Route path="/protocols" element={<h1>Enrollment protocols destination</h1>} />
        <Route path="/discovery" element={<h1>Discovery destination</h1>} />
        <Route path="/request" element={<h1>Request destination</h1>} />
      </Routes>
    </MemoryRouter>,
  );
}

describe("C10-8 command palette search and actions", () => {
  it.each([
    ["import", "/certificates?import=new"],
    ["CBOM", "/posture?task=cbom"],
    ["PAM", "/admin/privileged-access?task=pam"],
    ["privileged access", "/admin/privileged-access?task=pam"],
    ["checkout", "/admin/privileged-access?task=checkout"],
    ["check out", "/admin/privileged-access?task=checkout"],
    ["break-glass", "/admin/privileged-access?task=break-glass"],
    ["break glass", "/admin/privileged-access?task=break-glass"],
    ["issue a certificate", "/request"],
  ])("navigates from %s to the intended task without executing it", async (query, url) => {
    const user = userEvent.setup();
    const close = vi.fn();
    renderPalette(close);
    await user.type(screen.getByRole("searchbox"), query + "{Enter}");
    expect(await screen.findByLabelText("current destination")).toHaveTextContent(url);
    expect(close).toHaveBeenCalledOnce();
    expect(apiMock.startDiscoveryRun).not.toHaveBeenCalled();
  });

  it("withholds restricted destinations even on an exact keyword match", async () => {
    const user = userEvent.setup();
    renderPalette(vi.fn(), { ...fullyPermittedOperator, permissions: ["audit:read"] });
    const input = screen.getByRole("searchbox");
    for (const query of ["PAM", "CBOM", "import", "checkout", "break glass", "issue a certificate"]) {
      await user.clear(input);
      await user.type(input, query);
      expect(
        screen.queryByRole("button", {
          name: /privileged access|cryptographic inventory|import certificates|account checkout|break-glass accounts|issue credential/i,
        }),
      ).not.toBeInTheDocument();
    }
  });
  beforeEach(() => {
    vi.restoreAllMocks();
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.certificatePage.mockResolvedValue({
      items: [{ id: "cert-1", tenant_id: "t1", subject: "payments-api", fingerprint: "SHA256:pay", status: "active" }],
    });
    apiMock.issuers.mockResolvedValue([{ id: "iss-1", tenant_id: "t1", name: "Payments CA", kind: "x509_ca", internal: true }]);
    apiMock.identityPage.mockResolvedValue({
      items: [{ id: "id-1", tenant_id: "t1", name: "payments-worker", kind: "workload_identity", status: "issued" }],
      next_cursor: "more",
    });
    apiMock.secretPage.mockResolvedValue({ items: [] });
    apiMock.agentPage.mockResolvedValue({ agents: [] });
    apiMock.discoverySources.mockResolvedValue({ items: [{ id: "source-1", tenant_id: "t1", name: "edge network", kind: "network" }] });
    apiMock.startDiscoveryRun.mockResolvedValue({ id: "run-1", tenant_id: "t1", source_id: "source-1", status: "queued" });
  });

  it("opens enrollment protocols when the operator searches for ACME", async () => {
    const user = userEvent.setup();
    renderPalette();
    await user.type(screen.getByRole("searchbox"), "ACME");
    await user.click(await screen.findByRole("button", { name: /How machines request credentials/ }));
    expect(await screen.findByRole("heading", { name: "Enrollment protocols destination" })).toBeInTheDocument();
  });

  it("keeps protocol search results scoped to the operator", async () => {
    const user = userEvent.setup();
    renderPalette(vi.fn(), { ...fullyPermittedOperator, roles: [], permissions: ["audit:read"] });
    await user.type(screen.getByRole("searchbox"), "ACME");
    expect(screen.queryByRole("button", { name: /How machines request credentials/ })).not.toBeInTheDocument();
  });

  it("searches only the inventory a temporary access reader is allowed to read", async () => {
    const user = userEvent.setup();
    apiMock.secretPage.mockResolvedValue({ items: [{ name: "payments-db", version: 2 }] });
    renderPalette(vi.fn(), { ...fullyPermittedOperator, roles: [], permissions: ["secrets:read"] });
    await user.type(screen.getByRole("searchbox"), "payments");
    expect(await screen.findByRole("button", { name: /payments-db.*Secret metadata/i })).toBeInTheDocument();
    expect(apiMock.certificatePage).not.toHaveBeenCalled();
    expect(apiMock.issuers).not.toHaveBeenCalled();
    expect(apiMock.identityPage).not.toHaveBeenCalled();
    expect(apiMock.agentPage).not.toHaveBeenCalled();
  });

  it("keeps real outages visible alongside allowed results for a restricted reader", async () => {
    const user = userEvent.setup();
    apiMock.issuers.mockRejectedValue(new Error("issuers offline"));
    renderPalette(vi.fn(), { ...fullyPermittedOperator, roles: [], permissions: ["issuers:read", "identities:read"] });
    await user.type(screen.getByRole("searchbox"), "payments");
    expect(await screen.findByText("Not searched, because their lists did not answer: Issuers. Try again in a moment.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /payments-worker.*Identity/i })).toBeInTheDocument();
    expect(apiMock.certificatePage).not.toHaveBeenCalled();
    expect(apiMock.secretPage).not.toHaveBeenCalled();
    expect(apiMock.agentPage).not.toHaveBeenCalled();
  });

  it("debounces served record search and invokes a served quick action", async () => {
    const user = userEvent.setup();
    renderPalette();

    const palette = screen.getByRole("dialog", { name: "What do you need?" });
    const search = within(palette).getByRole("searchbox", { name: "Search or start a task" });

    await user.type(search, "payments");
    expect(apiMock.certificatePage).not.toHaveBeenCalled();

    await waitFor(() => expect(apiMock.certificatePage).toHaveBeenCalledWith({ limit: 5, query: "payments" }));
    expect(apiMock.issuers).toHaveBeenCalledTimes(1);
    expect(apiMock.identityPage).toHaveBeenCalledTimes(1);
    expect(within(palette).getByRole("button", { name: /payments-api.*Certificate/i })).toBeInTheDocument();
    expect(within(palette).getByRole("button", { name: /Payments CA.*Issuer/i })).toBeInTheDocument();
    expect(within(palette).getByRole("button", { name: /payments-worker.*Identity/i })).toBeInTheDocument();
    expect(within(palette).getByRole("button", { name: /More matches in Identities/ })).toBeInTheDocument();
    expect(within(palette).queryByRole("button", { name: /More matches in Certificates/ })).not.toBeInTheDocument();

    await user.clear(search);
    await user.type(search, "run");
    await user.click(within(palette).getByRole("button", { name: /Run discovery scan/i }));

    await waitFor(() => expect(apiMock.discoverySources).toHaveBeenCalledWith({ limit: 1 }));
    expect(apiMock.startDiscoveryRun).toHaveBeenCalledWith({ source_id: "source-1", dry_run: false });
    expect(await screen.findByRole("heading", { name: "Discovery destination" })).toBeInTheDocument();
  });
});
