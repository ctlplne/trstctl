import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AppQueryProvider } from "@/lib/query";
import { IntlProvider } from "@/i18n/I18nProvider";
import { Profiles } from "@/pages/Profiles";

const { apiMock } = vi.hoisted(() => ({ apiMock: { profiles: vi.fn(), owners: vi.fn(), singleOperator: vi.fn() } }));

vi.mock("@/auth/AuthProvider", () => ({
  useAuth: () => ({ user: { subject: "alice", tenant_id: "tenant-a", permissions: ["*"] } }),
}));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

function renderPage() {
  return render(
    <MemoryRouter>
      <IntlProvider initialLocale="en-US">
        <AppQueryProvider>
          <Profiles />
        </AppQueryProvider>
      </IntlProvider>
    </MemoryRouter>,
  );
}

describe("what decides a certificate's lifetime", () => {
  beforeEach(() => {
    apiMock.owners.mockReset().mockResolvedValue([]);
    apiMock.singleOperator.mockReset().mockResolvedValue({ enabled: true, available: true, configured: true });
    apiMock.profiles.mockReset().mockResolvedValue([
      {
        name: "servers-short",
        version: 1,
        active: true,
        created_by: "alice",
        issuing_ca: "Device Issuing CA",
        used_by: [{ kind: "deployment_default" }, { kind: "acme_external_account_key", name: "eab-short" }],
        spec: { default_validity: "168h", max_validity: "720h", allowed_protocols: ["acme", "est"], allowed_dns_suffixes: ["lab.test"] },
      },
    ]);
  });

  it("shows lifetimes, protocols, issuing CA, names and where the rule is used", async () => {
    renderPage();
    const grid = await screen.findByRole("table", { name: "Certificate rule versions" });
    const row = within(grid).getByText("servers-short").closest("tr") as HTMLElement;
    for (const text of ["168h", "720h", "acme, est", "Device Issuing CA", "lab.test", "Default rule of this deployment; ACME account key eab-short"]) {
      expect(within(row).getByText(text)).toBeInTheDocument();
    }
  });

  it("counts and links the identities issued under a rule", async () => {
    apiMock.profiles.mockResolvedValue([
      {
        name: "payroll-web",
        version: 1,
        active: true,
        created_by: "alice",
        identity_count: 3,
        used_by: [{ kind: "identity", id: "id-1", name: "payroll.test" }],
        spec: { max_validity: "24h", allowed_protocols: ["api"] },
      },
    ]);
    renderPage();
    const grid = await screen.findByRole("table", { name: "Certificate rule versions" });
    expect(within(grid).getByText("3 identities are issued and renewed under it")).toBeInTheDocument();
    expect(within(grid).getByRole("link", { name: "payroll.test" })).toHaveAttribute("href", "/identities?identity=id-1");
    expect(within(grid).getByText("and 2 more")).toBeInTheDocument();
    expect(within(grid).queryByText(/Nothing names it/)).not.toBeInTheDocument();
  });

  it("names a second operator only when one must review", async () => {
    renderPage();
    await screen.findByRole("table", { name: "Certificate rule versions" });
    expect(await screen.findByText(/you approve your own rule changes/i)).toBeInTheDocument();
    expect(screen.queryByText(/waits for a second operator/i)).not.toBeInTheDocument();
  });
});

describe("the lifetime a request without one gets", () => {
  it("is the maximum when the rule sets no default and its maximum is under 30 days", async () => {
    apiMock.owners.mockReset().mockResolvedValue([]);
    apiMock.singleOperator.mockReset().mockResolvedValue({ enabled: true, available: true, configured: true });
    apiMock.profiles.mockReset().mockResolvedValue([
      { name: "short-max", version: 1, active: true, created_by: "alice", spec: { max_validity: "168h", allowed_protocols: ["acme"] } },
      { name: "long-max", version: 1, active: true, created_by: "alice", spec: { max_validity: "2160h0m0s", allowed_protocols: ["acme"] } },
    ]);
    renderPage();
    const grid = await screen.findByRole("table", { name: "Certificate rule versions" });
    const short = within(grid).getByText("short-max").closest("tr") as HTMLElement;
    expect(within(short).getByText("168h, the maximum, because no default is set")).toBeInTheDocument();
    const long = within(grid).getByText("long-max").closest("tr") as HTMLElement;
    expect(within(long).getByText("30 days")).toBeInTheDocument();
  });
});
