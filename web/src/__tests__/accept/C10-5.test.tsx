import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AuthProvider } from "@/auth/AuthProvider";
import { AppRoutes } from "@/App";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    me: vi.fn(),
    authMethods: vi.fn().mockResolvedValue({ oidc: true, saml: false, ldap: false }),
    certificateHealth: vi.fn(),
    rotationRuns: vi.fn(),
  },
}));

vi.mock("@/lib/bootstrapApi", async (orig) => {
  const actual = await orig<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: { ...actual.bootstrapApi, ...apiMock } };
});

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

function renderDashboard(mode: "dark" | "light") {
  document.documentElement.classList.toggle("dark", mode === "dark");
  return render(
    <ThemeProvider>
      <AuthProvider>
        <MemoryRouter initialEntries={["/"]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    </ThemeProvider>,
  );
}

describe("C10-5 dashboard trend charts", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    document.documentElement.classList.remove("dark");
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "operator", tenant_id: "t1", email: "ops@example.test" });
    apiMock.certificateHealth.mockResolvedValue({
      summary: { active: 3, expected_ephemeral: 0, expired: 0, unknown_expiry_count: 0, expiring_7d: 0, expiring_30d: 0, expiring_90d: 2 },
      expiring: [],
      key_algorithms: [
        { name: "ECDSA-P256", count: 2 },
        { name: "RSA-2048", count: 1 },
      ],
      recorded_by_day: [
        { day: "2026-06-01", count: 1 },
        { day: "2026-06-08", count: 2 },
      ],
      expiring_by_day: [
        { day: "2026-07-08", count: 1 },
        { day: "2026-08-20", count: 1 },
      ],
      renewal: { automatic: 0, manual: 3, manual_expiring_47d: 0, needs_action: 0 },
    });
    apiMock.rotationRuns.mockResolvedValue({
      items: [
        {
          id: "run-1",
          tenant_id: "t1",
          identity_id: "id-1",
          status: "succeeded",
          trigger: "scheduler",
          created_at: "2026-06-08T00:00:00Z",
          updated_at: "2026-06-08T00:02:00Z",
        },
        {
          id: "run-2",
          tenant_id: "t1",
          identity_id: "id-2",
          status: "failed",
          trigger: "expiry-window",
          created_at: "2026-06-09T00:00:00Z",
          updated_at: "2026-06-09T00:02:00Z",
        },
      ],
    });
  });

  it.each(["light", "dark"] as const)("renders served dashboard trend charts in %s mode", async (mode) => {
    renderDashboard(mode);

    const dash = await screen.findByRole("region", { name: "Home" });
    expect(await within(dash).findByRole("img", { name: "Certificate issuance rate by day" })).toBeInTheDocument();
    expect(await within(dash).findByRole("img", { name: "Renewal job success and failure trend" })).toBeInTheDocument();
    expect(await within(dash).findByRole("img", { name: "Certificate expirations over the next 90 days" })).toBeInTheDocument();
    expect(within(dash).getAllByText("Jun 8").length).toBeGreaterThan(0);
    expect(within(dash).getByText("succeeded")).toBeInTheDocument();
    expect(within(dash).getByText("failed")).toBeInTheDocument();
    await waitFor(() => expect(apiMock.rotationRuns).toHaveBeenCalledWith({ limit: 100 }));
  });
});
