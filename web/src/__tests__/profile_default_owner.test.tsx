import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AppQueryProvider } from "@/lib/query";
import { IntlProvider } from "@/i18n/I18nProvider";
import { Profiles } from "@/pages/Profiles";

const team = {
  id: "7c0a2f4e-5b1d-4c53-9a37-2f6d1e8b4a10",
  tenant_id: "tenant-a",
  kind: "team",
  name: "Network Devices",
  email: "",
  created_at: "2026-12-01T00:00:00Z",
};

const { apiMock } = vi.hoisted(() => ({ apiMock: { profiles: vi.fn(), owners: vi.fn(), createProfile: vi.fn() } }));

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

describe("a rule's owner team", () => {
  beforeEach(() => {
    apiMock.owners.mockReset().mockResolvedValue([team]);
    apiMock.createProfile.mockReset().mockResolvedValue({ name: "devices", version: 1, active: true, spec: {} });
    apiMock.profiles
      .mockReset()
      .mockResolvedValue([{ name: "devices", version: 1, active: true, created_by: "alice", spec: { default_owner_id: team.id, allowed_protocols: ["est"] } }]);
  });

  it("shows the team that the active rule names", async () => {
    renderPage();
    const grid = await screen.findByRole("table", { name: "Certificate rule versions" });
    expect(await within(grid).findByText("Network Devices")).toBeInTheDocument();
  });

  it("offers the teams of the tenant when a rule is created, and sends the choice", async () => {
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: /create rule/i }));
    const select = await screen.findByLabelText("Team that answers for these certificates");
    await within(select).findByRole("option", { name: "Network Devices" });
    await user.selectOptions(select, team.id);
    await user.type(screen.getByLabelText(/rule name/i), "fleet");
    await user.click(screen.getByRole("button", { name: /^(create|save|submit)/i }));
    expect(apiMock.createProfile).toHaveBeenCalledWith(
      expect.objectContaining({ name: "fleet", spec: expect.objectContaining({ default_owner_id: team.id }) }),
    );
  });
});
