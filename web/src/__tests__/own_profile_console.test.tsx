import { beforeEach, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AppQueryProvider } from "@/lib/query";
import { IntlProvider } from "@/i18n/I18nProvider";
import { AdminAccess } from "@/pages/AdminAccess";

// The only administrator sets their own mail address from the row that shows
// them. The change leaves the roles alone, and a lost answer is retried with
// the same key.

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    accessRoles: vi.fn(),
    oidcMappingStatus: vi.fn(),
    members: vi.fn(),
    apiTokens: vi.fn(),
    pamSessions: vi.fn(),
    updateOwnProfile: vi.fn(),
  },
}));
vi.mock("@/auth/AuthProvider", () => ({
  useAuth: () => ({ user: { subject: "alice", tenant_id: "tenant-a", permissions: ["*"] } }),
}));
vi.mock("@/lib/bootstrapApi", async (original) => {
  const actual = await original<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: { ...actual.bootstrapApi, ...apiMock } };
});
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

const alice = {
  tenant_id: "tenant-a",
  subject: "alice",
  display_name: "Alice",
  roles: ["admin"],
  source: "local",
  status: "active",
  created_at: "2026-12-21T10:00:00Z",
  updated_at: "2026-12-21T10:00:00Z",
};

beforeEach(() => {
  for (const mock of Object.values(apiMock)) mock.mockReset();
  apiMock.accessRoles.mockResolvedValue({ items: [{ name: "admin", permissions: ["*"] }] });
  apiMock.members.mockResolvedValue({ items: [alice] });
  apiMock.oidcMappingStatus.mockResolvedValue({ configured: false, mappings: [] });
  apiMock.apiTokens.mockResolvedValue({ items: [] });
  apiMock.pamSessions.mockResolvedValue({ items: [] });
});

function mount() {
  return render(
    <AppQueryProvider>
      <ThemeProvider>
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <MemoryRouter>
            <AdminAccess />
          </MemoryRouter>
        </IntlProvider>
      </ThemeProvider>
    </AppQueryProvider>,
  );
}

async function openDialog(user: ReturnType<typeof userEvent.setup>) {
  await screen.findByRole("heading", { level: 1, name: "People and roles" });
  await user.click(await screen.findByRole("button", { name: "Edit my details" }));
  return screen.getByRole("dialog", { name: "Your contact details" });
}

it("lets the signed-in person set their own address without touching roles", async () => {
  const user = userEvent.setup();
  apiMock.updateOwnProfile.mockResolvedValue({ ...alice, email: "alice@example.com" });
  mount();
  const dialog = await openDialog(user);
  await user.type(within(dialog).getByLabelText(/Mail address/), "alice@example.com");
  await user.click(within(dialog).getByRole("button", { name: "Save my details" }));
  await waitFor(() => expect(apiMock.updateOwnProfile).toHaveBeenCalledTimes(1));
  expect(apiMock.updateOwnProfile.mock.calls[0][0]).toEqual({ display_name: "Alice", email: "alice@example.com" });
  expect(await screen.findByText("Your details are saved.")).toBeInTheDocument();
  expect(screen.getByText("alice@example.com")).toBeInTheDocument();
});

it("refuses an address the invitation form would refuse, before sending it", async () => {
  const user = userEvent.setup();
  mount();
  const dialog = await openDialog(user);
  const field = within(dialog).getByLabelText(/Mail address/);
  // The browser's own check would stop a bare word; the rule is also ours.
  field.closest("form")?.setAttribute("novalidate", "");
  await user.type(field, "alice");
  await user.click(within(dialog).getByRole("button", { name: "Save my details" }));
  expect(await within(dialog).findByRole("alert")).toBeVisible();
  expect(apiMock.updateOwnProfile).not.toHaveBeenCalled();
});

it("sends the same key when the answer was lost and the person saves again", async () => {
  const user = userEvent.setup();
  apiMock.updateOwnProfile.mockRejectedValueOnce(new TypeError("Failed to fetch")).mockResolvedValueOnce({ ...alice, email: "alice@example.com" });
  mount();
  const dialog = await openDialog(user);
  await user.type(within(dialog).getByLabelText(/Mail address/), "alice@example.com");
  await user.click(within(dialog).getByRole("button", { name: "Save my details" }));
  await within(dialog).findByRole("alert");
  await user.click(within(dialog).getByRole("button", { name: "Save my details" }));
  await waitFor(() => expect(apiMock.updateOwnProfile).toHaveBeenCalledTimes(2));
  expect(apiMock.updateOwnProfile.mock.calls[1][1]).toBe(apiMock.updateOwnProfile.mock.calls[0][1]);
});
