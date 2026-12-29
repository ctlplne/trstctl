import { beforeEach, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AppQueryProvider } from "@/lib/query";
import { IntlProvider } from "@/i18n/I18nProvider";
import { OwnAddressPrompt } from "@/components/OwnAddressPrompt";

// A person who must act is told by name, so an administrator without a mail
// address is asked for one where the notices matter: the setup and the emergency
// access page.

const { apiMock } = vi.hoisted(() => ({ apiMock: { members: vi.fn(), updateOwnProfile: vi.fn() } }));
vi.mock("@/auth/AuthProvider", async (orig) => ({
  ...(await orig<typeof import("@/auth/AuthProvider")>()),
  useAuth: () => ({ user: { tenant_id: "t1", subject: "mira.admin", permissions: ["*"] }, preview: false }),
}));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

function mount(context: "setup" | "emergency") {
  return render(
    <AppQueryProvider>
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <OwnAddressPrompt context={context} />
      </IntlProvider>
    </AppQueryProvider>,
  );
}

beforeEach(() => {
  apiMock.members.mockReset();
  apiMock.updateOwnProfile.mockReset();
});

it("asks an administrator without an address for one and keeps the display name", async () => {
  apiMock.members.mockResolvedValue({
    items: [
      { subject: "devon.ops", roles: ["operator"] },
      { subject: "mira.admin", display_name: "Mira", roles: ["admin"] },
    ],
  });
  apiMock.updateOwnProfile.mockResolvedValue({ subject: "mira.admin", display_name: "Mira", email: "mira@example.test" });
  const user = userEvent.setup();
  mount("emergency");
  expect(await screen.findByText("You have no mail address on record")).toBeInTheDocument();
  expect(screen.getByText(/each approver gets a notice by name/)).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Save address" }));
  expect(apiMock.updateOwnProfile).not.toHaveBeenCalled();
  await user.type(screen.getByLabelText("Mail address"), "mira@example.test");
  await user.click(screen.getByRole("button", { name: "Save address" }));
  await waitFor(() => expect(apiMock.updateOwnProfile).toHaveBeenCalledTimes(1));
  expect(apiMock.updateOwnProfile.mock.calls[0][0]).toEqual({ display_name: "Mira", email: "mira@example.test" });
  expect(await screen.findByText(/Your address is saved/)).toBeInTheDocument();
});

it("says nothing when an address is on record, and words the setup case for setup", async () => {
  apiMock.members.mockResolvedValue({ items: [{ subject: "mira.admin", email: "mira@example.test", roles: ["admin"] }] });
  const { container, unmount } = mount("setup");
  await waitFor(() => expect(apiMock.members).toHaveBeenCalled());
  expect(container).toBeEmptyDOMElement();
  unmount();
  apiMock.members.mockResolvedValue({ items: [{ subject: "mira.admin", roles: ["admin"] }] });
  mount("setup");
  expect(await screen.findByText(/Approval requests and emergency access alerts go to the people who must act/)).toBeInTheDocument();
});
