import { beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AppQueryProvider } from "@/lib/query";
import { IntlProvider } from "@/i18n/I18nProvider";
import { Profiles } from "@/pages/Profiles";

const { apiMock } = vi.hoisted(() => ({ apiMock: { profiles: vi.fn(), owners: vi.fn(), createProfile: vi.fn() } }));

vi.mock("@/auth/AuthProvider", () => ({
  useAuth: () => ({ user: { subject: "alice", tenant_id: "tenant-a", permissions: ["*"] } }),
}));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

beforeEach(() => {
  apiMock.owners.mockReset().mockResolvedValue([]);
  apiMock.profiles.mockReset().mockResolvedValue([]);
  apiMock.createProfile.mockReset().mockResolvedValue({ name: "legacy", version: 1, active: true, spec: {} });
});

// A rule with an end is set up in the editor, which says what happens on that day.
it("takes an end date for a new rule, says what happens then, and sends it", async () => {
  const user = userEvent.setup();
  render(
    <MemoryRouter>
      <IntlProvider initialLocale="en-US">
        <AppQueryProvider>
          <Profiles />
        </AppQueryProvider>
      </IntlProvider>
    </MemoryRouter>,
  );
  await user.click(await screen.findByRole("button", { name: /create rule/i }));
  const end = await screen.findByLabelText("End date of this rule");
  expect(screen.getByText("Leave empty for a rule without an end.")).toBeInTheDocument();
  fireEvent.change(end, { target: { value: "2027-03-01" } });
  expect(screen.getByText(/From 00:00 UTC on this day the rule issues and renews nothing/)).toBeInTheDocument();
  await user.type(screen.getByLabelText(/rule name/i), "legacy");
  await user.click(screen.getByRole("button", { name: /^(create|save|submit)/i }));
  await waitFor(() =>
    expect(apiMock.createProfile).toHaveBeenCalledWith(expect.objectContaining({ spec: expect.objectContaining({ ends_at: "2027-03-01T00:00:00Z" }) })),
  );
});
