import { beforeEach, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { IntlProvider } from "@/i18n/I18nProvider";
import { SSOPeoplePanel } from "@/pages/access/SSOPeoplePanel";

// People who sign in through an identity provider are listed from their last
// sign-in, a page at a time. An administrator ends their sessions or removes
// their access, and the dialog says what happens next.

const { listMock, endMock, offboardMock } = vi.hoisted(() => ({ listMock: vi.fn(), endMock: vi.fn(), offboardMock: vi.fn() }));
vi.mock("@/lib/ssoPeopleApi", () => ({ listSSOPeople: listMock, endSSOPersonSessions: endMock }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, offboardMember: offboardMock } };
});

const person = (subject: string, extra: object = {}) => ({
  subject,
  display_name: "",
  email: `${subject}@example.test`,
  method: "oidc",
  roles: ["admin"],
  roles_from: "group_rule",
  first_signed_in_at: "2026-12-20T10:00:00Z",
  last_signed_in_at: "2026-12-23T10:00:00Z",
  has_open_session: true,
  access_removed: false,
  ...extra,
});

function mount() {
  render(
    <IntlProvider>
      <SSOPeoplePanel canManage formatPolicy={{ locale: "en-US", timeZone: "UTC" }} onChanged={() => undefined} />
    </IntlProvider>,
  );
}

beforeEach(() => {
  listMock.mockReset();
  endMock.mockReset();
  offboardMock.mockReset();
});

it("lists people a page at a time", async () => {
  listMock.mockResolvedValueOnce({ items: [person("alice", { display_name: "Alice Admin" })], next_cursor: "next" });
  listMock.mockResolvedValueOnce({ items: [person("bob", { has_open_session: false })], next_cursor: "" });
  mount();
  expect(await screen.findByText("Alice Admin")).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name: "Load more people" }));
  expect(await screen.findByText("bob@example.test")).toBeVisible();
  expect(listMock).toHaveBeenLastCalledWith({ limit: 50, cursor: "next" });
  expect(screen.queryByRole("button", { name: "Load more people" })).not.toBeInTheDocument();
});

it("ends the sessions of a person and says they can sign in again", async () => {
  listMock.mockResolvedValue({ items: [person("alice")], next_cursor: "" });
  endMock.mockResolvedValue({ subject: "alice" });
  mount();
  await userEvent.click(await screen.findByRole("button", { name: "End sessions of alice" }));
  const dialog = await screen.findByRole("dialog");
  expect(within(dialog).getByText(/They can sign in again as long as your identity provider and a group rule allow it/)).toBeVisible();
  await userEvent.click(within(dialog).getByRole("button", { name: "End sessions" }));
  await waitFor(() => expect(endMock).toHaveBeenCalledWith("alice", expect.any(String)));
  expect(await screen.findByText("The sessions of alice ended.")).toBeVisible();
});

it("removes the access of a person and says what else to do", async () => {
  listMock.mockResolvedValue({ items: [person("alice")], next_cursor: "" });
  offboardMock.mockResolvedValue({});
  mount();
  await userEvent.click(await screen.findByRole("button", { name: "Remove access of alice" }));
  const dialog = await screen.findByRole("dialog");
  expect(within(dialog).getByText(/also remove them at your identity provider or from the group that grants access/)).toBeVisible();
  await userEvent.type(within(dialog).getByLabelText("Reason (optional)"), "left the company");
  await userEvent.click(within(dialog).getByRole("button", { name: "Remove access" }));
  await waitFor(() => expect(offboardMock).toHaveBeenCalledWith("alice", { reason: "left the company" }, expect.any(String)));
});
