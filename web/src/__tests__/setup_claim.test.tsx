import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AdministratorInvitation } from "@/components/AdministratorInvitation";
import { Setup, codeFromFragment, resetFromFragment } from "@/pages/Setup";

const { meMock, rolesMock } = vi.hoisted(() => ({ meMock: vi.fn(), rolesMock: vi.fn() }));
vi.mock("@/lib/bootstrapApi", async (orig) => ({
  ...(await orig<typeof import("@/lib/bootstrapApi")>()),
  bootstrapApi: { me: meMock },
}));
vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, accessRoles: rolesMock } };
});

const fetchMock = vi.fn<typeof fetch>();
const assign = vi.fn();
const originalLocation = window.location;
const CODE = "ABCDE-FGHJK-MNPQR-STVWX-YZ0123";

function mount(hash = `#code=${CODE}`) {
  Object.defineProperty(window, "location", { configurable: true, value: { ...originalLocation, assign, hash, pathname: "/setup" } });
  return render(
    <MemoryRouter>
      <Setup />
    </MemoryRouter>,
  );
}
async function fill(user: ReturnType<typeof userEvent.setup>, name = "first.admin", pass = "correct horse battery", confirm = pass) {
  await user.type(await screen.findByLabelText(/Administrator user name/), name);
  await user.type(screen.getByLabelText(/^Passphrase/), pass);
  await user.type(screen.getByLabelText(/Confirm passphrase/), confirm);
}

beforeEach(() => {
  fetchMock.mockReset();
  meMock.mockReset();
  rolesMock.mockReset().mockResolvedValue({ items: [] });
  assign.mockReset();
  meMock.mockResolvedValue({ subject: "first.admin", tenant_id: "t", roles: ["admin"], permissions: ["*"] });
  vi.stubGlobal("fetch", fetchMock);
  vi.spyOn(window.history, "replaceState").mockImplementation(() => {});
  window.localStorage.clear();
  window.sessionStorage.clear();
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  Object.defineProperty(window, "location", { configurable: true, value: originalLocation });
});

describe("claim this install", () => {
  it("reads the code from the fragment only", () => {
    expect(codeFromFragment(`#code=${CODE}`)).toBe(CODE);
    expect(codeFromFragment(`#x=1&code=${CODE}`)).toBe(CODE);
    expect(codeFromFragment("")).toBe("");
    expect(codeFromFragment("#code=%E0%A4%A")).toBe("");
  });

  it("clears the fragment from the address bar and history", async () => {
    mount();
    await screen.findByRole("button", { name: "Create administrator" });
    expect(window.history.replaceState).toHaveBeenCalledWith(null, "", "/setup");
    // The code arrived by fragment, so its field is not shown.
    expect(screen.queryByLabelText(/Setup code/)).toBeNull();
  });

  it("asks for the code when the link had none", async () => {
    mount("");
    expect(await screen.findByLabelText(/Setup code/)).toBeInTheDocument();
  });

  it("validates before sending anything", async () => {
    mount();
    const user = userEvent.setup();
    await fill(user, "ab", "short", "different");
    await user.click(screen.getByRole("button", { name: "Create administrator" }));
    expect(await screen.findByText("Use 3 to 64 letters, digits, dots, dashes, underscores or @.")).toBeInTheDocument();
    expect(screen.getByText("Use at least 12 characters.")).toBeInTheDocument();
    expect(screen.getByText("The passphrases do not match.")).toBeInTheDocument();
    expect(screen.getByLabelText(/^Passphrase/)).toHaveAttribute("aria-invalid", "true");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("refuses a passphrase equal to the user name", async () => {
    mount();
    const user = userEvent.setup();
    await fill(user, "first.admin.user", "first.admin.user");
    await user.click(screen.getByRole("button", { name: "Create administrator" }));
    expect(await screen.findByText("The passphrase cannot be your user name.")).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("posts the claim in the body with an Idempotency-Key, keeps secrets out of storage and the URL, and lands in the wizard", async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ status: "claimed" }), { status: 200 }));
    mount();
    const user = userEvent.setup();
    await fill(user, "first.admin", "  spaces kept  ok ");
    await user.click(screen.getByRole("button", { name: "Create administrator" }));
    await waitFor(() => expect(assign).toHaveBeenCalledWith("/wizard"));
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, options] = fetchMock.mock.calls[0];
    expect(url).toBe("/setup/claim");
    expect(String(url)).not.toContain("?");
    expect(options?.method).toBe("POST");
    expect((options?.headers as Record<string, string>)["Idempotency-Key"]).toMatch(/\S{8,}/);
    expect((options?.headers as Record<string, string>)["Content-Type"]).toBe("application/json");
    expect(JSON.parse(String(options?.body))).toEqual({ code: CODE, username: "first.admin", passphrase: "  spaces kept  ok " });
    expect(meMock).toHaveBeenCalled();
    for (const store of [window.localStorage, window.sessionStorage]) {
      for (let i = 0; i < store.length; i++) {
        const value = `${store.key(i)}=${store.getItem(store.key(i) ?? "")}`;
        expect(value).not.toContain(CODE);
        expect(value).not.toContain("spaces kept");
      }
    }
  });

  it.each([
    [401, /setup code was not accepted/],
    [429, /Too many attempts/],
    [409, /user name is already in use/],
    [500, /could not be completed/],
  ])("answers a %i without leaking and without moving on", async (status, message) => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ detail: "x" }), { status }));
    mount();
    const user = userEvent.setup();
    await fill(user);
    await user.click(screen.getByRole("button", { name: "Create administrator" }));
    expect(await screen.findByText(message)).toBeInTheDocument();
    expect(assign).not.toHaveBeenCalled();
    // The passphrase fields are emptied after a failure.
    expect((screen.getByLabelText(/^Passphrase/) as HTMLInputElement).value).toBe("");
  });

  it("shows the server's reason for a refused passphrase", async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ detail: "the passphrase must be at least 12 characters" }), { status: 422 }));
    mount();
    const user = userEvent.setup();
    await fill(user);
    await user.click(screen.getByRole("button", { name: "Create administrator" }));
    expect(await screen.findByText("the passphrase must be at least 12 characters")).toBeInTheDocument();
  });

  it("tells a replayed claim the install is already set up", async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ status: "already_set_up" }), { status: 200 }));
    mount();
    const user = userEvent.setup();
    await fill(user);
    await user.click(screen.getByRole("button", { name: "Create administrator" }));
    expect(await screen.findByText(/already set up/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Go to sign-in" })).toHaveAttribute("href", "/login");
    expect(assign).not.toHaveBeenCalled();
  });

  it("shows the code field after a failed claim so the person can retry", async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ detail: "x" }), { status: 401 }));
    mount();
    const user = userEvent.setup();
    expect(screen.queryByLabelText(/Setup code/)).toBeNull();
    await fill(user);
    await user.click(screen.getByRole("button", { name: "Create administrator" }));
    expect(await screen.findByText(/setup code was not accepted/)).toBeInTheDocument();
    const field = await screen.findByLabelText(/Setup code/);
    expect((field as HTMLInputElement).value).toBe("");
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ status: "claimed" }), { status: 200 }));
    await user.type(field, CODE);
    await fill(user);
    await user.click(screen.getByRole("button", { name: "Create administrator" }));
    await waitFor(() => expect(assign).toHaveBeenCalledWith("/wizard"));
    expect(JSON.parse(String(fetchMock.mock.calls[1][1]?.body)).code).toBe(CODE);
  });

  it("keeps the code after a throttle or a server error", async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ detail: "x" }), { status: 429 }));
    mount();
    const user = userEvent.setup();
    await fill(user);
    await user.click(screen.getByRole("button", { name: "Create administrator" }));
    expect(await screen.findByText(/Too many attempts/)).toBeInTheDocument();
    expect(((await screen.findByLabelText(/Setup code/)) as HTMLInputElement).value).toBe(CODE);
  });
});

describe("reset a passphrase", () => {
  const RESET = "#reset=ABCDE-FGHJK-MNPQR-STVWX-YZ0123&user=first.admin";

  it("reads the reset code and user name from the fragment only", () => {
    expect(resetFromFragment(RESET)).toEqual({ code: CODE, user: "first.admin" });
    expect(resetFromFragment("#code=" + CODE)).toEqual({ code: "", user: "" });
    expect(resetFromFragment("#reset=%E0%A4%A")).toEqual({ code: "", user: "" });
  });

  it("posts to the reset route and sends the person to sign in", async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ status: "reset" }), { status: 200 }));
    mount(RESET);
    const user = userEvent.setup();
    expect((await screen.findByLabelText(/Administrator user name/)) as HTMLInputElement).toHaveValue("first.admin");
    await user.type(screen.getByLabelText(/^Passphrase/), "a brand new passphrase");
    await user.type(screen.getByLabelText(/Confirm passphrase/), "a brand new passphrase");
    await user.click(screen.getByRole("button", { name: "Set new passphrase" }));
    expect(await screen.findByText(/was reset/)).toBeInTheDocument();
    const [url, options] = fetchMock.mock.calls[0];
    expect(url).toBe("/auth/local/reset");
    expect(JSON.parse(String(options?.body))).toEqual({ code: CODE, username: "first.admin", passphrase: "a brand new passphrase" });
    expect(screen.getByRole("link", { name: "Go to sign-in" })).toHaveAttribute("href", "/login");
    expect(assign).not.toHaveBeenCalled();
  });
});

it("accepts an invitation for the fixed account and gives the recipient a separate sign-in", async () => {
  fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ role: "admin" }))).mockResolvedValueOnce(new Response(JSON.stringify({ status: "accepted" })));
  mount("#invite=invitation-id&code=" + CODE + "&user=second.admin");
  const account = await screen.findByLabelText(/Administrator user name/);
  expect(account).toHaveValue("second.admin");
  expect(account).toHaveAttribute("readonly");
  expect(window.history.replaceState).toHaveBeenCalledWith(null, "", "/setup");
  const user = userEvent.setup();
  await user.type(screen.getByLabelText(/^Passphrase/), "the second local account");
  await user.type(screen.getByLabelText(/Confirm passphrase/), "the second local account");
  await user.click(screen.getByRole("button", { name: "Create my administrator account" }));
  expect(await screen.findByRole("link", { name: "Go to sign-in" })).toHaveAttribute("href", "/login");
  expect(fetchMock.mock.calls[0][0]).toBe("/auth/local/invitations/preview");
  expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({ invitation_id: "invitation-id", username: "second.admin", code: CODE });
  const [url, options] = fetchMock.mock.calls[1];
  expect(url).toBe("/auth/local/invitations/accept");
  expect(JSON.parse(String(options?.body))).toEqual({
    invitation_id: "invitation-id",
    code: CODE,
    username: "second.admin",
    passphrase: "the second local account",
  });
  expect(assign).not.toHaveBeenCalled();
  expect(meMock).not.toHaveBeenCalled();
});

it("offers human roles, retries the same selection and names the granted role with the link", async () => {
  const user = userEvent.setup();
  render(<AdministratorInvitation />);
  await user.click(screen.getByRole("button", { name: "Invite a local user" }));
  const role = screen.getByRole("combobox", { name: "Initial role" });
  expect(role).toHaveValue("viewer");
  expect(screen.getAllByRole("option").map((option) => (option as HTMLOptionElement).value)).toEqual([
    "viewer",
    "auditor",
    "ra-officer",
    "secrets-reader",
    "secrets-developer",
    "operator",
    "admin",
  ]);
  await user.type(screen.getByLabelText("New local user name"), "new.member");
  const create = screen.getByRole("button", { name: "Create invitation link" });
  fetchMock.mockRejectedValueOnce(new Error("lost response")).mockRejectedValueOnce(new Error("lost response"));
  await user.click(create);
  await screen.findByRole("alert");
  await user.click(create);
  await screen.findByRole("alert");
  const key = (n: number) => new Headers(fetchMock.mock.calls[n][1]?.headers).get("Idempotency-Key");
  expect(key(0)).toBeTruthy();
  expect(key(1)).toBe(key(0));
  await user.selectOptions(role, "auditor");
  fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ role: "auditor", username: "new.member", invitation_id: "grant", code: CODE })));
  await user.click(create);
  const link = await screen.findByLabelText("Private invitation link");
  expect(link).toHaveTextContent("Hidden until you choose Show or Copy");
  expect(link).not.toHaveTextContent(CODE);
  await user.click(screen.getByRole("button", { name: "Show" }));
  expect(key(2)).not.toBe(key(1));
  expect(JSON.parse(String(fetchMock.mock.calls[2][1]?.body))).toEqual({ username: "new.member", role: "auditor" });
  expect(screen.getByText("new.member will join as Auditor.")).toBeVisible();
  expect(link.textContent).not.toContain("role=");
  await user.click(screen.getByRole("button", { name: "Close" }));
  expect(screen.queryByLabelText("Private invitation link")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Invite a local user" }));
  expect(screen.getByRole("combobox", { name: "Initial role" })).toHaveValue("viewer");
});

it("offers the fresh sign-in inside the invitation form and keeps what was typed", async () => {
  const user = userEvent.setup();
  render(<AdministratorInvitation />);
  await user.click(screen.getByRole("button", { name: "Invite a local user" }));
  await user.type(screen.getByLabelText("New local user name"), "second.admin");
  fetchMock.mockResolvedValueOnce(new Response("{}", { status: 401 }));
  await user.click(screen.getByRole("button", { name: "Create invitation link" }));
  expect(await screen.findByText(/needs a fresh sign-in/)).toBeVisible();
  expect(screen.getByRole("button", { name: "Sign in again" })).toBeVisible();
  expect(screen.getByLabelText("New local user name")).toHaveValue("second.admin");
  // The person signs in in the other window; this form then sends the same request by itself.
  vi.spyOn(window, "open").mockReturnValue({} as Window);
  await user.click(screen.getByRole("button", { name: "Sign in again" }));
  expect(screen.getByText(/A sign-in window is open/)).toBeVisible();
  fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ role: "viewer", username: "second.admin", invitation_id: "grant", code: CODE })));
  act(() => {
    window.dispatchEvent(new MessageEvent("message", { data: { type: "trstctl:reauthenticated" }, origin: window.location.origin }));
  });
  expect(await screen.findByLabelText("Private invitation link")).toBeVisible();
  expect(fetchMock).toHaveBeenCalledTimes(2);
  expect(screen.queryByText(/needs a fresh sign-in/)).not.toBeInTheDocument();
});

it("invites someone to one of the workspace's own roles with a contact email", async () => {
  rolesMock.mockResolvedValue({
    items: [
      { name: "viewer", permissions: ["certs:read"] },
      { name: "expiry-responder", description: "Answers expiry notices", permissions: ["certs:read", "owners:read"], custom: true },
    ],
  });
  const user = userEvent.setup();
  render(<AdministratorInvitation />);
  await user.click(screen.getByRole("button", { name: "Invite a local user" }));
  expect(await screen.findByRole("option", { name: "expiry-responder" })).toBeInTheDocument();
  expect(screen.getAllByRole("option", { name: "Viewer" })).toHaveLength(1);
  await user.selectOptions(screen.getByRole("combobox", { name: "Initial role" }), "expiry-responder");
  expect(screen.getByText("Answers expiry notices. Allows: certs:read, owners:read.")).toBeInTheDocument();
  await user.type(screen.getByLabelText("New local user name"), "pat.jones");
  const email = screen.getByLabelText("Contact email");
  await user.type(email, "pat at example");
  await user.click(screen.getByRole("button", { name: "Create invitation link" }));
  expect(await screen.findByText("Enter one email address, or leave it empty.")).toBeInTheDocument();
  expect(fetchMock).not.toHaveBeenCalled();
  await user.clear(email);
  await user.type(email, "pat@example.test");
  fetchMock.mockResolvedValueOnce(
    new Response(JSON.stringify({ role: "expiry-responder", username: "pat.jones", email: "pat@example.test", invitation_id: "grant", code: CODE })),
  );
  await user.click(screen.getByRole("button", { name: "Create invitation link" }));
  const hidden = await screen.findByLabelText("Private invitation link");
  await user.click(screen.getByRole("button", { name: "Show" }));
  const link = new URL(hidden.textContent ?? "");
  expect(new URLSearchParams(link.hash.slice(1)).get("email")).toBe("pat@example.test");
  expect(link.search).toBe("");
  expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({ username: "pat.jones", role: "expiry-responder", email: "pat@example.test" });
  expect(screen.getByText("pat.jones will join as expiry-responder.")).toBeVisible();
});

it("shows what an own role allows and where notices go before a passphrase is chosen", async () => {
  fetchMock
    .mockResolvedValueOnce(
      new Response(JSON.stringify({ role: "expiry-responder", description: "Answers expiry notices", permissions: ["certs:read"], email: "pat@example.test" })),
    )
    .mockResolvedValueOnce(new Response(JSON.stringify({ status: "accepted" })));
  mount("#invite=invite-id&code=" + CODE + "&user=pat.jones&email=pat%40example.test");
  expect(await screen.findByText("pat.jones will join as expiry-responder.")).toBeVisible();
  expect(screen.getByText("Answers expiry notices. Allows: certs:read.")).toBeVisible();
  expect(screen.getByText("Notices for you go to pat@example.test.")).toBeVisible();
  const user = userEvent.setup();
  await user.type(screen.getByLabelText(/^Passphrase/), "a sufficiently long phrase");
  await user.type(screen.getByLabelText(/Confirm passphrase/), "a sufficiently long phrase");
  await user.click(screen.getByRole("button", { name: "Create my local account" }));
  expect(await screen.findByRole("link", { name: "Go to sign-in" })).toBeVisible();
  for (const call of fetchMock.mock.calls) expect(JSON.parse(String(call[1]?.body)).email).toBe("pat@example.test");
});

it("says when the user name belongs to an existing member", async () => {
  const user = userEvent.setup();
  render(<AdministratorInvitation />);
  await user.click(screen.getByRole("button", { name: "Invite a local user" }));
  await user.type(screen.getByLabelText("New local user name"), "sso.person");
  fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ detail: "taken" }), { status: 409 }));
  await user.click(screen.getByRole("button", { name: "Create invitation link" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("That user name belongs to an existing member.");
});

it("displays the server role and submits only the invited account and passphrase", async () => {
  fetchMock
    .mockResolvedValueOnce(new Response(JSON.stringify({ role: "auditor" })))
    .mockResolvedValueOnce(new Response(JSON.stringify({ status: "accepted" })));
  mount("#invite=invite-id&code=" + CODE + "&user=second.reader&role=admin");
  expect(await screen.findByText("second.reader will join as Auditor.")).toBeVisible();
  expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
  const user = userEvent.setup();
  await user.type(screen.getByLabelText(/^Passphrase/), "a sufficiently long phrase");
  await user.type(screen.getByLabelText(/Confirm passphrase/), "a sufficiently long phrase");
  await user.click(screen.getByRole("button", { name: "Create my local account" }));
  expect(await screen.findByRole("link", { name: "Go to sign-in" })).toBeVisible();
  expect(JSON.parse(String(fetchMock.mock.calls[1][1]?.body))).toEqual({
    invitation_id: "invite-id",
    username: "second.reader",
    code: CODE,
    passphrase: "a sufficiently long phrase",
  });
});

it("does not show an acceptance form for an unconfirmed role", async () => {
  fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ role: "unknown" })));
  mount("#invite=invite-id&code=" + CODE + "&user=second.reader");
  expect(await screen.findByRole("alert")).toBeVisible();
  expect(screen.queryByLabelText(/^Passphrase/)).not.toBeInTheDocument();
});
