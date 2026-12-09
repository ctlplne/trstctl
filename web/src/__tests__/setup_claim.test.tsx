import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { Setup, codeFromFragment, resetFromFragment } from "@/pages/Setup";

const { meMock } = vi.hoisted(() => ({ meMock: vi.fn() }));
vi.mock("@/lib/bootstrapApi", async (orig) => ({
  ...(await orig<typeof import("@/lib/bootstrapApi")>()),
  bootstrapApi: { me: meMock },
}));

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
  fetchMock.mockResolvedValue(new Response(JSON.stringify({ status: "accepted" })));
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
  const [url, options] = fetchMock.mock.calls[0];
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
