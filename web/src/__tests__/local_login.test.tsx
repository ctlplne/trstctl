import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import LocalLoginForm from "@/pages/login/LocalLoginForm";

const { meMock } = vi.hoisted(() => ({ meMock: vi.fn() }));
vi.mock("@/lib/bootstrapApi", async (orig) => ({
  ...(await orig<typeof import("@/lib/bootstrapApi")>()),
  bootstrapApi: { me: meMock },
}));

const fetchMock = vi.fn<typeof fetch>();
const assign = vi.fn();
const originalLocation = window.location;
const session = { subject: "first.admin", tenant_id: "t", roles: ["admin"], permissions: ["*"] };
async function fill(username = "first.admin", passphrase = "correct horse battery") {
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText(/User name/), username);
  await user.type(screen.getByLabelText(/Passphrase/), passphrase);
  return user;
}
beforeEach(() => {
  fetchMock.mockReset();
  meMock.mockReset();
  assign.mockReset();
  meMock.mockResolvedValue(session);
  vi.stubGlobal("fetch", fetchMock);
  Object.defineProperty(window, "location", { configurable: true, value: { ...originalLocation, assign } });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  Object.defineProperty(window, "location", { configurable: true, value: originalLocation });
});

describe("local passphrase sign-in", () => {
  it("explains empty fields without sending anything", async () => {
    render(<LocalLoginForm />);
    await userEvent.click(await screen.findByRole("button", { name: "Sign in with passphrase" }));
    expect(await screen.findByText("Enter your user name.")).toBeInTheDocument();
    expect(screen.getByText("Enter your passphrase.")).toBeInTheDocument();
    expect(screen.getByLabelText(/User name/)).toHaveAttribute("aria-invalid", "true");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("posts JSON, keeps passphrase whitespace, verifies the session and follows a safe return path", async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ status: "ok" }), { status: 200 }));
    render(<LocalLoginForm returnTo="/certificates?status=expiring" />);
    const user = await fill("first.admin", " spaced pass phrase ");
    await user.click(screen.getByRole("button", { name: "Sign in with passphrase" }));
    await waitFor(() => expect(assign).toHaveBeenCalledWith("/certificates?status=expiring"));
    const [url, options] = fetchMock.mock.calls[0];
    expect(url).toBe("/auth/local/login");
    expect(JSON.parse(String(options?.body))).toEqual({ username: "first.admin", passphrase: " spaced pass phrase " });
    expect(meMock).toHaveBeenCalledTimes(1);
  });

  it("sends an off-site return path to the home page", async () => {
    fetchMock.mockResolvedValue(new Response("{}", { status: 200 }));
    render(<LocalLoginForm returnTo="//evil.example/x" />);
    const user = await fill();
    await user.click(screen.getByRole("button", { name: "Sign in with passphrase" }));
    await waitFor(() => expect(assign).toHaveBeenCalledWith("/"));
  });

  it.each([
    [401, /user name or passphrase was not accepted/],
    [429, /Too many sign-in attempts/],
    [503, /could not be completed/],
  ])("shows one calm message for a %i and empties the passphrase", async (status, message) => {
    fetchMock.mockResolvedValue(new Response("{}", { status }));
    render(<LocalLoginForm />);
    const user = await fill();
    await user.click(screen.getByRole("button", { name: "Sign in with passphrase" }));
    expect(await screen.findByText(message)).toBeInTheDocument();
    expect((screen.getByLabelText(/Passphrase/) as HTMLInputElement).value).toBe("");
    expect(assign).not.toHaveBeenCalled();
    expect(meMock).not.toHaveBeenCalled();
  });

  it("shows what the server says about a stopped organization", async () => {
    const detail =
      "This organization is stopped: a record of its history was written by a newer version of trstctl than the one that is running. Start the newer version again.";
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ code: "organization_stopped", detail }), { status: 503 }));
    render(<LocalLoginForm />);
    const user = await fill();
    await user.click(screen.getByRole("button", { name: "Sign in with passphrase" }));
    expect(await screen.findByText(detail)).toBeInTheDocument();
    expect(assign).not.toHaveBeenCalled();
  });

  it("does not move on when the session cannot be verified", async () => {
    fetchMock.mockResolvedValue(new Response("{}", { status: 200 }));
    meMock.mockRejectedValue(new Error("no session"));
    render(<LocalLoginForm />);
    const user = await fill();
    await user.click(screen.getByRole("button", { name: "Sign in with passphrase" }));
    expect(await screen.findByText(/could not be completed/)).toBeInTheDocument();
    expect(assign).not.toHaveBeenCalled();
  });
});
