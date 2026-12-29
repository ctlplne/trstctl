import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { LocalPasskeyAction } from "@/components/LocalPasskeyAction";
import { bootstrapApi } from "@/lib/bootstrapApi";

const fetchMock = vi.fn<typeof fetch>();
class BrowserKey {
  static parseCreationOptionsFromJSON = vi.fn();
  static parseRequestOptionsFromJSON = vi.fn();
  toJSON() {
    return {};
  }
}
beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  vi.stubGlobal("isSecureContext", true);
  vi.stubGlobal("PublicKeyCredential", BrowserKey);
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it("binds both passkey steps to the existing browser and checks the returned account", async () => {
  const prior = { subject: "alex", tenant_id: "lab", signed_in_at: "2026-10-01T12:00:00Z", local_reauthentication: true };
  const me = vi.spyOn(bootstrapApi, "me").mockResolvedValue({ ...prior, subject: "another", signed_in_at: "2026-10-01T12:10:00Z" });
  const credentials = { get: vi.fn().mockResolvedValue(new BrowserKey()) };
  vi.stubGlobal("navigator", Object.assign(Object.create(navigator), { credentials }));
  fetchMock.mockResolvedValueOnce(Response.json({ challenge_id: "test-ceremony", publicKey: {} })).mockResolvedValueOnce(Response.json({}));
  render(<LocalPasskeyAction purpose="login" prior={prior} returnTo="/reauthenticated" />);
  await userEvent.click(screen.getByRole("button", { name: "Sign in with a passkey" }));
  expect(await screen.findByRole("status")).toHaveTextContent(/could not confirm a new sign-in/i);
  expect(credentials.get).toHaveBeenCalledTimes(1);
  expect(me).toHaveBeenCalledTimes(1);
  expect(fetchMock.mock.calls.map(([path]) => path)).toEqual(["/auth/local/passkey/login/begin", "/auth/local/passkey/login/finish"]);
  const headers = fetchMock.mock.calls.map(([, init]) => new Headers(init?.headers));
  for (const h of headers) expect(h.get("X-Trstctl-Reauthenticate")).toBe("1");
  expect(headers[0].get("X-Trstctl-Passkey-Flow")).toBeTruthy();
  expect(headers[1].get("X-Trstctl-Passkey-Flow")).toBe(headers[0].get("X-Trstctl-Passkey-Flow"));
  expect(headers[1].get("Idempotency-Key")).toBe("test-ceremony");
});

it("explains passphrase fallback when the browser cannot handle WebAuthn", () => {
  vi.stubGlobal("PublicKeyCredential", undefined);
  render(<LocalPasskeyAction purpose="login" />);
  expect(screen.getByText(/This browser cannot use a passkey here/)).toBeVisible();
  expect(screen.queryByRole("button")).toBeNull();
  expect(fetchMock).not.toHaveBeenCalled();
});

it.each([
  [401, /Sign in again before adding a passkey/],
  [429, /Too many sign-in attempts/],
  [503, /Try again or use your passphrase/],
] as const)("gives a recovery action when enrollment begins with HTTP %i", async (status, message) => {
  fetchMock.mockResolvedValue(new Response("{}", { status }));
  render(<LocalPasskeyAction purpose="register" />);
  const button = screen.getByRole("button", { name: "Add a passkey" });
  await userEvent.click(button);
  expect(await screen.findByRole("status")).toHaveTextContent(message);
  expect(button).toBeEnabled();
  expect(fetchMock).toHaveBeenCalledTimes(1);
  expect(fetchMock.mock.calls[0][0]).toBe("/auth/local/passkey/register/begin");
});
