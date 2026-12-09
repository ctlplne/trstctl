import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { LocalPasskeyAction } from "@/components/LocalPasskeyAction";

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
  vi.unstubAllGlobals();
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
