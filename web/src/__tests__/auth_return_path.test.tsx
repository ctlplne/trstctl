import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { BrowserRouter, MemoryRouter } from "react-router-dom";
import { AppRoutes } from "@/App";
import { AuthProvider } from "@/auth/AuthProvider";
import { forgetFragment, keptFragment } from "@/auth/keptFragment";
import { ThemeProvider } from "@/components/ThemeProvider";
import { UnauthorizedError } from "@/lib/apiTransport";

const { bootstrapMock } = vi.hoisted(() => ({ bootstrapMock: { me: vi.fn(), authMethods: vi.fn() } }));
vi.mock("@/lib/bootstrapApi", async (orig) => ({ ...(await orig<typeof import("@/lib/bootstrapApi")>()), bootstrapApi: bootstrapMock }));

beforeEach(() => {
  bootstrapMock.me.mockRejectedValue(new UnauthorizedError());
  bootstrapMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
});

describe("SSO return destination", () => {
  it.each([
    ["/policy?tab=rules&owner=a%20b", "/policy?tab=rules&owner=a%20b"],
    ["/login?error=tenant_access_not_configured&return_to=%2Fpolicy%23history", "/policy#history"],
    ["/login", ""],
  ])("continues %s through the local SSO entrypoint", async (entry, target) => {
    const originalLocation = window.location;
    const assign = vi.fn();
    Object.defineProperty(window, "location", { configurable: true, value: { ...originalLocation, assign } });
    try {
      render(
        <ThemeProvider>
          <AuthProvider>
            <MemoryRouter initialEntries={[entry]}>
              <AppRoutes />
            </MemoryRouter>
          </AuthProvider>
        </ThemeProvider>,
      );
      await userEvent.click(await screen.findByRole("button", { name: "Continue with SSO" }));
      expect(assign).toHaveBeenCalledWith(target ? `/auth/login?${new URLSearchParams({ return_to: target })}` : "/auth/login");
    } finally {
      Object.defineProperty(window, "location", { configurable: true, value: originalLocation });
    }
  });
});

// A share link carries its token after the "#", which no server may see. The sign-in names the
// page to the server; the token waits in memory, and never in the browser's storage.
describe("a page address with a fragment", () => {
  beforeEach(() => forgetFragment());

  const open = () =>
    render(
      <ThemeProvider>
        <AuthProvider>
          <BrowserRouter>
            <AppRoutes />
          </BrowserRouter>
        </AuthProvider>
      </ThemeProvider>,
    );
  const signedIn = () => bootstrapMock.me.mockResolvedValue({ subject: "devon", tenant_id: "t1", display_name: "Devon", permissions: ["*"], roles: [] });
  const stored = () => JSON.stringify({ ...window.sessionStorage }) + JSON.stringify({ ...window.localStorage });
  const openLinkSignedOut = async () => {
    window.history.replaceState(null, "", "/secrets/sharing#share=one-time-token");
    const page = open();
    await screen.findByRole("button", { name: "Continue with SSO" });
    // This address is what a reload would ask the server for.
    expect(window.location.pathname + window.location.search).toBe("/login?return_to=%2Fsecrets%2Fsharing%3Flink%3Dagain");
    expect(window.location.hash).toBe("");
    expect(stored()).not.toContain("one-time-token");
    page.unmount();
  };

  it("keeps the token of a share link out of the sign-in request, and fills it in after a sign-in on this page", async () => {
    await openLinkSignedOut();
    signedIn();
    window.history.replaceState(null, "", "/secrets/sharing?link=again");
    open();
    expect(await screen.findByDisplayValue("one-time-token", {}, { timeout: 20_000 })).toBeInTheDocument();
    expect(window.location.pathname + window.location.search + window.location.hash).toBe("/secrets/sharing");
    expect(stored()).not.toContain("one-time-token");
  });

  it("asks for the link again after a sign-in at another site, which leaves the page", async () => {
    await openLinkSignedOut();
    forgetFragment(); // the browser loads the console anew
    signedIn();
    window.history.replaceState(null, "", "/secrets/sharing?link=again");
    open();
    expect(await screen.findByText(/Open the link again/, {}, { timeout: 20_000 })).toBeInTheDocument();
    expect(screen.queryByDisplayValue("one-time-token")).toBeNull();
  });

  it("drops the token when the person signs in on another page", async () => {
    await openLinkSignedOut();
    expect(keptFragment("/secrets/sharing")).toBe("#share=one-time-token");
    signedIn();
    window.history.replaceState(null, "", "/policy");
    open();
    await waitFor(() => expect(keptFragment("/secrets/sharing")).toBe(""));
  });
});
