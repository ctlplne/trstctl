import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { BrowserRouter, MemoryRouter } from "react-router-dom";
import { AppRoutes } from "@/App";
import { AuthProvider } from "@/auth/AuthProvider";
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
// page to the server; the token has to wait in the tab.
describe("a page address with a fragment", () => {
  beforeEach(() => window.sessionStorage.clear());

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

  it("keeps the token of a share link out of the sign-in request, and fills it in afterwards", async () => {
    window.history.replaceState(null, "", "/secrets/sharing#share=one-time-token");
    const first = open();
    await screen.findByRole("button", { name: "Continue with SSO" });
    // This address is what a reload would ask the server for.
    expect(window.location.pathname + window.location.search).toBe("/login?return_to=%2Fsecrets%2Fsharing");
    expect(window.location.hash).toBe("");
    first.unmount();

    // Back from the identity provider, which knows the path only.
    bootstrapMock.me.mockResolvedValue({ subject: "devon", tenant_id: "t1", display_name: "Devon", permissions: ["*"], roles: [] });
    window.history.replaceState(null, "", "/secrets/sharing");
    open();
    expect(await screen.findByDisplayValue("one-time-token", {}, { timeout: 10_000 })).toBeInTheDocument();
    expect(window.location.hash).toBe("");
    expect(window.sessionStorage.length).toBe(0);
  });

  it("drops the token when the person signs in on another page", async () => {
    window.history.replaceState(null, "", "/secrets/sharing#share=one-time-token");
    const first = open();
    await screen.findByRole("button", { name: "Continue with SSO" });
    expect(window.sessionStorage.length).toBe(1);
    first.unmount();
    bootstrapMock.me.mockResolvedValue({ subject: "devon", tenant_id: "t1", display_name: "Devon", permissions: ["*"], roles: [] });
    window.history.replaceState(null, "", "/policy");
    open();
    await waitFor(() => expect(window.sessionStorage.length).toBe(0));
  });
});
