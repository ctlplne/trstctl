import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { MemoryRouter } from "react-router-dom";
import { AuthProvider } from "@/auth/AuthProvider";
import { IntlProvider } from "@/i18n/I18nProvider";
import { Login } from "@/pages/Login";
import { Reauthenticated } from "@/pages/Reauthenticated";
import { REAUTH_MESSAGE, REAUTH_WINDOW, ReauthenticationNotice } from "@/components/ReauthenticationNotice";
import { ReauthenticationRequiredError, UnauthorizedError, req, stepUpChallenge } from "@/lib/apiTransport";

// A277: a high-risk access template answers 401 with an RFC 9470 step-up
// challenge. The console tells it from a signed-out session, offers a fresh
// sign-in in its own window so the approved request survives, and the login
// page in that window offers only the methods that can prove a fresh sign-in.

const { bootstrapMock } = vi.hoisted(() => ({
  bootstrapMock: { me: vi.fn(), authMethods: vi.fn(), logout: vi.fn() },
}));
vi.mock("@/lib/bootstrapApi", async (orig) => ({
  ...(await orig<typeof import("@/lib/bootstrapApi")>()),
  bootstrapApi: bootstrapMock,
}));

const originalLocation = window.location;
const assign = vi.fn();
beforeEach(() => {
  vi.clearAllMocks();
  bootstrapMock.me.mockRejectedValue(new UnauthorizedError());
  bootstrapMock.logout.mockResolvedValue(undefined);
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  Object.defineProperty(window, "location", { configurable: true, value: originalLocation });
});

describe("the step-up challenge", () => {
  it("is read from WWW-Authenticate and kept apart from a signed-out session", async () => {
    expect(stepUpChallenge(`Bearer error="insufficient_user_authentication", error_description="A fresh sign-in is required", max_age="300"`)).toEqual({
      maxAgeSeconds: 300,
    });
    expect(stepUpChallenge(`Bearer realm="trstctl"`)).toBeNull();
    expect(stepUpChallenge(null)).toBeNull();
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: "this access template requires a fresh sign-in", error: "insufficient_user_authentication", max_age: 300 }), {
        status: 401,
        headers: { "WWW-Authenticate": `Bearer error="insufficient_user_authentication", max_age="300"`, "Content-Type": "application/problem+json" },
      }),
    );
    const refused = await req("/api/v1/access/sessions", { method: "POST" }).catch((err: unknown) => err);
    expect(refused).toBeInstanceOf(ReauthenticationRequiredError);
    expect((refused as ReauthenticationRequiredError).maxAgeSeconds).toBe(300);
    expect(refused).not.toBeInstanceOf(UnauthorizedError);
    fetchMock.mockResolvedValueOnce(new Response("", { status: 401 }));
    await expect(req("/api/v1/access/sessions")).rejects.toBeInstanceOf(UnauthorizedError);
  });
});

describe("the fresh sign-in notice", () => {
  function mount(onSignedIn = vi.fn()) {
    const view = render(
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <ReauthenticationNotice maxAgeSeconds={300} onSignedIn={onSignedIn} />
      </IntlProvider>,
    );
    return { view, onSignedIn };
  }

  it("opens the fresh sign-in in its own window and hears only this origin's report", async () => {
    const open = vi.spyOn(window, "open").mockReturnValue({} as Window);
    const { view, onSignedIn } = mount();
    expect(screen.getByRole("status")).toHaveTextContent("This needs a fresh sign-in: sign in again (within the last 5 min), then try again.");
    expect(await axe(view.container)).toHaveNoViolations();
    expect(screen.getByRole("status")).toHaveTextContent("What you typed stays on this page.");
    await userEvent.click(screen.getByRole("button", { name: "Sign in again" }));
    // The page says what is going on: a window is open and this page continues by itself.
    expect(screen.getByRole("status")).toHaveTextContent("A sign-in window is open. Sign in there. This page goes on by itself when you are done.");
    expect(open).toHaveBeenCalledWith("/login?reauth=1&return_to=%2Freauthenticated", "trstctl-reauthenticate", "popup,width=520,height=720");
    act(() => {
      window.dispatchEvent(new MessageEvent("message", { data: { type: REAUTH_MESSAGE }, origin: "https://elsewhere.example" }));
    });
    expect(onSignedIn).not.toHaveBeenCalled();
    act(() => {
      window.dispatchEvent(new MessageEvent("message", { data: { type: REAUTH_MESSAGE }, origin: window.location.origin }));
    });
    expect(onSignedIn).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("status")).toHaveTextContent("You signed in again. Going on now.");
    expect(screen.queryByRole("button", { name: "Sign in again" })).not.toBeInTheDocument();
  });

  it("offers a new tab when the browser blocks the window", async () => {
    vi.spyOn(window, "open").mockReturnValue(null);
    mount();
    await userEvent.click(screen.getByRole("button", { name: "Sign in again" }));
    const link = screen.getByRole("link", { name: "Sign in again in a new tab" });
    expect(link).toHaveAttribute("href", "/login?reauth=1&return_to=%2Freauthenticated");
    expect(link).toHaveAttribute("rel", "noreferrer");
    expect(link).toHaveAttribute("target", "_blank");
  });

  it("the window it opens reports back to its opener on this origin and closes", () => {
    const postMessage = vi.fn();
    const close = vi.spyOn(window, "close").mockImplementation(() => undefined);
    const opener = Object.getOwnPropertyDescriptor(window, "opener");
    Object.defineProperty(window, "opener", { configurable: true, value: { closed: false, postMessage } });
    try {
      render(
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <Reauthenticated />
        </IntlProvider>,
      );
      expect(postMessage).toHaveBeenCalledWith({ type: REAUTH_MESSAGE }, window.location.origin);
      expect(close).toHaveBeenCalled();
      expect(screen.getByRole("status")).toHaveTextContent("You signed in again.");
    } finally {
      if (opener) Object.defineProperty(window, "opener", opener);
      else Object.defineProperty(window, "opener", { configurable: true, value: null });
    }
  });

  it("a sign-in in another tab reports on this origin's channel, without an opener", async () => {
    const { view, onSignedIn } = mount();
    const close = vi.spyOn(window, "close").mockImplementation(() => undefined);
    render(
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <Reauthenticated />
      </IntlProvider>,
    );
    await waitFor(() => expect(onSignedIn).toHaveBeenCalledTimes(1));
    expect(close).not.toHaveBeenCalled();
    expect(view.container).toHaveTextContent("You signed in again. Going on now.");
  });

  it("closes the window the console named even when the sign-in cut it off from its opener", () => {
    const close = vi.spyOn(window, "close").mockImplementation(() => undefined);
    const name = window.name;
    window.name = REAUTH_WINDOW;
    try {
      render(
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <Reauthenticated />
        </IntlProvider>,
      );
      expect(close).toHaveBeenCalled();
    } finally {
      window.name = name;
    }
  });

  it("never messages an opener that has closed", () => {
    const postMessage = vi.fn();
    const opener = Object.getOwnPropertyDescriptor(window, "opener");
    Object.defineProperty(window, "opener", { configurable: true, value: { closed: true, postMessage } });
    try {
      render(
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <Reauthenticated />
        </IntlProvider>,
      );
      expect(postMessage).not.toHaveBeenCalled();
      expect(screen.getByRole("status")).toHaveTextContent("You signed in again.");
    } finally {
      if (opener) Object.defineProperty(window, "opener", opener);
      else Object.defineProperty(window, "opener", { configurable: true, value: null });
    }
  });
});

describe("the login page's fresh sign-in mode", () => {
  function renderLogin(entry: string) {
    Object.defineProperty(window, "location", { configurable: true, value: { ...originalLocation, assign } });
    return render(
      <AuthProvider>
        <MemoryRouter initialEntries={[entry]}>
          <Login />
        </MemoryRouter>
      </AuthProvider>,
    );
  }

  const prior = { subject: "alex", tenant_id: "lab", signed_in_at: "2026-10-01T12:00:00Z", local_reauthentication: true };
  const renewed = { ...prior, signed_in_at: "2026-10-01T12:10:00Z" };

  async function localStepUp(readback: object) {
    bootstrapMock.authMethods.mockResolvedValue({ local: true, oidc: true, saml: true, ldap: true, kerberos: true, ntlm: true });
    bootstrapMock.me.mockResolvedValueOnce(prior).mockResolvedValueOnce(readback);
    const post = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", post);
    renderLogin("/login?reauth=1&return_to=%2Freauthenticated");
    const username = await screen.findByLabelText(/User name/);
    expect(username).toHaveValue("alex");
    expect(username).toHaveAttribute("readonly");
    expect(screen.queryByText(/Continue with|Directory username|Preview UI/)).not.toBeInTheDocument();
    await userEvent.type(screen.getByLabelText(/Passphrase/), " test passphrase ");
    await userEvent.click(screen.getByRole("button", { name: "Sign in with passphrase" }));
    await waitFor(() => expect(bootstrapMock.me).toHaveBeenCalledTimes(2));
    return post;
  }

  it("checks the local account again before reporting a fresh sign-in to the original request", async () => {
    const post = await localStepUp(renewed);
    expect(post).toHaveBeenCalledWith(
      "/auth/local/login",
      expect.objectContaining({
        headers: expect.objectContaining({ "X-Trstctl-Reauthenticate": "1" }),
        body: JSON.stringify({ username: "alex", passphrase: " test passphrase " }),
      }),
    );
    await waitFor(() => expect(assign).toHaveBeenCalledWith("/reauthenticated"));
  });

  it.each([
    prior,
    { ...renewed, subject: "another" },
    { ...renewed, tenant_id: "elsewhere" },
    { ...renewed, signed_in_at: undefined },
    { ...renewed, signed_in_at: "invalid" },
    { ...renewed, local_reauthentication: false },
  ])("keeps the original request blocked without a newer sign-in for the same local identity (%#)", async (readback) => {
    await localStepUp(readback);
    expect(await screen.findByText(/could not confirm a new sign-in/i)).toBeVisible();
    expect(screen.getByLabelText(/Passphrase/)).toHaveValue("");
    expect(assign).not.toHaveBeenCalled();
  });

  it("explains how to resume when a local-only browser session has expired", async () => {
    bootstrapMock.authMethods.mockResolvedValue({ local: true });
    renderLogin("/login?reauth=1&return_to=%2Freauthenticated");
    expect(await screen.findByText(/sign in from the original window/i)).toBeVisible();
    expect(screen.queryByLabelText(/Passphrase/)).not.toBeInTheDocument();
    expect(assign).not.toHaveBeenCalled();
  });

  it("asks the provider to sign the person in again and hides methods that reuse an earlier sign-in", async () => {
    bootstrapMock.authMethods.mockResolvedValue({ oidc: true, saml: true, ldap: true, kerberos: true, ntlm: true });
    renderLogin(`/login?${new URLSearchParams({ reauth: "1", return_to: "/reauthenticated" })}`);
    await userEvent.click(await screen.findByRole("button", { name: "Continue with SSO" }));
    expect(assign).toHaveBeenCalledWith(`/auth/login?${new URLSearchParams({ return_to: "/reauthenticated", reauth: "1" })}`);
    expect(screen.getByText("Sign in again")).toBeInTheDocument();
    expect(await screen.findByLabelText("Directory username")).toBeInTheDocument();
    for (const name of ["Continue with Kerberos", "Continue with Windows sign-in (NTLM)"]) {
      expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
    }
    // A277-O1: a SAML identity provider is asked to sign the person in again too.
    await userEvent.click(screen.getByRole("button", { name: "Continue with SAML" }));
    expect(assign).toHaveBeenLastCalledWith(`/auth/saml/login?${new URLSearchParams({ return_to: "/reauthenticated", reauth: "1" })}`);
  });

  it("explains a refused single sign-on answer", async () => {
    bootstrapMock.authMethods.mockResolvedValue({ oidc: false, saml: true, ldap: false });
    renderLogin("/login?error=sign_in_refused");
    expect(await screen.findByText("Sign-in was refused")).toBeInTheDocument();
    expect(screen.getByText(/an administrator can find the reason in the trstctl server log/)).toBeInTheDocument();
  });

  it("explains why a person whom the provider did verify gets no session", async () => {
    bootstrapMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: true });
    const removed = renderLogin("/login?error=access_removed");
    expect(await screen.findByText("Your access was removed")).toBeInTheDocument();
    expect(screen.getByText(/Ask an administrator to give it access again/)).toBeInTheDocument();
    removed.unmount();
    renderLogin("/login?error=other_sign_in_method");
    expect(await screen.findByText("This account signs in another way")).toBeInTheDocument();
  });

  it("says when the provider reused an earlier sign-in", async () => {
    bootstrapMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
    renderLogin("/login?reauth=1&error=reauthentication_not_proven&return_to=%2Freauthenticated");
    expect(await screen.findByText("Your identity provider did not sign you in again")).toBeInTheDocument();
  });

  it("says when nothing configured can prove a fresh sign-in", async () => {
    bootstrapMock.authMethods.mockResolvedValue({ oidc: false, saml: false, ldap: false, kerberos: true });
    renderLogin("/login?reauth=1");
    await waitFor(() =>
      expect(
        screen.getByText("No sign-in method here can prove a fresh sign-in. Ask your administrator to enable OIDC, SAML or directory sign-in."),
      ).toBeInTheDocument(),
    );
    expect(screen.queryByRole("button", { name: "Continue with Kerberos" })).not.toBeInTheDocument();
  });
});
