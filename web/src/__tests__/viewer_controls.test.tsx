import { cleanup, render, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "@/App";
import { AuthProvider } from "@/auth/AuthProvider";
import { ThemeProvider } from "@/components/ThemeProvider";
import { ToastProvider } from "@/components/ToastProvider";
import { IntlProvider } from "@/i18n/I18nProvider";
import { appRoutePaths } from "@/lib/navigation";
import { AppQueryProvider } from "@/lib/query";

// What the Viewer role holds: every read, no change. This mirrors the role table of the server.
const viewerPermissions = [
  "owners:read",
  "issuers:read",
  "identities:read",
  "certs:read",
  "privacy:read",
  "graph:read",
  "risk:read",
  "agents:read",
  "discovery:read",
  "nhi:read",
  "policy:read",
  "notifications:read",
  "connectors:read",
  "lifecycle:read",
  "incidents:read",
  "capabilities:read",
  "access:read",
  "profiles:read",
  "keys:read",
];

// A control whose name starts with one of these words changes something, and a change needs a
// permission that the Viewer does not hold. Such a control must be hidden for a reader.
const changeWords =
  /^(add|create|new|delete|remove|revoke|rotate|issue|invite|register|enroll|mint|import|generate|provision|disable|enable|rekey|re-key|activate|start|save|apply|approve|deny|retire|restore|purge|reissue|renew|deploy|rollback|contain|sign|upload|bind|assign|grant|transfer|migrate)\b/i;

// Controls that a reader may use even though their name starts with a change word: they change
// only what the page shows, or they ask nothing of the server that needs a permission.
const readerMay: Record<string, RegExp[]> = {
  "*": [
    /^(apply|save) (filter|view|search)/i,
    /^start (over|again|tour)/i,
    /^new (search|view)/i,
    /^add (filter|column)/i,
    /^enable (notifications|dark|keyboard)/i,
  ],
  // Cards that only take the reader to another page.
  "/journeys": [/steps checked/i],
  // Opens a list of links to the pages where each integration is set up.
  "/integrate": [/^add integration$/i],
  // Opens written instructions for the person who runs the server.
  "/admin/editions": [/^add license$/i],
  // Planning a migration reads the inventory only; starting a run is a separate, gated action.
  "/migration": [/^start migration plan$/i],
};

// Not yet hidden for a reader. Remove a line when its page is.
const stillShown: Record<string, RegExp[]> = {
  "/certificates": [/^import inventory$/i, /^add certificate$/i],
};

const routes = appRoutePaths.filter((path) => !["/login", "/styleguide"].includes(path));

function answer(path: string): Response {
  if (path.startsWith("/auth/me")) {
    return Response.json({ subject: "reader", tenant_id: "tenant-1", email: "reader@example.test", roles: ["viewer"], permissions: viewerPermissions });
  }
  if (path.startsWith("/auth/methods")) return Response.json({ local: true, oidc: false, saml: false, ldap: false });
  // Every other read is refused: each page then draws its frame, its header and its own error states,
  // without data of a shape that this test would have to invent for every route.
  return Response.json({ detail: "not available in this test" }, { status: 404 });
}

function enabledChangeControls(root: HTMLElement, route: string): string[] {
  const allowed = [...(readerMay["*"] ?? []), ...(readerMay[route] ?? []), ...(stillShown[route] ?? [])];
  return Array.from(root.querySelectorAll<HTMLElement>("main button, main [role=button], main a[role=button]"))
    .filter((element) => !(element as HTMLButtonElement).disabled && element.getAttribute("aria-disabled") !== "true")
    .map((element) => (element.getAttribute("aria-label") ?? element.textContent ?? "").replace(/\s+/g, " ").trim())
    .filter((name) => changeWords.test(name) && !allowed.some((pattern) => pattern.test(name)));
}

describe("a reader sees no control that ends in a refusal", () => {
  beforeEach(() => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => answer(typeof input === "string" ? input : input instanceof URL ? input.pathname : input.url)),
    );
  });
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it.each(routes)(
    "%s",
    async (route) => {
      const view = render(
        <ThemeProvider>
          <IntlProvider initialLocale="en-US">
            <AuthProvider>
              <ToastProvider>
                <AppQueryProvider>
                  <MemoryRouter initialEntries={[route]}>
                    <AppRoutes />
                  </MemoryRouter>
                </AppQueryProvider>
              </ToastProvider>
            </AuthProvider>
          </IntlProvider>
        </ThemeProvider>,
      );
      // Wait for the page itself, not the frame that is drawn while it loads: one main landmark that is
      // no longer busy, with a heading in it.
      await waitFor(
        () => {
          expect(view.container.querySelector("main [aria-busy=true], main[aria-busy=true]")).toBeNull();
          expect(view.container.querySelector("main h1")).not.toBeNull();
        },
        { timeout: 60_000 },
      );
      // Let the page finish its first reads so that its header and empty states are drawn.
      await new Promise((resolve) => setTimeout(resolve, 1500));
      expect(view.container.querySelectorAll("main"), `${route}: one main landmark`).toHaveLength(1);
      expect(view.container.querySelectorAll("main h1"), `${route}: one main heading`).toHaveLength(1);
      expect(enabledChangeControls(view.container, route), `${route}: a reader can press these, and the server would refuse`).toEqual([]);
    },
    180_000,
  );
});
