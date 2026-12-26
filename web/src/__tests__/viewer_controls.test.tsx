import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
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
  const allowed = [...(readerMay["*"] ?? []), ...(readerMay[route] ?? [])];
  return Array.from(root.querySelectorAll<HTMLElement>("main button, main [role=button], main a[role=button]"))
    .filter((element) => !(element as HTMLButtonElement).disabled && element.getAttribute("aria-disabled") !== "true")
    .map((element) => (element.getAttribute("aria-label") ?? element.textContent ?? "").replace(/\s+/g, " ").trim())
    .filter((name) => changeWords.test(name) && !allowed.some((pattern) => pattern.test(name)));
}

function renderRoute(route: string) {
  return render(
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
      const view = renderRoute(route);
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

// The certificates page has no data above, so its row actions and dialogs never show. Here it
// has one certificate, and each dialog of the page is opened the way a reader would.
describe("a reader is offered no change in the dialogs of the certificates page", () => {
  const certificate = {
    id: "leaf-1",
    tenant_id: "tenant-1",
    subject: "CN=reader.example.test",
    fingerprint: "aa11",
    status: "active",
    sans: [],
    identity_ids: [],
    not_after: "2030-01-01T00:00:00Z",
  };
  beforeEach(() => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.pathname : input.url;
        const path = new URL(url, "http://reader.test").pathname;
        if (path === "/api/v1/certificates") return Response.json({ items: [certificate], next_cursor: "" });
        if (path === "/api/v1/certificates/leaf-1") return Response.json(certificate);
        return answer(url);
      }),
    );
  });
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  // Every button of the page, inside its dialogs and drawers too.
  const offered = () =>
    Array.from(
      document.body.querySelectorAll<HTMLButtonElement>("main :is(button, [role=button]), :is([role=dialog], [role=alertdialog]) :is(button, [role=button])"),
    )
      .filter((element) => !element.disabled && element.getAttribute("aria-disabled") !== "true")
      .map((element) => (element.getAttribute("aria-label") ?? element.textContent ?? "").replace(/\s+/g, " ").trim())
      .filter((name) => (changeWords.test(name) && !(readerMay["*"] ?? []).some((pattern) => pattern.test(name))) || /^submit to ct$/i.test(name));

  it("import, selection and detail", async () => {
    renderRoute("/certificates");
    fireEvent.click(await screen.findByRole("button", { name: "View" }, { timeout: 60_000 }));
    await screen.findByRole("dialog", { name: "Certificate details" });
    await new Promise((resolve) => setTimeout(resolve, 1500));
    expect(offered(), "certificate details").toEqual([]);
    cleanup();

    renderRoute("/certificates");
    await screen.findByRole("button", { name: "View" }, { timeout: 60_000 });
    fireEvent.click(screen.getByRole("checkbox", { name: /^select .*reader\.example\.test$/i }));
    await new Promise((resolve) => setTimeout(resolve, 500));
    expect(offered(), "selected rows").toEqual([]);
    cleanup();

    renderRoute("/certificates?import=new");
    await screen.findByRole("dialog", {}, { timeout: 60_000 });
    await new Promise((resolve) => setTimeout(resolve, 1500));
    expect(offered(), "import dialog").toEqual([]);
    cleanup();

    renderRoute("/certificates?tab=crlct&certificate_id=leaf-1");
    await screen.findByRole("heading", { name: /certificate transparency/i }, { timeout: 60_000 });
    expect(offered(), "certificate transparency").toEqual([]);
  }, 180_000);
});
