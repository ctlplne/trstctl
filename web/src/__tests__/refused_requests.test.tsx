import { cleanup, render, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "@/App";
import { AuthProvider } from "@/auth/AuthProvider";
import { ThemeProvider } from "@/components/ThemeProvider";
import { ToastProvider } from "@/components/ToastProvider";
import { IntlProvider } from "@/i18n/I18nProvider";
import { req } from "@/lib/apiTransport";
import { appRoutePaths } from "@/lib/navigation";
import { AppQueryProvider } from "@/lib/query";

// Every request of every page is refused. A page that draws nothing about it leaves the reader
// to guess whether there is nothing to see or whether they may not see it.
const refusal = {
  status: 403,
  title: "Forbidden",
  detail: "forbidden: requires certs:request for this resource.",
  code: "problem.auth.permission_required",
  required_permission: "certs:request",
  suggested_role: "ra-officer",
  permission_summary: "ask for a certificate",
};
const plain = "Your role does not let you ask for a certificate. Ask a tenant administrator for the Registration authority role.";

// The notice about the unread list of capabilities stands above every page, so it is no word of
// the page about its own requests.
function pageText(container: HTMLElement): string {
  const main = container.querySelector("main")?.cloneNode(true) as HTMLElement;
  main?.querySelectorAll("[data-capability-route-state]").forEach((notice) => notice.remove());
  return main?.textContent ?? "";
}

// Addresses that ask the server for nothing of their own.
const asksNothing = new Set(["/platform"]);

const routes = appRoutePaths.filter((path) => !["/login", "/styleguide"].includes(path) && !asksNothing.has(path));

// What the frame around every page reads: the capability list, the unread alerts, the notices above
// the page and whether Product help is on. Each shows nothing when it is refused, by design.
const frameReads = new Set(["/api/v1/capabilities", "/api/v1/notifications", "/api/v1/platform/restore-notice", "/api/v1/ai/status"]);

const refused: string[] = [];
function answer(url: string): Response {
  const path = new URL(url, "http://console.test").pathname;
  if (path === "/auth/me") {
    return Response.json({ subject: "admin", tenant_id: "tenant-1", email: "a@example.test", roles: ["admin"], permissions: ["*"] });
  }
  if (path === "/auth/methods") return Response.json({ local: true, oidc: false, saml: false, ldap: false });
  if (!frameReads.has(path)) refused.push(path);
  return Response.json(refusal, { status: 403 });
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

beforeEach(() => {
  refused.length = 0;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) => answer(typeof input === "string" ? input : input instanceof URL ? input.href : input.url)),
  );
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

// Words that a person reads as "this did not work" or "you may not".
const saysSo = /does not let you|permission denied|unavailable|could not|not been confirmed|is unknown|cannot read/i;

describe("a refused page says so", () => {
  it.each(routes)(
    "%s",
    async (route) => {
      const view = renderRoute(route);
      await waitFor(
        () => {
          expect(view.container.querySelector("main h1")).not.toBeNull();
          expect(view.container.querySelector("main [aria-busy=true], main[aria-busy=true]")).toBeNull();
        },
        { timeout: 60_000 },
      );
      await new Promise((resolve) => setTimeout(resolve, 2500));
      if (refused.length === 0) return;
      expect(pageText(view.container), `${route}: refused ${[...new Set(refused)].join(" ")}`).toMatch(saysSo);
    },
    180_000,
  );
});

describe("a refused action says so", () => {
  it("in role words, not in the server's right names", async () => {
    renderRoute("/platform");
    await expect(req("/api/v1/managed-keys/preview", { method: "POST", body: "{}" })).rejects.toThrow(plain);
    await waitFor(() => expect(document.body.textContent).toContain(plain));
  }, 60_000);
});
