// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { render, screen, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { AuthProvider } from "@/auth/AuthProvider";
import { AppShell } from "@/components/AppShell";
import { ThemeProvider } from "@/components/ThemeProvider";
import { IntlProvider } from "@/i18n/I18nProvider";
import { messages } from "@/i18n/messages";
import { paidConsole } from "..";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    me: vi.fn().mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1", email: "u@example.test" }),
    authMethods: vi.fn().mockResolvedValue({ oidc: true, saml: false, ldap: false }),
    logout: vi.fn(),
  },
}));

vi.mock("@/lib/bootstrapApi", async (original) => ({ ...(await original<typeof import("@/lib/bootstrapApi")>()), bootstrapApi: apiMock }));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api: apiMock }));

async function menuAt(path: string) {
  const view = render(
    <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter initialEntries={[path]}>
            <Routes>
              <Route element={<AppShell />}>
                <Route path="*" element={<h1>Page</h1>} />
              </Route>
            </Routes>
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    </IntlProvider>,
  );
  await screen.findByText("u@example.test");
  const links = within(screen.getAllByRole("navigation").at(-1) ?? document.body).queryAllByRole("link");
  const rows = links.map((link) => link.getAttribute("href"));
  const current = links.filter((link) => link.getAttribute("aria-current") === "page").map((link) => link.getAttribute("href"));
  view.unmount();
  return { rows, current };
}

// The menu renders before the paid catalog loads, so a paid menu label that is
// not a Core sentence breaks every page that shows the menu.
describe("the paid menu entries", () => {
  it("are labelled by Core sentences", () => {
    expect(paidConsole.navigation.length).toBeGreaterThan(0);
    for (const entry of paidConsole.navigation) expect(Object.keys(messages)).toContain(entry.item.labelKey);
  });

  it("take room in the menu only while the page they belong to is open", async () => {
    const below = paidConsole.navigation.map((entry) => entry.item).filter((item) => item.under);
    expect(below.length).toBeGreaterThan(0);
    const elsewhere = await menuAt("/trust-operations");
    for (const item of below) {
      expect(elsewhere.rows).not.toContain(item.to);
      const parent = await menuAt(item.under ?? "");
      expect(parent.rows).toContain(item.to);
      expect(parent.current).toEqual([item.under]);
      const own = await menuAt(item.to);
      expect(own.rows).toEqual(expect.arrayContaining([item.under, item.to]));
      expect(own.current).toEqual([item.to]);
    }
  });
});
