import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";
import { paidConsole } from "@paid-console";
import { afterEach, describe, expect, it } from "vitest";
import { CommandPalette } from "@/components/CommandPalette";
import { IntlProvider } from "@/i18n/I18nProvider";
import { consoleRoutePaths } from "@/lib/navigation";
import { pageWords, searchPlaces } from "@/lib/searchWords";

// What people type, and the place that answers it.
const questions: Array<[string, string]> = [
  ["consolidated cbom", "/estate"],
  ["multi-forest", "/adcs-forests"],
  ["cmdb reconciliation", "/cmdb-sync"],
  ["revoke", "/certificates?tab=crlct"],
  ["revocation", "/certificates?tab=crlct"],
  ["api token", "/admin/access"],
  ["access key", "/admin/access?task=keys"],
  ["who approved", "/approvals"],
  ["who approved", "/audit"],
  ["add person", "/admin/access"],
  ["certificate authority", "/ca-hierarchy"],
  ["dual control", "/policy"],
  ["expiring", "/certificates?expiry=30d"],
  ["expiring soon", "/certificates?expiry=30d"],
  ["failed deployment", "/connectors"],
  ["failed deployment", "/identities?attention=failed"],
  ["alert channel", "/notifications?view=channels"],
  ["channel", "/notifications?view=channels"],
  ["how do i revoke a certificate", "/certificates?tab=crlct"],
  ["break glass", "/admin/privileged-access?task=break-glass"],
  ["emergency access", "/admin/privileged-access"],
];

const user = { subject: "admin", tenant_id: "t", permissions: ["*"], roles: ["admin"] } as never;

function Where() {
  const location = useLocation();
  return <p data-testid="where">{location.pathname + location.search}</p>;
}

// Every address the query offers, found by pressing each result.
function offered(query: string): string[] {
  const addresses: string[] = [];
  for (let index = 0; ; index += 1) {
    render(
      <IntlProvider initialLocale="en-US">
        <MemoryRouter initialEntries={["/nowhere"]}>
          <CommandPalette open onClose={() => undefined} user={user} />
          <Where />
        </MemoryRouter>
      </IntlProvider>,
    );
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: query } });
    const results = within(screen.getByRole("dialog"))
      .queryAllByRole("button")
      .filter((button) => button.textContent?.endsWith("Enter"));
    const result = results[index];
    if (result) fireEvent.click(result);
    const address = screen.getByTestId("where").textContent ?? "";
    cleanup();
    if (!result) return addresses;
    addresses.push(address);
  }
}

describe("search answers questions", () => {
  afterEach(cleanup);

  it.each(questions)("%s finds %s", (query, address) => {
    expect(offered(query)).toContain(address);
  });

  it("has everyday words for every page", () => {
    // Pages that only the paid console adds are reached by their own names.
    const others = ["/login", "/styleguide", "/platform", ...paidConsole.routes.map((route) => route.path)];
    expect(consoleRoutePaths.filter((path) => !others.includes(path) && !pageWords[path])).toEqual([]);
  });

  it("lists every place once", () => {
    const addresses = searchPlaces.map((place) => place.to);
    expect(new Set(addresses).size).toBe(addresses.length);
  });

  it("offers a way on when nothing matches", () => {
    render(
      <IntlProvider initialLocale="en-US">
        <MemoryRouter>
          <CommandPalette open onClose={() => undefined} user={user} />
        </MemoryRouter>
      </IntlProvider>,
    );
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "zzzz-no-such-thing" } });
    fireEvent.click(screen.getByRole("button", { name: "Show every page" }));
    expect(screen.getByRole("button", { name: /^People and roles/ })).toBeInTheDocument();
  });
});
