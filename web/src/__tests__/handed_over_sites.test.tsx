import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { IntlProvider } from "@/i18n/I18nProvider";
import { ApiError } from "@/lib/api";
import { AppQueryProvider } from "@/lib/query";
import { HandedOverSites } from "@/pages/identities/HandedOverSites";

const { apiMock } = vi.hoisted(() => ({ apiMock: { handedOverIdentities: vi.fn() } }));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: apiMock };
});

function renderSites() {
  return render(
    <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
      <AppQueryProvider>
        <HandedOverSites />
      </AppQueryProvider>
    </IntlProvider>,
  );
}

describe("handed-over sites", () => {
  beforeEach(() => {
    apiMock.handedOverIdentities.mockReset();
  });

  it("says who took each site, when, and what they were given", async () => {
    apiMock.handedOverIdentities.mockResolvedValue({
      items: [
        {
          identity_id: "11111111-1111-4111-8111-111111111111",
          name: "shop.example.test",
          state: "handed_over",
          handed_to: "Web hosting team",
          handed_over_at: "2026-12-20T09:30:00Z",
          certificate: { serial: "0A:1B", fingerprint: "ab", issuer: "CN=Example Issuing CA", dns_names: [], not_after: "2027-02-01T00:00:00Z" },
          owner: { name: "Retail" },
          destination: { name: "lab/shop", connector: "nginx", agent: "web-01", files: { cert_path: "/etc/nginx/shop.crt" } },
        },
      ],
    });
    const user = userEvent.setup();
    renderSites();
    // Nothing is read before somebody opens the list.
    expect(apiMock.handedOverIdentities).not.toHaveBeenCalled();
    await user.click(screen.getByText("Handed-over sites"));
    const site = (await screen.findByText("shop.example.test")).closest("li")!;
    expect(within(site).getByText(/Taken by Web hosting team on .*2026/)).toBeInTheDocument();
    expect(within(site).getByText(/Certificate 0A:1B, issued by CN=Example Issuing CA, valid until .*2027/)).toBeInTheDocument();
    expect(within(site).getByText("Owner: Retail")).toBeInTheDocument();
    expect(within(site).getByText("cert_path: /etc/nginx/shop.crt")).toBeInTheDocument();
  });

  it("says when there is none", async () => {
    apiMock.handedOverIdentities.mockResolvedValue({ items: [] });
    const user = userEvent.setup();
    renderSites();
    await user.click(screen.getByText("Handed-over sites"));
    expect(await screen.findByText("No site has been handed over.")).toBeInTheDocument();
  });

  it("says when the list could not be read", async () => {
    apiMock.handedOverIdentities.mockRejectedValue(new ApiError(503, JSON.stringify({ detail: "The database does not answer." })));
    const user = userEvent.setup();
    renderSites();
    await user.click(screen.getByText("Handed-over sites"));
    expect(await screen.findByText("The handed-over sites could not be read", undefined, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.queryByText("No site has been handed over.")).not.toBeInTheDocument();
  });
});
