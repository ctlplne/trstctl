import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { IntlProvider } from "@/i18n/I18nProvider";
import { ApiError } from "@/lib/api";
import { MemoryRouter } from "react-router-dom";
import { HandOverDialog } from "@/pages/identities/HandOverDialog";
import { AppQueryProvider } from "@/lib/query";
import { HandedOverSites } from "@/pages/identities/HandedOverSites";

const { apiMock } = vi.hoisted(() => ({ apiMock: { handedOverIdentities: vi.fn(), takeBackIdentities: vi.fn(), handOverIdentities: vi.fn() } }));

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
    apiMock.takeBackIdentities.mockReset();
    apiMock.handOverIdentities.mockReset();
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

  it("takes a site back after saying what it does, and says when the list is cut", async () => {
    const id = "11111111-1111-4111-8111-111111111111";
    apiMock.handedOverIdentities.mockResolvedValue({ items: [{ identity_id: id, name: "shop.example.test", state: "handed_over" }], truncated: true });
    apiMock.takeBackIdentities.mockImplementation((input: { preview?: boolean }) =>
      Promise.resolve({
        preview: Boolean(input.preview),
        items: [{ identity_id: id, name: "shop.example.test", state: "handed_over", result: input.preview ? "would_take_back" : "taken_back" }],
      }),
    );
    const user = userEvent.setup();
    renderSites();
    await user.click(screen.getByText("Handed-over sites"));
    await user.click(await screen.findByRole("button", { name: "Take back" }));
    expect(screen.getByText(/The list ends at the newest 1,000/)).toBeInTheDocument();
    expect(await screen.findByText(/trstctl will renew and watch shop.example.test again/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Take back now" }));
    expect(await screen.findByText("Taken back. trstctl renews and watches this site again.")).toBeInTheDocument();
    expect(apiMock.takeBackIdentities).toHaveBeenLastCalledWith({ identity_ids: [id], preview: false }, expect.any(String));
  });

  it("waits for a second person and finishes the same request", async () => {
    const id = "11111111-1111-4111-8111-111111111111";
    const preview = { preview: true, approval_required: true, items: [{ identity_id: id, name: "shop", state: "deployed", result: "would_hand_over" }] };
    const waiting = JSON.stringify({
      code: "certificate_approval_required",
      approval_request_id: "22222222-2222-4222-8222-222222222222",
      approval_status: "pending",
    });
    apiMock.handOverIdentities
      .mockResolvedValueOnce(preview)
      .mockRejectedValueOnce(new ApiError(403, waiting))
      .mockResolvedValueOnce({ preview: false, approval_required: true, items: [{ ...preview.items[0], result: "handed_over" }] });
    const user = userEvent.setup();
    render(
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <MemoryRouter>
          <HandOverDialog sites={[{ id, name: "shop" }]} onClose={() => {}} onChanged={() => {}} />
        </MemoryRouter>
      </IntlProvider>,
    );
    await user.type(screen.getByLabelText("Who takes them"), "Web hosting team");
    await user.click(screen.getByRole("button", { name: "Review" }));
    expect(await screen.findByText(/One other person approves the hand-over first/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Hand over 1" }));
    expect(await screen.findByText(/A second person has to approve this hand-over/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Finish hand-over" }));
    expect(await screen.findByText("Handed over")).toBeInTheDocument();
    const keys = apiMock.handOverIdentities.mock.calls.slice(1).map((call) => call[1]);
    expect(keys[0]).toBe(keys[1]);
  });
});
