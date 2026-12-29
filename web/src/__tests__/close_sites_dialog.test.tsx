import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { IntlProvider } from "@/i18n/I18nProvider";
import { ApiError } from "@/lib/apiTransport";
import type { IdentityCloseResult } from "@/lib/api";
import { CloseSitesDialog } from "@/pages/identities/CloseSitesDialog";

const { close } = vi.hoisted(() => ({ close: vi.fn() }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, closeIdentities: close } };
});

const item = (name: string, result: IdentityCloseResult["items"][number]["result"], extra: Partial<IdentityCloseResult["items"][number]> = {}) => ({
  identity_id: `id-${name}`,
  name,
  state: "deployed",
  result,
  steps: ["Renewal stops."],
  yours: ["Remove the site from the configuration of its web server."],
  ...extra,
});

function show(sites = [{ id: "id-a.example.test", name: "a.example.test" }]) {
  const onChanged = vi.fn();
  render(
    <MemoryRouter>
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <CloseSitesDialog sites={sites} onClose={() => undefined} onChanged={onChanged} />
      </IntlProvider>
    </MemoryRouter>,
  );
  return onChanged;
}

describe("closing sites", () => {
  beforeEach(() => {
    cleanup();
    close.mockReset();
  });

  it("previews first, then closes with the same request and shows each site", async () => {
    close.mockResolvedValueOnce({
      preview: true,
      approval_required: false,
      items: [item("a.example.test", "would_close"), item("b.example.test", "cannot_close", { steps: [], yours: [], detail: "Nothing was issued yet." })],
    });
    const onChanged = show([
      { id: "id-a.example.test", name: "a.example.test" },
      { id: "id-b.example.test", name: "b.example.test" },
    ]);
    expect(await screen.findByText("Nothing was issued yet.")).toBeInTheDocument();
    expect(close.mock.calls[0][0]).toMatchObject({ preview: true });
    expect(screen.getByText("Remove the site from the configuration of its web server.", { selector: "li" })).toBeInTheDocument();
    close.mockResolvedValueOnce({ preview: false, approval_required: false, items: [item("a.example.test", "closed")] });
    await userEvent.setup().click(screen.getByRole("button", { name: "Take 1 site out of service" }));
    expect(await screen.findByText("is closed")).toBeInTheDocument();
    expect(close.mock.calls[1][0]).toEqual({ identity_ids: ["id-a.example.test", "id-b.example.test"] });
    expect(onChanged).toHaveBeenCalled();
  });

  it("says that a second person approves and finishes with the same key", async () => {
    close.mockResolvedValueOnce({ preview: true, approval_required: true, items: [item("a.example.test", "would_close")] });
    show();
    expect(await screen.findByText(/One other person approves the revocation first/)).toBeInTheDocument();
    close.mockRejectedValueOnce(
      new ApiError(
        403,
        JSON.stringify({ code: "certificate_approval_required", approval_request_id: "7c81bd64-ab42-4779-8c3d-a6ed2743cdee", approval_status: "pending" }),
      ),
    );
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Take 1 site out of service" }));
    expect(await screen.findByRole("link", { name: "Open the approval request" })).toBeInTheDocument();
    close.mockResolvedValueOnce({ preview: false, approval_required: true, items: [item("a.example.test", "closed")] });
    await user.click(screen.getByRole("button", { name: "Finish closing" }));
    await waitFor(() => expect(close).toHaveBeenCalledTimes(3));
    expect(close.mock.calls[2][1]).toBe(close.mock.calls[1][1]);
    expect(close.mock.calls[1][1]).not.toBe(close.mock.calls[0][1]);
  });
});
