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

const requestA = "7c81bd64-ab42-4779-8c3d-a6ed2743cdee";
const requestB = "fb37423f-e758-4a4c-a6c6-307bf7c9fbb6";
const requestC = "36263105-a633-4173-bc53-71ba25c5acc7";
const approvalError = (id: string, status = "pending") =>
  new ApiError(
    403,
    JSON.stringify({ code: status === "denied" ? "approval_denied" : "certificate_approval_required", approval_request_id: id, approval_status: status }),
  );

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

  it("keeps the same review and command through a pending retry and success", async () => {
    close.mockResolvedValueOnce({ preview: true, approval_required: true, items: [item("a.example.test", "would_close")] });
    const onChanged = show();
    expect(await screen.findByText(/One other person approves the revocation first/)).toBeInTheDocument();
    close.mockRejectedValueOnce(approvalError(requestA)).mockRejectedValueOnce(approvalError(requestA));
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Take 1 site out of service" }));
    expect(await screen.findByRole("link", { name: "Open the approval request" })).toHaveAttribute("href", `/approvals?request=${requestA}`);
    expect(screen.getByText(/After that request is approved, choose Finish closing/)).toBeInTheDocument();
    expect(screen.queryByText(/Finish revocation/)).not.toBeInTheDocument();
    expect(screen.queryByText(/A new review is needed/)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Finish closing" }));
    await waitFor(() => expect(close).toHaveBeenCalledTimes(3));
    expect(screen.getByRole("link", { name: "Open the approval request" })).toHaveAttribute("href", `/approvals?request=${requestA}`);
    expect(screen.queryByText(/A new review is needed/)).not.toBeInTheDocument();
    expect(onChanged).not.toHaveBeenCalled();
    close.mockResolvedValueOnce({ preview: false, approval_required: true, items: [item("a.example.test", "closed")] });
    await user.click(screen.getByRole("button", { name: "Finish closing" }));
    expect(await screen.findByText("is closed")).toBeInTheDocument();
    expect(onChanged).toHaveBeenCalledTimes(1);
    for (const call of close.mock.calls.slice(1)) {
      expect(call[0]).toEqual({ identity_ids: ["id-a.example.test"] });
      expect(call[1]).toBe(close.mock.calls[1][1]);
    }
    expect(close.mock.calls[1][1]).not.toBe(close.mock.calls[0][1]);
    expect(screen.queryByText(/A new review is needed/)).not.toBeInTheDocument();
  });

  it("names a changed review without closing sites or changing their ordered command", async () => {
    close.mockResolvedValueOnce({
      preview: true,
      approval_required: true,
      items: [item("a.example.test", "would_close"), item("b.example.test", "would_close")],
    });
    const onChanged = show([
      { id: "id-b.example.test", name: "b.example.test" },
      { id: "id-a.example.test", name: "a.example.test" },
    ]);
    const user = userEvent.setup();
    await screen.findByText(/One other person approves the revocation first/);
    close.mockRejectedValueOnce(approvalError(requestA));
    await user.click(screen.getByRole("button", { name: "Take 2 sites out of service" }));
    expect(await screen.findByRole("link", { name: "Open the approval request" })).toHaveAttribute("href", `/approvals?request=${requestA}`);
    expect(screen.queryByText(/A new review is needed/)).not.toBeInTheDocument();
    close.mockRejectedValueOnce(approvalError(requestB));
    await user.click(screen.getByRole("button", { name: "Finish closing" }));
    expect(await screen.findByText(/A new review is needed before these sites can close/)).toHaveTextContent(/earlier review does not cover this attempt/);
    expect(screen.getByRole("link", { name: "Open the approval request" })).toHaveAttribute("href", `/approvals?request=${requestB}`);
    expect(screen.queryByRole("link", { name: "Open the approval request" })).not.toHaveAttribute("href", `/approvals?request=${requestA}`);
    expect(screen.queryByText("is closed")).not.toBeInTheDocument();
    expect(screen.queryByText(/Finish revocation/)).not.toBeInTheDocument();
    expect(onChanged).not.toHaveBeenCalled();
    close.mockRejectedValueOnce(approvalError(requestB));
    await user.click(screen.getByRole("button", { name: "Finish closing" }));
    await waitFor(() => expect(close).toHaveBeenCalledTimes(4));
    expect(screen.getByText(/A new review is needed/)).toBeInTheDocument();
    expect(screen.getAllByText("will be closed")).toHaveLength(2);
    expect(onChanged).not.toHaveBeenCalled();
    expect(close.mock.calls[0][0]).toEqual({ identity_ids: ["id-a.example.test", "id-b.example.test"], preview: true });
    for (const call of close.mock.calls.slice(1)) {
      expect(call[0]).toEqual({ identity_ids: ["id-b.example.test", "id-a.example.test"] });
      expect(call[1]).toBe(close.mock.calls[1][1]);
    }
    expect(close.mock.calls[1][1]).toEqual(expect.any(String));
    expect(close.mock.calls[1][1]).not.toBe("");
  });

  it.each(["denied", "expired"])("resets an ended %s review explicitly before starting a fresh command", async (status) => {
    close.mockResolvedValueOnce({ preview: true, approval_required: true, items: [item("a.example.test", "would_close")] });
    const onChanged = show();
    const user = userEvent.setup();
    await screen.findByText(/One other person approves the revocation first/);
    close.mockRejectedValueOnce(approvalError(requestA));
    await user.click(screen.getByRole("button", { name: "Take 1 site out of service" }));
    await screen.findByRole("link", { name: "Open the approval request" });
    close.mockRejectedValueOnce(approvalError(requestB));
    await user.click(screen.getByRole("button", { name: "Finish closing" }));
    await screen.findByText(/A new review is needed/);
    close.mockRejectedValueOnce(approvalError(requestB, status));
    await user.click(screen.getByRole("button", { name: "Finish closing" }));
    expect(await screen.findByText(/This approval request ended without permission to close the sites/)).toBeInTheDocument();
    expect(screen.queryByText(/A new review is needed/)).not.toBeInTheDocument();
    expect(onChanged).not.toHaveBeenCalled();
    const endedKey = close.mock.calls[1][1];
    for (const call of close.mock.calls.slice(1)) expect(call[1]).toBe(endedKey);
    await user.click(screen.getByRole("button", { name: "Ask again" }));
    expect(screen.queryByRole("link", { name: "Open the approval request" })).not.toBeInTheDocument();
    expect(screen.queryByText(/This approval request ended/)).not.toBeInTheDocument();
    expect(close).toHaveBeenCalledTimes(4);
    close.mockRejectedValueOnce(approvalError(requestC));
    await user.click(screen.getByRole("button", { name: "Take 1 site out of service" }));
    expect(await screen.findByRole("link", { name: "Open the approval request" })).toHaveAttribute("href", `/approvals?request=${requestC}`);
    expect(screen.queryByText(/A new review is needed/)).not.toBeInTheDocument();
    expect(close.mock.calls[4][1]).not.toBe(endedKey);
    expect(close.mock.calls[4][0]).toEqual({ identity_ids: ["id-a.example.test"] });
    expect(onChanged).not.toHaveBeenCalled();
    close.mockResolvedValueOnce({ preview: false, approval_required: true, items: [item("a.example.test", "closed")] });
    await user.click(screen.getByRole("button", { name: "Finish closing" }));
    expect(await screen.findByText("is closed")).toBeInTheDocument();
    expect(close.mock.calls[5][1]).toBe(close.mock.calls[4][1]);
    expect(onChanged).toHaveBeenCalledTimes(1);
  });
});
