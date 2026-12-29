import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { TicketsPanel } from "@/components/TicketsPanel";

const { perms, mocks } = vi.hoisted(() => ({
  perms: { allowed: new Set<string>() },
  mocks: { listTickets: vi.fn(), closeTicket: vi.fn() },
}));

vi.mock("@/components/rbac", () => ({ useCan: (permission: string) => perms.allowed.has(permission) }));
vi.mock("@/lib/heldActionsApi", async (original) => ({ ...(await original<typeof import("@/lib/heldActionsApi")>()), ...mocks }));

const ticket = {
  id: "t-1",
  system: "jira",
  status: "open",
  number: "SEC-7",
  state: "To Do",
  summary: "trstctl: Certificate expiring: CN=pay.example.test",
  opened_at: "2026-12-23T08:00:00Z",
  updated_at: "2026-12-23T09:00:00Z",
};

describe("tickets of a certificate", () => {
  beforeEach(() => {
    perms.allowed = new Set(["incidents:read", "incidents:write"]);
    for (const mock of Object.values(mocks)) mock.mockReset();
    mocks.listTickets.mockResolvedValue({ items: [ticket] });
  });

  it("shows number and state and closes the ticket with a reason", async () => {
    const user = userEvent.setup();
    mocks.closeTicket.mockResolvedValue({});
    render(<TicketsPanel certificateId="cert-1" />);
    expect(await screen.findByText("Jira SEC-7")).toBeInTheDocument();
    expect(screen.getByText(/State in the ticket system: To Do/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Close ticket SEC-7" }));
    await user.type(screen.getByRole("textbox", { name: /Reason/ }), "Replaced it.");
    await user.click(screen.getByRole("button", { name: "Close SEC-7" }));
    await waitFor(() => expect(mocks.closeTicket).toHaveBeenCalledWith("t-1", { reason: "Replaced it." }, expect.any(String)));
    await waitFor(() => expect(mocks.listTickets).toHaveBeenCalledTimes(2));
  });

  it("lists every ticket where no certificate or incident is named", async () => {
    render(<TicketsPanel />);
    expect(await screen.findByText("Jira SEC-7")).toBeInTheDocument();
    expect(mocks.listTickets).toHaveBeenCalledWith({ certificateId: undefined, incidentId: undefined }, expect.anything());
  });

  it("gives no close button without the right to close", async () => {
    perms.allowed = new Set(["incidents:read"]);
    render(<TicketsPanel certificateId="cert-1" />);
    expect(await screen.findByText("Jira SEC-7")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Close ticket/ })).not.toBeInTheDocument();
  });

  it("asks for nothing without the right to read", () => {
    perms.allowed = new Set();
    const { container } = render(<TicketsPanel certificateId="cert-1" />);
    expect(container).toBeEmptyDOMElement();
    expect(mocks.listTickets).not.toHaveBeenCalled();
  });
});
