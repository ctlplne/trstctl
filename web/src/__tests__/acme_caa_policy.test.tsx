import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { RbacProvider } from "@/components/rbac";
import { ApiError } from "@/lib/api";
import { AppQueryProvider } from "@/lib/query";
import { ACMECAAPolicyPanel } from "@/pages/protocols/ACMECAAPolicyPanel";

const { getMock, putMock } = vi.hoisted(() => ({ getMock: vi.fn(), putMock: vi.fn() }));
vi.mock("@/lib/acmeCAAPolicyApi", () => ({ getACMECAAPolicy: getMock, putACMECAAPolicy: putMock }));

const guidance = "With an issuer set, every ACME order in this tenant is checked against live CAA records just before it is finalized.";
const off = { enforced: false, issuer_domain: "", guidance };
const on = { enforced: true, issuer_domain: "ca.example.com", guidance, set_by: "admin@example.com", set_at: "2026-12-01T10:00:00Z" };

function mount(permissions: string[] = ["issuers:read", "issuers:write"]) {
  return render(
    <RbacProvider permissions={permissions}>
      <AppQueryProvider>
        <ACMECAAPolicyPanel />
      </AppQueryProvider>
    </RbacProvider>,
  );
}

beforeEach(() => {
  getMock.mockReset();
  putMock.mockReset();
});

describe("ACME CAA issuer setting", () => {
  it("states what the check does and what happens to an order that does not match", async () => {
    getMock.mockResolvedValue(on);
    mount();
    expect(await screen.findByText("Checking every order against ca.example.com")).toBeInTheDocument();
    expect(screen.getByText(/the order is refused with the ACME caa error/i)).toBeInTheDocument();
    expect(screen.getByText(/Set by admin@example.com/)).toBeInTheDocument();
    expect(screen.getByLabelText("Issuer name")).toHaveValue("ca.example.com");
  });

  it("reviews the change before it is sent and sends it once with one key", async () => {
    const user = userEvent.setup();
    getMock.mockResolvedValue(off);
    putMock.mockResolvedValue({ ...on, issuer_domain: "ca.example.com" });
    mount();
    const field = await screen.findByLabelText("Issuer name");
    expect(screen.getByRole("button", { name: "Review turning it off" })).toBeDisabled();
    await user.type(field, "CA.Example.com");
    await user.click(screen.getByRole("button", { name: "Review change" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/refused unless its names have no CAA record, or the records allow ca\.example\.com/)).toBeInTheDocument();
    expect(putMock).not.toHaveBeenCalled();
    await user.dblClick(within(dialog).getByRole("button", { name: "Set the issuer" }));
    await waitFor(() => expect(putMock).toHaveBeenCalledTimes(1));
    expect(putMock).toHaveBeenCalledWith({ issuer_domain: "ca.example.com" }, expect.any(String));
    expect(await screen.findByText("Orders are now checked against ca.example.com.")).toBeInTheDocument();
    expect(screen.getByText("Checking every order against ca.example.com")).toBeInTheDocument();
  });

  it("turns the check off with an empty name after a review", async () => {
    const user = userEvent.setup();
    getMock.mockResolvedValue(on);
    putMock.mockResolvedValue(off);
    mount();
    const field = await screen.findByLabelText("Issuer name");
    await user.clear(field);
    await user.click(screen.getByRole("button", { name: "Review turning it off" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/no tenant-wide CAA check runs/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Turn the check off" }));
    await waitFor(() => expect(putMock).toHaveBeenCalledWith({ issuer_domain: "" }, expect.any(String)));
    expect(await screen.findByText("The tenant-wide CAA check is off.")).toBeInTheDocument();
  });

  it("shows the server's refusal in the review and keeps the key for a retry", async () => {
    const user = userEvent.setup();
    getMock.mockResolvedValue(off);
    putMock.mockRejectedValueOnce(new ApiError(400, JSON.stringify({ detail: "issuer_domain must be a DNS name" })));
    putMock.mockResolvedValueOnce(on);
    mount();
    await user.type(await screen.findByLabelText("Issuer name"), "ca.example.com");
    await user.click(screen.getByRole("button", { name: "Review change" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Set the issuer" }));
    expect(await within(dialog).findByText(/issuer_domain must be a DNS name/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Set the issuer" }));
    await waitFor(() => expect(putMock).toHaveBeenCalledTimes(2));
    expect(putMock.mock.calls[1][1]).toBe(putMock.mock.calls[0][1]);
  });

  it("refuses an obviously wrong name before asking the server", async () => {
    const user = userEvent.setup();
    getMock.mockResolvedValue(off);
    mount();
    await user.type(await screen.findByLabelText("Issuer name"), "https://ca.example.com");
    expect(screen.getByText("Enter a name only, with no spaces and no https://.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Review change" })).toBeDisabled();
  });

  it("shows the setting read-only without issuers:write", async () => {
    getMock.mockResolvedValue(on);
    mount(["issuers:read"]);
    expect(await screen.findByText("Checking every order against ca.example.com")).toBeInTheDocument();
    expect(screen.getByText(/needs the issuers:write permission/)).toBeInTheDocument();
    expect(screen.queryByLabelText("Issuer name")).not.toBeInTheDocument();
  });

  it("says so when the read is refused", async () => {
    getMock.mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "forbidden" })));
    mount();
    expect(await screen.findByText(/needs the issuers:read permission/)).toBeInTheDocument();
    expect(screen.getByText("Permission denied")).toBeInTheDocument();
  });

  it("does not read at all without issuers:read", () => {
    mount([]);
    expect(getMock).not.toHaveBeenCalled();
    expect(screen.getByText(/needs the issuers:read permission/)).toBeInTheDocument();
  });

  it("tells a switched-off ACME server from a failure", async () => {
    getMock.mockRejectedValue(new ApiError(503, JSON.stringify({ detail: "acme is not configured" })));
    mount();
    expect(await screen.findByText("The ACME server is not switched on")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows a failed read as an error", async () => {
    getMock.mockRejectedValue(new ApiError(500, JSON.stringify({ detail: "database unavailable" })));
    mount();
    expect(await screen.findByText("Could not load the CAA setting")).toBeInTheDocument();
  });

  it("has no accessibility violations", async () => {
    getMock.mockResolvedValue(on);
    const user = userEvent.setup();
    const view = mount();
    await screen.findByText("Checking every order against ca.example.com");
    expect(await axe(view.container)).toHaveNoViolations();
    await user.clear(screen.getByLabelText("Issuer name"));
    await user.click(screen.getByRole("button", { name: "Review turning it off" }));
    expect(await axe(await screen.findByRole("dialog"))).toHaveNoViolations();
  });
});
