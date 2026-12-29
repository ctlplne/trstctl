import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { MDMDevicesPanel } from "@/components/MDMDevicesPanel";
import { ApiError } from "@/lib/apiTransport";
import { AppQueryProvider } from "@/lib/query";

const { perms, mocks, apiMock } = vi.hoisted(() => ({
  perms: { allowed: new Set<string>(["certs:read", "certs:write"]) },
  mocks: { listMDMCheckIns: vi.fn(), requestMDMCheckInApproval: vi.fn(), executeMDMCheckIn: vi.fn() },
  apiMock: { mdmDevices: vi.fn(), mdmDeviceTrace: vi.fn(), mdmPollSchedules: vi.fn(), agents: vi.fn() },
}));

vi.mock("@/components/rbac", () => ({ useCan: (permission: string) => perms.allowed.has(permission) }));
vi.mock("@/lib/heldActionsApi", async (original) => ({ ...(await original<typeof import("@/lib/heldActionsApi")>()), ...mocks }));
vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

const approval = {
  mdm: "intune" as const,
  device_id: "dev-7",
  device_name: "laptop-7",
  reason: "profile renewed",
  approval_request_id: "ap-7",
  approval_intent_digest: "sha256:bb",
  status: "pending",
  required_approvals: 1,
  approval_count: 0,
  expires_at: "2026-12-25T08:00:00Z",
};
const checkIn = {
  id: "ci-1",
  mdm: "intune" as const,
  device_id: "dev-7",
  device_name: "laptop-7",
  reason: "profile renewed",
  approval_request_id: "ap-7",
  requested_by: "ops@example.test",
  status: "checked_in" as const,
  queued_at: "2026-12-23T08:00:00Z",
  checked_in_at: "2026-12-23T08:01:00Z",
};

function renderPanel() {
  return render(
    <MemoryRouter>
      <AppQueryProvider>
        <MDMDevicesPanel />
      </AppQueryProvider>
    </MemoryRouter>,
  );
}

describe("asking a device to check in with its MDM", () => {
  beforeEach(() => {
    perms.allowed = new Set(["certs:read", "certs:write"]);
    for (const mock of [...Object.values(mocks), ...Object.values(apiMock)]) mock.mockReset();
    apiMock.mdmDevices.mockResolvedValue({
      items: [{ mdm: "intune", mdm_device_id: "dev-7", device_name: "laptop-7", install_state: "ok" }],
      failed: 0,
      unobserved: 0,
      renewal_at_risk: 0,
      guidance: "",
    });
    apiMock.mdmPollSchedules.mockResolvedValue({ items: [], guidance: "" });
    apiMock.agents.mockResolvedValue([]);
    mocks.listMDMCheckIns.mockResolvedValue({ items: [] });
  });

  it("says no device was asked yet", async () => {
    renderPanel();
    expect(await screen.findByText("No device was asked to check in yet.")).toBeInTheDocument();
  });

  it("lists each check-in with what the MDM answered", async () => {
    mocks.listMDMCheckIns.mockResolvedValue({
      items: [checkIn, { ...checkIn, id: "ci-2", status: "failed", failure: "Intune refused the sync." }],
    });
    renderPanel();
    const table = await screen.findByRole("table", { name: "Check-ins of Intune" });
    expect(within(table).getByText(/The MDM accepted the check-in/)).toBeInTheDocument();
    expect(within(table).getByText("Intune refused the sync.")).toBeInTheDocument();
  });

  it("shows an error when the check-ins cannot be loaded", async () => {
    mocks.listMDMCheckIns.mockRejectedValue(new ApiError(500, JSON.stringify({ status: 500, detail: "store down" })));
    renderPanel();
    expect(await screen.findByText("The check-ins could not be loaded.", { selector: "p" })).toBeInTheDocument();
  });

  it("asks for approval, waits for a second person, then runs the check-in", async () => {
    const user = userEvent.setup();
    mocks.requestMDMCheckInApproval.mockResolvedValue(approval);
    mocks.executeMDMCheckIn
      .mockRejectedValueOnce(new ApiError(409, JSON.stringify({ status: 409, detail: "not approved" })))
      .mockResolvedValueOnce({ ...checkIn, status: "queued" });
    renderPanel();
    await user.click(await screen.findByRole("button", { name: "Ask laptop-7 to check in now" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByRole("textbox", { name: /Reason for the reviewer/ }), "profile renewed");
    await user.click(within(dialog).getByRole("button", { name: "Ask for approval" }));
    await waitFor(() => expect(mocks.requestMDMCheckInApproval).toHaveBeenCalledWith("intune", "dev-7", { reason: "profile renewed" }, expect.any(String)));
    expect(await within(dialog).findByText(/Waiting for an approval: 0 of 1 so far./)).toBeInTheDocument();
    expect(within(dialog).getByRole("link", { name: "Open approval requests" })).toHaveAttribute("href", "/approvals");

    await user.click(within(dialog).getByRole("button", { name: "Check in laptop-7 now" }));
    expect(await within(dialog).findByText(/This is not approved yet/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Check in laptop-7 now" }));
    await waitFor(() =>
      expect(mocks.executeMDMCheckIn).toHaveBeenLastCalledWith(
        "intune",
        "dev-7",
        { approval_request_id: "ap-7", approval_intent_digest: "sha256:bb" },
        expect.any(String),
      ),
    );
    expect(await screen.findByText(/The check-in of laptop-7 is sent to the relay/)).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("shows the MDM's refusal when the approval cannot be asked for", async () => {
    const user = userEvent.setup();
    mocks.requestMDMCheckInApproval.mockRejectedValue(new ApiError(409, JSON.stringify({ status: 409, detail: "this MDM has no check-in route" })));
    renderPanel();
    await user.click(await screen.findByRole("button", { name: "Ask laptop-7 to check in now" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByRole("textbox", { name: /Reason for the reviewer/ }), "why");
    await user.click(within(dialog).getByRole("button", { name: "Ask for approval" }));
    expect(await within(dialog).findByText(/this MDM has no check-in route/)).toBeInTheDocument();
  });

  it("offers no check-in without the permission, and says which one", async () => {
    perms.allowed = new Set(["certs:read"]);
    renderPanel();
    expect(await screen.findByText(/Ask an administrator for the permission to change certificates/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Ask laptop-7 to check in now" })).not.toBeInTheDocument();
  });
});
