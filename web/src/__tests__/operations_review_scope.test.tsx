import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ApiError } from "@/lib/api";
import { AppQueryProvider } from "@/lib/query";
import { permissionAnyForPath } from "@/lib/navigation";
import { Operations } from "@/pages/Operations";
import { Approvals } from "@/pages/Approvals";
import { RbacProvider } from "@/components/rbac";

const { client, user } = vi.hoisted(() => ({
  client: {
    rotationRuns: vi.fn(),
    connectorDeliveries: vi.fn(),
    agentJobPosture: vi.fn(),
    renewalSLO: vi.fn(),
    bulkheadStats: vi.fn(),
    operationsDashboard: vi.fn(),
    operationLedger: vi.fn(),
    approvalRequests: vi.fn(),
    profileEditApprovals: vi.fn(),
    approveApprovalRequest: vi.fn(),
    denyApprovalRequest: vi.fn(),
  },
  user: { tenant_id: "one", subject: "reviewer", signed_in_at: "one", permissions: [] as string[] },
}));
vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...client } };
});
vi.mock("@/auth/AuthProvider", async (orig) => ({
  ...(await orig<typeof import("@/auth/AuthProvider")>()),
  useAuth: () => ({ user, loading: false, preview: false }),
}));

const when = "2026-11-25T00:00:00Z";
const request = {
  id: "aae363db-bc60-41fa-abcf-a83c60dbce13",
  action: "issue",
  resource_kind: "identity",
  resource_name: "Private subject",
  resource_id: "resource",
  requester: "other",
  approval_count: 0,
  required_approvals: 2,
  status: "pending",
  created_at: when,
  expires_at: "2027-11-25T00:00:00Z",
  intent_digest: "proposal",
  evidence_refs: [],
  target_version: "v1",
};
const reader = ["lifecycle:read", "connectors:read", "access:read"];
function ui(approvals = false) {
  return (
    <AppQueryProvider>
      <RbacProvider permissions={user.permissions}>
        <MemoryRouter initialEntries={[approvals ? "/approvals?request=" + request.id : "/operations"]}>
          {approvals ? <Approvals /> : <Operations />}
        </MemoryRouter>
      </RbacProvider>
    </AppQueryProvider>
  );
}
const deploy = () => screen.findByRole("button", { name: "Review Deploy to GitHub Actions" });
const rotate = () => screen.findByRole("button", { name: "Review Rotate an identity" });
const restricted = "Your role cannot view approval requests.";
beforeEach(() => {
  vi.clearAllMocks();
  Object.assign(user, { tenant_id: "one", subject: "reviewer", signed_in_at: "one", permissions: [...reader] });
  client.approvalRequests.mockResolvedValue([request]);
  client.profileEditApprovals.mockResolvedValue({ items: [] });
  client.connectorDeliveries.mockResolvedValue({
    items: [
      {
        id: "deploy",
        connector: "api-token",
        destination: "connector.deploy/github-actions",
        target: "release",
        status: "failed",
        attempts: 3,
        reason: "delivery failed",
        updated_at: when,
        created_at: when,
      },
    ],
  });
  client.rotationRuns.mockResolvedValue({
    items: [{ id: "rotate", identity_id: "one", status: "failed", trigger: "scheduler", updated_at: when, created_at: when }],
  });
  client.agentJobPosture.mockResolvedValue({ served: true, queues: [], claimable_kinds: [] });
  client.renewalSLO.mockResolvedValue({ total: 0 });
  client.bulkheadStats.mockResolvedValue({});
  client.operationLedger.mockResolvedValue({ items: [] });
  client.operationsDashboard.mockResolvedValue({ queues: { state: "ok", pending: 0, processing: 0, stranded: 0, failed: 0 } });
});

describe("Each operations read follows its own grants", () => {
  it("withdraws the previous job permission while reading another tenant's ledger", async () => {
    const actor = userEvent.setup();
    const open = async () => actor.click(await screen.findByText("Worker pools and queue limits"));
    let finish!: (data: unknown) => void;
    client.agentJobPosture.mockResolvedValueOnce({ served: true, queues: [], claimable_kinds: ["endpoint.renew"] }).mockReturnValueOnce(
      new Promise<unknown>((resolve) => {
        finish = resolve;
      }),
    );
    const view = render(ui());
    await open();
    expect(await screen.findByText(/The server allows endpoint\.renew/)).toBeVisible();
    user.tenant_id = "two";
    view.rerender(ui());
    try {
      await open();
      await waitFor(() => expect(client.agentJobPosture).toHaveBeenCalledTimes(2));
      expect(screen.getByText("Agent job ledger")).toBeVisible();
      expect(screen.queryByText(/The server allows endpoint\.renew/)).toBeNull();
    } finally {
      finish({ served: true, queues: [], claimable_kinds: [] });
    }
    expect(await screen.findByText(/The server does not allow endpoint\.renew/)).toBeVisible();
  });

  it.each([[], ["profiles:read"], ["approvals:review"]])("hides private reviews even after manual refresh (additional permissions %j)", async (...extra) => {
    const actor = userEvent.setup();
    user.permissions = [...reader, ...extra];
    render(ui());
    await deploy();
    await rotate();
    expect(client.approvalRequests).not.toHaveBeenCalled();
    expect(screen.queryByText(/Private subject/)).toBeNull();
    expect(screen.getByText(restricted)).toBeVisible();
    expect(screen.queryByText("Operations unavailable")).toBeNull();
    await actor.click(screen.getByText("All jobs and filters"));
    expect(screen.queryByRole("option", { name: "Approval" })).toBeNull();
    await actor.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(client.rotationRuns).toHaveBeenCalledTimes(2));
    expect(client.approvalRequests).not.toHaveBeenCalled();
  });
  it("keeps deployment and rotation detail usable while the review list is still loading", async () => {
    user.permissions = [...reader, "certs:issue"];
    let finish!: (v: unknown[]) => void;
    client.approvalRequests.mockReturnValue(
      new Promise<unknown[]>((resolve) => {
        finish = resolve;
      }),
    );
    render(ui());
    const actor = userEvent.setup();
    try {
      await waitFor(() => expect(client.approvalRequests).toHaveBeenCalled());
      expect(await deploy()).toBeVisible();
      expect(await rotate()).toBeVisible();
      expect(screen.queryByText("No failed or waiting jobs.")).toBeNull();
      await actor.click(await deploy());
      expect(await screen.findByRole("dialog", { name: "Failed job: Deploy to GitHub Actions" })).toBeVisible();
    } finally {
      finish([]);
    }
  });
  it("keeps restricted queues distinct from an all-clear", async () => {
    client.rotationRuns.mockResolvedValue({ items: [] });
    client.connectorDeliveries.mockResolvedValue({ items: [] });
    render(ui());
    expect(await screen.findByText(restricted)).toBeVisible();
    expect(screen.queryByText("No failed or waiting jobs.")).toBeNull();
  });
  it("retains rotation detail when deployment and queue metrics are outside the role", async () => {
    user.permissions = ["lifecycle:read"];
    render(ui());
    const actor = userEvent.setup();
    await rotate();
    await actor.click(screen.getByText("All jobs and filters"));
    await actor.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(client.rotationRuns).toHaveBeenCalledTimes(2));
    for (const forbidden of [
      client.connectorDeliveries,
      client.operationsDashboard,
      client.agentJobPosture,
      client.renewalSLO,
      client.bulkheadStats,
      client.approvalRequests,
    ])
      expect(forbidden).not.toHaveBeenCalled();
    expect(screen.queryByText("Operations unavailable")).toBeNull();
    expect(screen.getByText("Your role cannot view deployment receipts.")).toBeVisible();
    expect(screen.getByText("Your role cannot view queue counts or renewal reliability.")).toBeVisible();
  });
  it.each(["rotationRuns", "connectorDeliveries", "approvalRequests"] as const)("a failed %s read preserves every other result", async (name) => {
    user.permissions = [...reader, "certs:issue"];
    client[name].mockRejectedValue(new ApiError(403, "restricted diagnostic"));
    const actor = userEvent.setup();
    render(ui());
    if (name !== "rotationRuns") expect(await rotate()).toBeVisible();
    if (name !== "connectorDeliveries") expect(await deploy()).toBeVisible();
    if (name === "approvalRequests") {
      expect(await screen.findByText("Approval requests are unavailable. Recheck your access or refresh the list.")).toBeVisible();
      expect(screen.queryByText("Operations unavailable")).toBeNull();
      expect(screen.queryByText(/Private subject|restricted diagnostic/)).toBeNull();
      await actor.click(await deploy());
      expect(await screen.findByRole("dialog", { name: "Failed job: Deploy to GitHub Actions" })).toBeVisible();
    } else expect(await screen.findByRole("button", { name: /Reject issue for Private subject/i })).toBeVisible();
    expect(screen.queryByText("No failed or waiting jobs.")).toBeNull();
  });
  it.each(["tenant_id", "subject", "signed_in_at", "permissions"] as const)("drops the old review, denial draft and cache when %s changes", async (field) => {
    user.permissions = [...reader, "certs:issue"];
    const actor = userEvent.setup(),
      view = render(ui());
    await actor.click(await screen.findByRole("button", { name: /Reject issue for Private subject/i }));
    await actor.type(within(await screen.findByRole("dialog")).getByRole("textbox"), "private reason");
    if (field === "permissions") user.permissions = [...reader];
    else user[field] = "two";
    client.approvalRequests.mockResolvedValue([]);
    view.rerender(ui());
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByText(/Private subject/)).toBeNull();
    await rotate();
    expect(client.approvalRequests).toHaveBeenCalledTimes(field === "permissions" ? 1 : 2);
    expect(client.denyApprovalRequest).not.toHaveBeenCalled();
  });
  it.each(["mcp_tool", "pam_service_reconcile", "cloud_machine"])("sends %s to the exact detailed review", async (resource_kind) => {
    user.permissions = [...reader, "certs:issue"];
    client.approvalRequests.mockResolvedValue([{ ...request, resource_kind, action: "execute" }]);
    render(ui());
    expect(await screen.findByRole("link", { name: "Review request" })).toHaveAttribute("href", "/approvals?request=" + request.id);
    expect(screen.queryByRole("button", { name: /^(Approve|Reject) / })).toBeNull();
  });
  it("includes the SSH revocation-list reviewer and forgets that request on change to profile read only", async () => {
    user.permissions = ["ssh:krl.adopt"];
    client.approvalRequests.mockResolvedValue([{ ...request, action: "adopt", resource_kind: "ssh_krl_adoption" }]);
    const view = render(ui(true));
    expect(permissionAnyForPath("/approvals")).toContain("ssh:krl.adopt");
    expect(await screen.findByRole("dialog")).toBeVisible();
    expect(screen.getAllByText(/Private subject/).length).toBeGreaterThan(0);
    user.permissions = ["profiles:read"];
    view.rerender(ui(true));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByText(/Private subject/)).toBeNull();
    await waitFor(() => expect(client.profileEditApprovals).toHaveBeenCalled());
    expect(client.approvalRequests).toHaveBeenCalledTimes(1);
  });
});
