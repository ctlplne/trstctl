import { createHash, webcrypto } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AuthProvider } from "@/auth/AuthProvider";
import { AppRoutes } from "@/App";
import { ApiError, type PendingApprovalRequest } from "@/lib/api";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    me: vi.fn(),
    authMethods: vi.fn().mockResolvedValue({ oidc: true, saml: false, ldap: false }),
    identities: vi.fn(),
    approvalRequests: vi.fn(),
    pamServiceReconciliationReview: vi.fn(),
    pamServiceReconciliationReviewPage: vi.fn(),
    pamServiceDependentReviewPage: vi.fn(),
    approvalRequestHistory: vi.fn(),
    profileEditApprovals: vi.fn(),
    approveProfileEditApproval: vi.fn(),
    issuanceRequests: vi.fn(),
    ticketIntakeSchedules: vi.fn(),
    approveApprovalRequest: vi.fn(),
    denyApprovalRequest: vi.fn(),
    approveIssuanceRequest: vi.fn(),
    denyIssuanceRequest: vi.fn(),
    approveEphemeralCredential: vi.fn(),
    owner: vi.fn(),
    singleOperator: vi.fn(),
    approveIdentityAction: vi.fn(),
    auditEvents: vi.fn(),
    auditWindow: vi.fn(),
    exportAudit: vi.fn(),
  },
}));

vi.mock("@/lib/bootstrapApi", async (orig) => {
  const actual = await orig<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: apiMock };
});

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: apiMock };
});

function renderAt(path: string) {
  return render(
    <ThemeProvider>
      <AuthProvider>
        <MemoryRouter initialEntries={[path]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    </ThemeProvider>,
  );
}

function approvalRequest(overrides: Partial<PendingApprovalRequest> = {}): PendingApprovalRequest {
  return {
    id: "approval-request-1",
    intent_digest: "sha256:8ec59a9c",
    resource_id: "jit-1",
    resource_name: "jit-db",
    resource_kind: "identity",
    action: "issue",
    requester: "dev@example.test",
    target_version: "transition:0",
    reason: "issue the requested workload credential",
    evidence_refs: ["ticket:SEC-77"],
    approval_count: 1,
    required_approvals: 2,
    status: "pending",
    created_at: "2026-06-19T17:00:00Z",
    expires_at: "2026-06-19T18:00:00Z",
    ...overrides,
  };
}

describe("single-operator approval in the approvals inbox", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  beforeEach(() => {
    vi.stubGlobal("crypto", webcrypto);
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "dev-1", tenant_id: "t1", email: "dev@example.test" });
    apiMock.approvalRequestHistory.mockResolvedValue({ items: [], next_cursor: "" });
    apiMock.profileEditApprovals.mockResolvedValue({ items: [] });
    apiMock.issuanceRequests.mockResolvedValue({ items: [], open: 0, guidance: "" });
    apiMock.ticketIntakeSchedules.mockResolvedValue({ items: [] });
    apiMock.singleOperator.mockResolvedValue({
      available: true,
      configured: true,
      enabled: true,
      guidance: "",
      set_at: "2026-12-01T10:00:00Z",
      set_by: "dev@example.test",
    });
    apiMock.approveApprovalRequest.mockResolvedValue({ id: "approval-request-1", status: "approved", approval_count: 2, required_approvals: 2 });
  });

  async function openReview(requester: string, overrides: Partial<PendingApprovalRequest> = {}) {
    apiMock.approvalRequests.mockResolvedValue([approvalRequest({ resource_name: "own-request", requester, approval_count: 0, ...overrides })]);
    const user = userEvent.setup();
    renderAt("/approvals");
    await screen.findByRole("heading", { name: "1 request is waiting" });
    await user.click(screen.getByText("All pending requests and evidence", { exact: true }));
    const row = await screen.findByRole("row", { name: /own-request/i });
    await user.click(within(row).getByRole("button", { name: "Review request" }));
    return { user, dialog: screen.getByRole("dialog", { name: "Review request" }) };
  }

  const firstOwner = "d05d5a11-a368-4214-8881-166d36c2b11c";
  const secondOwner = "d05d5a11-a368-4214-8881-166d36c2b22d";

  function ownerDeletion(id: string, overrides: Partial<PendingApprovalRequest> = {}) {
    const target = createHash("sha256")
      .update("t1\0deleteOwner\0/api/v1/owners/" + id)
      .digest("hex");
    const request = "request:" + "a".repeat(64);
    return approvalRequest({
      id: "proposal-" + id,
      intent_digest: "sha256:" + target,
      resource_id: "mcp:" + target,
      resource_name: "Delete an owner · id " + id,
      resource_kind: "mcp_tool",
      action: "execute",
      requester: "automation",
      required_approvals: 1,
      approval_count: 0,
      evidence_refs: ["operation:deleteOwner", request, "target:" + target],
      from_state: "target:" + target,
      to_state: request,
      ...overrides,
    });
  }

  async function openOwnerReview(rows: PendingApprovalRequest[]) {
    apiMock.approvalRequests.mockResolvedValue(rows);
    const user = userEvent.setup();
    renderAt("/approvals");
    await user.click(await screen.findByText("All pending requests and evidence", { exact: true }));
    const review = async (id: string) => {
      const row = await screen.findByRole("row", { name: new RegExp(id) });
      await user.click(within(row).getByRole("button", { name: "Review request" }));
      return screen.getByRole("dialog", { name: "Review request" });
    };
    const dialog = await review(firstOwner);
    return { dialog, user, review };
  }

  it("checks the exact current tenant owner without changing the MCP proposal or its independent approval", async () => {
    apiMock.owner.mockResolvedValue({ tenant_id: "t1", id: firstOwner, name: "Payments team" });
    const row = ownerDeletion(firstOwner);
    const { dialog, user } = await openOwnerReview([row]);
    expect(await within(dialog).findByText("Payments team")).toBeVisible();
    expect(within(dialog).getByText(/current owner name/i)).toBeVisible();
    expect(within(dialog).getByText(/may have changed since/i)).toBeVisible();
    expect(dialog).toHaveTextContent(firstOwner);
    expect(apiMock.owner).toHaveBeenCalledWith(firstOwner, expect.any(AbortSignal));
    await user.click(within(dialog).getByRole("button", { name: "Approve request" }));
    await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledWith(row.id, row.intent_digest));
  });

  it.each([
    ["another tenant", { tenant_id: "other", id: firstOwner, name: "Wrong name" }],
    ["another target", { tenant_id: "t1", id: secondOwner, name: "Wrong name" }],
    ["an absent owner", null],
  ] as const)("keeps the original UUID visible and withholds the name for %s", async (_case, record) => {
    if (record) apiMock.owner.mockResolvedValue(record);
    else apiMock.owner.mockRejectedValue(new Error("Wrong name"));
    const { dialog } = await openOwnerReview([ownerDeletion(firstOwner)]);
    expect(await within(dialog).findByText(/could not verify the current owner/i)).toBeVisible();
    expect(dialog).toHaveTextContent(firstOwner);
    expect(dialog).not.toHaveTextContent("Wrong name");
    expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeDisabled();
    expect(within(dialog).getByRole("button", { name: "Reject request" })).toBeEnabled();
    expect(apiMock.approveApprovalRequest).not.toHaveBeenCalled();
  });

  it("does not query owners without read permission", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["certs:read", "certs:issue"], subject: "dev-1", tenant_id: "t1" });
    const { dialog } = await openOwnerReview([ownerDeletion(firstOwner)]);
    expect(await within(dialog).findByText(/could not verify the current owner/i)).toBeVisible();
    expect(apiMock.owner).not.toHaveBeenCalled();
  });

  it("never uses a display ID that conflicts with the target bound by the server", async () => {
    const { dialog } = await openOwnerReview([ownerDeletion(secondOwner, { resource_name: "Delete an owner · id " + firstOwner })]);
    expect(await within(dialog).findByText(/could not verify the current owner/i)).toBeVisible();
    expect(apiMock.owner).not.toHaveBeenCalled();
  });

  it("discards a slow first response when the reviewer opens a different owner deletion", async () => {
    let finish!: (record: unknown) => void;
    const delayed = new Promise((resolve) => {
      finish = resolve;
    });
    apiMock.owner.mockImplementation((id: string) => (id === firstOwner ? delayed : Promise.resolve({ tenant_id: "t1", id, name: "Second team" })));
    const { dialog, user, review } = await openOwnerReview([ownerDeletion(firstOwner), ownerDeletion(secondOwner)]);
    await waitFor(() => expect(apiMock.owner).toHaveBeenCalledWith(firstOwner, expect.any(AbortSignal)));
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(apiMock.owner.mock.calls[0][1].aborted).toBe(true);
    const next = await review(secondOwner);
    expect(await within(next).findByText("Second team")).toBeVisible();
    await act(async () => {
      finish({ tenant_id: "t1", id: firstOwner, name: "First team" });
      await delayed;
    });
    expect(next).not.toHaveTextContent("First team");
    expect(next).toHaveTextContent("Second team");
  });

  it("keeps a destructive MCP review independent even when single-operator mode is enabled", async () => {
    const { dialog } = await openReview("dev@example.test", { resource_kind: "mcp_tool", action: "execute", required_approvals: 1 });
    expect(await within(dialog).findByText(/another administrator must review this MCP action/i)).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeDisabled();
    expect(within(dialog).queryByRole("button", { name: "Approve as the only operator" })).not.toBeInTheDocument();
    expect(apiMock.approveApprovalRequest).not.toHaveBeenCalled();
  });

  it("explains that approval authorizes one retry and does not execute it", async () => {
    const { user, dialog } = await openReview("requester@example.test", { resource_kind: "mcp_tool", action: "execute", required_approvals: 1 });
    expect(await within(dialog).findByText(/the original caller must repeat the exact request/i)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Approve request" }));
    await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledWith("approval-request-1", "sha256:8ec59a9c"));
  });

  it("offers a separate confirmed action to the requester and sends the mark only from it", async () => {
    const { user, dialog } = await openReview("dev@example.test");
    expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeDisabled();
    await user.click(await within(dialog).findByRole("button", { name: "Approve as the only operator" }));
    expect(apiMock.approveApprovalRequest).not.toHaveBeenCalled();
    expect(within(dialog).getByText(/recorded as a single-operator approval/i)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Record single-operator approval" }));
    await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledWith("approval-request-1", "sha256:8ec59a9c", { singleOperator: true }));
  });

  it("does not offer it when someone else opened the request", async () => {
    const { dialog } = await openReview("other@example.test");
    await within(dialog).findByRole("button", { name: "Approve request" });
    expect(within(dialog).queryByRole("button", { name: "Approve as the only operator" })).not.toBeInTheDocument();
    expect(apiMock.singleOperator).not.toHaveBeenCalled();
  });

  it("requires current standing even if the tenant still has the switch on", async () => {
    apiMock.singleOperator.mockResolvedValue({ available: true, configured: true, enabled: true, sole_operator_standing: false });
    const { dialog } = await openReview("dev@example.test");
    await waitFor(() => expect(apiMock.singleOperator).toHaveBeenCalled());
    expect(within(dialog).queryByRole("button", { name: "Approve as the only operator" })).not.toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeDisabled();
    expect(apiMock.approveApprovalRequest).not.toHaveBeenCalled();
  });

  it("does not offer it while single-operator mode is off", async () => {
    apiMock.singleOperator.mockResolvedValue({ available: true, configured: false, enabled: false, guidance: "", set_at: "", set_by: "" });
    const { dialog } = await openReview("dev@example.test");
    await waitFor(() => expect(apiMock.singleOperator).toHaveBeenCalled());
    expect(within(dialog).queryByRole("button", { name: "Approve as the only operator" })).not.toBeInTheDocument();
  });

  it("lets the only operator review and explicitly confirm an exact certificate request", async () => {
    apiMock.approvalRequests.mockResolvedValue([]);
    const request = {
      id: "leaf-request",
      subject: "workload.example.test",
      requester: "dev-1",
      status: "requested",
      created_at: "2026-06-19T17:00:00Z",
      expires_at: "2026-06-19T18:00:00Z",
    };
    apiMock.issuanceRequests.mockResolvedValue({ items: [request], open: 1, guidance: "" });
    apiMock.approveIssuanceRequest.mockResolvedValue({ ...request, status: "approved", sole_operator: true });
    const user = userEvent.setup();
    renderAt("/approvals");
    await screen.findByRole("heading", { name: "1 request is waiting" });
    const review = screen.getByRole("button", { name: "Review request" });
    await waitFor(() => expect(review).toBeEnabled());
    await user.click(review);
    const dialog = screen.getByRole("dialog", { name: "Review request" });
    expect(within(dialog).getByRole("heading", { name: /workload\.example\.test/i })).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeDisabled();
    for (const name of ["Approve request", "Reject request"]) {
      expect(within(dialog).getByRole("button", { name })).toHaveAccessibleDescription(/separate confirmation/i);
    }
    await user.click(within(dialog).getByRole("button", { name: "Approve as the only operator" }));
    expect(apiMock.approveIssuanceRequest).not.toHaveBeenCalled();
    await user.click(within(dialog).getByRole("button", { name: "Record single-operator approval" }));
    await waitFor(() => expect(apiMock.approveIssuanceRequest).toHaveBeenCalledWith("leaf-request", { singleOperator: true }));
  });

  it.each([
    { enabled: false, permissions: ["*"] },
    { enabled: true, permissions: ["certs:read", "access:read"] },
    { enabled: true, permissions: ["certs:read"] },
  ])("keeps a requester's certificate decision closed with mode=$enabled, permissions=$permissions", async ({ enabled, permissions }) => {
    apiMock.me.mockResolvedValue({ permissions, subject: "dev-1", tenant_id: "t1", email: "dev@example.test" });
    apiMock.singleOperator.mockResolvedValue({ available: true, configured: true, enabled });
    apiMock.approvalRequests.mockResolvedValue([]);
    apiMock.issuanceRequests.mockResolvedValue({
      items: [{ id: "own-leaf", subject: "owned.example.test", requester: "dev-1", status: "requested" }],
      open: 1,
      guidance: "",
    });
    const user = userEvent.setup();
    renderAt("/approvals");
    await screen.findByRole("heading", { name: "1 request is waiting" });
    // Only an authorized reader can learn whether this switch is on.
    if (permissions.includes("*") || permissions.includes("access:read")) {
      await waitFor(() => expect(apiMock.singleOperator).toHaveBeenCalled());
    } else {
      expect(apiMock.singleOperator).not.toHaveBeenCalled();
    }
    expect(screen.getByRole("button", { name: "Review request" })).toBeDisabled();
    await user.click(screen.getByText("Decision lifecycle and history"));
    expect(screen.queryByRole("button", { name: /Review your certificate request/ })).not.toBeInTheDocument();
    expect(apiMock.approveIssuanceRequest).not.toHaveBeenCalled();
  });

  it("shows the server's refusal as written", async () => {
    apiMock.approveApprovalRequest.mockRejectedValue(
      new ApiError(403, JSON.stringify({ title: "Forbidden", detail: "single-operator approval refused: another operator can approve this request" })),
    );
    const { user, dialog } = await openReview("dev@example.test");
    await user.click(await within(dialog).findByRole("button", { name: "Approve as the only operator" }));
    await user.click(within(dialog).getByRole("button", { name: "Record single-operator approval" }));
    expect(await within(dialog).findByText("single-operator approval refused: another operator can approve this request")).toBeInTheDocument();
  });
});
