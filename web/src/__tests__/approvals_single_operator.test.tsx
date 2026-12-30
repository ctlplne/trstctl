import { webcrypto } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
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
    approvalsForAdministrators: vi.fn(),
    caCeremonies: vi.fn(),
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
    getCertificate: vi.fn(),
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
    apiMock.approvalsForAdministrators.mockResolvedValue(0);
    apiMock.caCeremonies.mockResolvedValue([]);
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

  const rotation = { resource_kind: "mcp_tool", action: "execute", target_version: "3" } as const;
  const rotate = "operation:rotateStaticSecret";
  const fingerprint = "sha256:" + "a".repeat(64);
  it("separates the exact rotation preview from the approval digest and explains restricted review", async () => {
    const evidence_refs = [rotate, "preview:" + fingerprint];
    const { dialog, user } = await openReview("sponsor@example.test", { ...rotation, evidence_refs });
    const review = within(dialog);
    expect(review.getByText("Bound target version")).toBeVisible();
    expect(review.getByText("3")).toBeVisible();
    expect(review.getByText(fingerprint)).toBeVisible();
    expect(review.getByText("preview:" + fingerprint)).toBeVisible();
    expect(review.getByText(/request_fingerprint.*independent of the requester/i)).toBeVisible();
    await user.click(review.getByRole("button", { name: "Approve request" }));
    await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledWith("approval-request-1", "sha256:8ec59a9c"));
  });

  it.each([
    { evidence_refs: [rotate] },
    { evidence_refs: [rotate, "preview:sha256:invalid"] },
    { evidence_refs: [rotate, "preview:" + fingerprint, "preview:sha256:" + "b".repeat(64)] },
    { evidence_refs: [rotate, "preview:" + fingerprint, "operation:revokeDynamicSecretLease"] },
  ])("holds rotation approval for missing or ambiguous evidence ($evidence_refs)", async ({ evidence_refs }) => {
    const { dialog } = await openReview("sponsor@example.test", { ...rotation, evidence_refs });
    const review = within(dialog);
    expect(review.getByText(/request a new rotation preview/i)).toBeVisible();
    expect(review.queryByText(fingerprint)).toBeNull();
    expect(review.getByRole("button", { name: "Approve request" })).toBeDisabled();
    expect(review.getByRole("button", { name: "Deny request" })).toBeEnabled();
    expect(apiMock.approveApprovalRequest).not.toHaveBeenCalled();
  });

  const trialLease = "lease-968f8a04-89c2-416e-a7d3-b65ae46a111f";
  const leaseState = "sha256:" + "9".repeat(64);
  const leaseIntent = { resource_kind: "mcp_tool", action: "execute", target_version: "0" } as const;
  const renew = "operation:renewDynamicSecretLease";
  const revoke = "operation:revokeDynamicSecretLease";
  const ref = "lease:" + trialLease;
  const stateRef = "lease-state:" + leaseState;
  const requestRef = "request:" + "a".repeat(64);
  const targetRef = "target:" + "b".repeat(64);
  it.each([
    [renew, trialLease],
    [revoke, "lease-" + "f".repeat(24)],
  ])("presents the exact lease and reviewed state instead of revision zero for %s", async (op, id) => {
    const evidence_refs = [targetRef, op, "lease:" + id, requestRef, stateRef];
    const { dialog } = await openReview("sponsor@example.test", { ...leaseIntent, evidence_refs });
    const review = within(dialog);
    expect(review.queryByText("Bound target version")).toBeNull();
    expect(review.getByText("Reviewed lease ID")).toBeVisible();
    expect(review.getByText(id)).toBeVisible();
    expect(review.getByText("Reviewed lease state")).toBeVisible();
    expect(review.getByText(leaseState)).toBeVisible();
    for (const raw of evidence_refs) expect(review.getByText(raw)).toBeVisible();
    expect(review.getByText("sha256:8ec59a9c")).toBeVisible();
    expect(review.getByRole("button", { name: "Approve request" })).toBeEnabled();
    expect(apiMock.approveApprovalRequest).not.toHaveBeenCalled();
    expect(apiMock.getCertificate).not.toHaveBeenCalled();
    expect(apiMock.owner).not.toHaveBeenCalled();
  });
  it.each([
    { evidence_refs: [renew, requestRef, targetRef] },
    { evidence_refs: [revoke, ref] },
    { evidence_refs: [renew, "lease:invalid", stateRef] },
    { evidence_refs: [renew, ref, "lease-state:sha256:invalid"] },
    { evidence_refs: [revoke, ref, stateRef, "lease:lease-" + "c".repeat(24)] },
    { evidence_refs: [renew, ref, stateRef, "lease-state:sha256:" + "1".repeat(64)] },
  ])("does not choose a lease when historical evidence is absent or inconsistent ($evidence_refs)", async ({ evidence_refs }) => {
    const { dialog } = await openReview("dev@example.test", { ...leaseIntent, evidence_refs });
    const review = within(dialog);
    expect(review.getByText("Lease reference")).toBeVisible();
    expect(review.getByText("Check the lease ID and current expiry independently. This request lacks a unique lease and state reference.")).toBeVisible();
    expect(review.queryByText("Bound target version")).toBeNull();
    expect(review.queryByText("Reviewed lease ID")).toBeNull();
    expect(review.getByRole("button", { name: "Approve request" })).toBeDisabled();
    for (const raw of evidence_refs) expect(review.getByText(raw)).toBeVisible();
  });
  it.each([
    { ...leaseIntent, target_version: "4", evidence_refs: [renew, ref, stateRef] },
    { ...leaseIntent, target_version: "0", evidence_refs: ["operation:rotateStaticSecret", ref, stateRef] },
    { ...leaseIntent, target_version: "0", evidence_refs: [renew, revoke, ref, stateRef] },
    { ...leaseIntent, target_version: "0", evidence_refs: [renew, "operation:rotateStaticSecret", ref, stateRef] },
    { target_version: "transition:0", evidence_refs: [renew, ref, stateRef] },
    { target_version: "secret:0", resource_kind: "secret" as const, action: "rotate" as const, evidence_refs: [renew, ref, stateRef] },
  ])("keeps the exact bound version for other requests ($target_version, $evidence_refs)", async (row) => {
    const { dialog } = await openReview("sponsor@example.test", row);
    const review = within(dialog);
    expect(review.getByText("Bound target version")).toBeVisible();
    expect(review.getByText(row.target_version)).toBeVisible();
    expect(review.queryByText("Reviewed lease ID")).toBeNull();
  });

  it("shows what an assistant asked for in the server's words and looks nothing up itself", async () => {
    const owner = "d05d5a11-a368-4214-8881-166d36c2b11c";
    const { user, dialog } = await openReview("automation", {
      resource_kind: "mcp_tool",
      action: "execute",
      required_approvals: 1,
      evidence_refs: ["operation:deleteOwner", "target:" + "b".repeat(64), `asks:id: Payments team (${owner})`, "asks:password: given, not shown here"],
      asked: [
        { argument: "id", text: `Payments team (${owner})` },
        { argument: "password", text: "given, not shown here" },
      ],
    });
    const asked = within(within(dialog).getByRole("region", { name: "What was asked" }));
    expect(asked.getByText("id")).toBeVisible();
    expect(asked.getByText(`Payments team (${owner})`)).toBeVisible();
    expect(asked.getByText("given, not shown here")).toBeVisible();
    expect(asked.getByText(/not as an instruction/i)).toBeVisible();
    // The evidence below it keeps the references and does not repeat the same lines.
    expect(within(dialog).getByText("operation:deleteOwner")).toBeVisible();
    expect(within(dialog).queryByText(/^asks:/)).toBeNull();
    expect(apiMock.owner).not.toHaveBeenCalled();
    expect(apiMock.getCertificate).not.toHaveBeenCalled();
    await user.click(within(dialog).getByRole("button", { name: "Approve request" }));
    await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledExactlyOnceWith("approval-request-1", "sha256:8ec59a9c"));
  });

  it("counts a request of the person's own assistant as theirs", async () => {
    const { user, dialog } = await openReview("assistant-on-my-laptop", {
      resource_kind: "mcp_tool",
      action: "execute",
      required_approvals: 1,
      own_request: true,
    });
    expect(within(dialog).getByText(/an assistant asked for this with your account/i)).toBeVisible();
    expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeDisabled();
    await user.click(await within(dialog).findByRole("button", { name: "Approve as the only operator" }));
    await user.click(within(dialog).getByRole("button", { name: "Record single-operator approval" }));
    await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledWith("approval-request-1", "sha256:8ec59a9c", { singleOperator: true }));
  });

  it("keeps an own assistant's request for somebody else while single-operator mode is off", async () => {
    apiMock.singleOperator.mockResolvedValue({ available: true, configured: false, enabled: false, guidance: "", set_at: "", set_by: "" });
    const { dialog } = await openReview("assistant-on-my-laptop", { resource_kind: "mcp_tool", action: "execute", required_approvals: 1, own_request: true });
    await waitFor(() => expect(apiMock.singleOperator).toHaveBeenCalled());
    expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeDisabled();
    expect(within(dialog).queryByRole("button", { name: "Approve as the only operator" })).not.toBeInTheDocument();
  });

  it("keeps a retained approval visible without implying that it met the threshold", async () => {
    apiMock.approvalRequests.mockResolvedValue([]);
    apiMock.caCeremonies.mockResolvedValue([
      { id: "retained", purpose: "root:reviewed", status: "pending", threshold: 1, approvals: 0, recorded_approvals: 1 },
    ]);
    renderAt("/approvals");
    expect(await screen.findByText(/1 approval recorded.*0 of 1 count toward the threshold/i)).toBeVisible();
    expect(await screen.findByText(/1 key ceremony waits for an approval/i)).toBeVisible();
    expect(screen.queryByText(/1 key ceremony awaits execution/i)).not.toBeInTheDocument();
  });

  it("shows a sole approval without counting its ceremony as waiting for another person", async () => {
    apiMock.approvalRequests.mockResolvedValue([]);
    apiMock.caCeremonies.mockResolvedValue([
      { id: "done", purpose: "root:reviewed", status: "pending", threshold: 2, approvals: 2, recorded_approvals: 1, sole_operator: true },
    ]);
    renderAt("/approvals");
    expect(await screen.findByText(/1 custodian approved.*single-operator.*threshold 2/i)).toBeVisible();
    expect(await screen.findByText("1 key ceremony awaits execution.")).toBeVisible();
    expect(screen.queryByText(/1 key ceremony waits for an approval/i)).not.toBeInTheDocument();
  });

  it("names what waits elsewhere: requests for administrators and key ceremonies", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["certs:read", "certs:issue"], subject: "dev-1", tenant_id: "t1" });
    apiMock.approvalRequests.mockResolvedValue([]);
    apiMock.approvalsForAdministrators.mockResolvedValue(2);
    apiMock.caCeremonies.mockResolvedValue([{ ceremony_id: "one" }]);
    renderAt("/approvals");
    expect(await screen.findByText(/2 more requests wait for an administrator/i)).toBeVisible();
    // The summary counts the ceremony too: it never says that nothing waits while one does.
    expect(await screen.findByText(/1 key ceremony waits for an approval/i)).toBeVisible();
    expect(screen.getByRole("heading", { name: "1 key ceremony is waiting" })).toBeVisible();
    expect(screen.queryByText("Nothing needs approval right now")).not.toBeInTheDocument();
    expect(screen.queryByText(/0 requests are waiting/)).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open the key ceremonies" })).toHaveAttribute("href", "/ca-hierarchy?tab=lifecycle");
  });

  const personalSession = {
    resource_kind: "pam",
    action: "activate",
    evidence_refs: ["pam-subject:dev-1", "pam-attestor:browser_session", "pam-ttl-seconds:180"],
    target_version: "0",
  } satisfies Partial<PendingApprovalRequest>;

  it("lets the only operator approve a personal session of their own", async () => {
    const { user, dialog } = await openReview("dev-1", personalSession);
    expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeDisabled();
    await user.click(await within(dialog).findByRole("button", { name: "Approve as the only operator" }));
    await user.click(within(dialog).getByRole("button", { name: "Record single-operator approval" }));
    await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledWith("approval-request-1", "sha256:8ec59a9c", { singleOperator: true }));
  });

  it("allows an independent PAM reviewer to record an ordinary decision on the exact request", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["access:approve"], subject: "reviewer", tenant_id: "t1" });
    const { user, dialog } = await openReview("dev-1", personalSession);
    expect(within(dialog).queryByRole("button", { name: "Approve as the only operator" })).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Approve request" }));
    await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledWith("approval-request-1", "sha256:8ec59a9c"));
    expect(apiMock.approveApprovalRequest).toHaveBeenCalledTimes(1);
    expect(apiMock.singleOperator).not.toHaveBeenCalled();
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

  it("gives the only operator one way to review their own waiting change", async () => {
    apiMock.approvalRequests.mockResolvedValue([approvalRequest({ requester: "dev@example.test", approval_count: 0 })]);
    const user = userEvent.setup();
    renderAt("/approvals");
    await screen.findByText(/you are the only operator, so you may decide it/i);
    expect(screen.queryByText(/a different person must decide it/i)).not.toBeInTheDocument();
    const review = screen.getByRole("button", { name: "Review request" });
    expect(review).toBeEnabled();
    await user.click(review);
    const dialog = screen.getByRole("dialog", { name: "Review request" });
    expect(within(dialog).getByText(/you are the only operator, so you may approve your own change/i)).toBeVisible();
    expect(within(dialog).getByRole("button", { name: "Approve as the only operator" })).toBeVisible();
  });

  it("keeps asking for a different person while somebody else can decide", async () => {
    apiMock.singleOperator.mockResolvedValue({ available: true, configured: true, enabled: true, sole_operator_standing: false });
    apiMock.approvalRequests.mockResolvedValue([approvalRequest({ requester: "dev@example.test", approval_count: 0 })]);
    renderAt("/approvals");
    expect(await screen.findByText(/a different person must decide it/i)).toBeVisible();
    await waitFor(() => expect(apiMock.singleOperator).toHaveBeenCalled());
    expect(screen.getByRole("button", { name: "Review request" })).toBeDisabled();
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
    for (const name of ["Approve request", "Deny request"]) {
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
