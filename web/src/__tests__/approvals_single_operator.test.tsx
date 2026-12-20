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
    expect(review.getByRole("button", { name: "Reject request" })).toBeEnabled();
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

  const certificateId = "23866776-bcaf-4174-afb0-ea076fb21a7a";
  function assignment(id = firstOwner, patch: Partial<PendingApprovalRequest> = {}) {
    const digest = createHash("sha256").update("t1\0assignOwnership\0/api/v1/ownership/assignments").digest("hex");
    const request = "request:" + "c".repeat(64);
    return approvalRequest({
      id: "assign-" + id,
      resource_name: "Assign 1 inventory record · proposed owner " + id + " · certificate " + certificateId,
      resource_kind: "mcp_tool",
      action: "execute",
      resource_id: "mcp:" + digest,
      intent_digest: "sha256:" + digest,
      from_state: "target:" + digest,
      to_state: request,
      requester: "automation",
      required_approvals: 1,
      approval_count: 0,
      expires_at: new Date(Date.now() + 600000).toISOString(),
      evidence_refs: ["operation:assignOwnership", "target:" + digest, request, "proposed-owner:" + id, "inventory:certificate:" + certificateId],
      ...patch,
    });
  }
  const currentRecord = { id: firstOwner, tenant_id: "t1", name: "Warehouse responder" };
  const currentCert = { id: certificateId, tenant_id: "t1", subject: "CN=warehouse.example.test", certificate_pem: "never-render-this" };
  it("shows current scoped labels beside exact assignment IDs without changing approval bytes", async () => {
    apiMock.owner.mockResolvedValue(currentRecord);
    apiMock.getCertificate.mockResolvedValue(currentCert);
    const row = assignment();
    const { dialog, user } = await openOwnerReview([row]);
    expect(await within(dialog).findByText(currentRecord.name)).toBeVisible();
    expect(await within(dialog).findByText(currentCert.subject)).toBeVisible();
    expect(dialog).toHaveTextContent(firstOwner);
    expect(dialog).toHaveTextContent(certificateId);
    expect(dialog).not.toHaveTextContent(currentCert.certificate_pem);
    expect(dialog).toHaveTextContent(/live labels may have changed/i);
    expect(apiMock.getCertificate).toHaveBeenCalledExactlyOnceWith(certificateId, { signal: expect.any(AbortSignal), review: true });
    expect(apiMock.owner).toHaveBeenCalledExactlyOnceWith(firstOwner, expect.any(AbortSignal));
    await user.click(within(dialog).getByRole("button", { name: "Approve request" }));
    await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledExactlyOnceWith(row.id, row.intent_digest));
  });
  it.each([["owners:read"], ["certs:read"], ["neither"]])("checks each grant before any lookup for %s", async (grant) => {
    apiMock.me.mockResolvedValue({ permissions: ["certs:issue", grant], subject: "dev-1", tenant_id: "t1" });
    apiMock.owner.mockResolvedValue(currentRecord);
    apiMock.getCertificate.mockResolvedValue(currentCert);
    const { dialog } = await openOwnerReview([assignment()]);
    if (grant === "owners:read") await within(dialog).findByText(currentRecord.name);
    if (grant === "certs:read") await within(dialog).findByText(currentCert.subject);
    if (grant === "neither") expect(within(dialog).queryByText(/live labels/i)).toBeNull();
    expect(apiMock.owner).toHaveBeenCalledTimes(grant === "owners:read" ? 1 : 0);
    expect(apiMock.getCertificate).toHaveBeenCalledTimes(grant === "certs:read" ? 1 : 0);
    expect(dialog).toHaveTextContent(firstOwner);
    expect(dialog).toHaveTextContent(certificateId);
  });
  it.each(["tenant", "id", "error", "blank"])("withholds unverifiable live labels and lookup errors on %s", async (problem) => {
    if (problem === "error") {
      apiMock.getCertificate.mockRejectedValue(new Error("hidden diagnostic"));
      apiMock.owner.mockRejectedValue(new Error("hidden diagnostic"));
    } else {
      const updates = problem === "tenant" ? { tenant_id: "foreign" } : problem === "id" ? { id: secondOwner } : { subject: " ", name: " " };
      apiMock.getCertificate.mockResolvedValue({ ...currentCert, ...updates });
      apiMock.owner.mockResolvedValue({ ...currentRecord, ...updates });
    }
    const { dialog } = await openOwnerReview([assignment()]);
    expect(await within(dialog).findByText(/current certificate subject is unavailable/i)).toBeVisible();
    expect(await within(dialog).findByText(/current proposed owner name is unavailable/i)).toBeVisible();
    expect(dialog).not.toHaveTextContent(currentRecord.name);
    expect(dialog).not.toHaveTextContent(currentCert.subject);
    expect(dialog).not.toHaveTextContent("hidden diagnostic");
    expect(dialog).toHaveTextContent(certificateId);
    expect(dialog).toHaveTextContent(firstOwner);
  });
  it.each([
    "previous format",
    "wrong operation",
    "wrong request",
    "wrong certificate",
    "wrong owner",
    "cross tenant",
    "foreign target digest",
    "duplicate",
    "expired",
    "unknown deadline",
  ])("refuses assignment reads with %s", async (issue) => {
    const row = assignment();
    switch (issue) {
      case "previous format":
        row.evidence_refs = row.evidence_refs.filter((x) => !x.startsWith("proposed-owner:"));
        break;
      case "wrong operation":
        row.evidence_refs[0] = "operation:issueCertificate";
        break;
      case "wrong request":
        row.to_state = "request:" + "e".repeat(64);
        break;
      case "wrong certificate":
        row.evidence_refs[4] = "inventory:certificate:" + secondOwner;
        break;
      case "wrong owner":
        row.evidence_refs[3] = "proposed-owner:" + secondOwner;
        break;
      case "foreign target digest": {
        const foreign = createHash("sha256").update("t2\0assignOwnership\0/api/v1/ownership/assignments").digest("hex");
        row.resource_id = "mcp:" + foreign;
        row.from_state = "target:" + foreign;
        row.evidence_refs[1] = row.from_state;
        break;
      }
      case "cross tenant":
        row.resource_id = "mcp:" + "e".repeat(64);
        break;
      case "duplicate":
        row.evidence_refs.push(row.evidence_refs[4]);
        break;
      case "expired":
        row.expires_at = new Date(Date.now() - 1000).toISOString();
        break;
      case "unknown deadline":
        row.expires_at = "";
        break;
    }
    const { dialog } = await openOwnerReview([row]);
    expect(dialog).toHaveTextContent(firstOwner);
    await act(async () => {
      await webcrypto.subtle.digest("SHA-256", new Uint8Array(0));
    });
    expect(apiMock.owner).not.toHaveBeenCalled();
    expect(apiMock.getCertificate).not.toHaveBeenCalled();
  });
  it("cancels both lookups when closing or changing the reviewed assignment", async () => {
    let finish: (value: unknown) => void = () => undefined;
    const pending = new Promise((resolve) => {
      finish = resolve;
    });
    apiMock.owner.mockResolvedValueOnce(pending).mockResolvedValueOnce({ ...currentRecord, id: secondOwner, name: "Second reviewer" });
    apiMock.getCertificate.mockResolvedValueOnce(pending).mockResolvedValueOnce(currentCert);
    const { dialog, user, review } = await openOwnerReview([assignment(), assignment(secondOwner)]);
    await waitFor(() => expect(apiMock.getCertificate).toHaveBeenCalledTimes(1));
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(apiMock.owner.mock.calls[0][1].aborted).toBe(true);
    expect(apiMock.getCertificate.mock.calls[0][1].signal.aborted).toBe(true);
    const next = await review(secondOwner);
    await within(next).findByText("Second reviewer");
    await act(async () => {
      finish(currentRecord);
      await pending;
    });
    expect(next).not.toHaveTextContent(currentRecord.name);
  });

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

  const personalSession = {
    resource_kind: "pam",
    action: "activate",
    evidence_refs: ["pam-subject:dev-1", "pam-attestor:browser_session", "pam-ttl-seconds:180"],
    target_version: "0",
  } satisfies Partial<PendingApprovalRequest>;

  it("directs a personal PAM requester to independent review without reading the single-operator setting", async () => {
    const { dialog } = await openReview("dev-1", personalSession);
    const review = within(dialog);
    for (const name of ["Approve request", "Reject request"]) {
      const button = review.getByRole("button", { name });
      expect(button).toBeDisabled();
      expect(button).toHaveAccessibleDescription(/personal session needs independent review.*Refresh approval status/i);
    }
    expect(review.queryByRole("button", { name: "Approve as the only operator" })).not.toBeInTheDocument();
    expect(apiMock.singleOperator).not.toHaveBeenCalled();
    expect(apiMock.approveApprovalRequest).not.toHaveBeenCalled();
    expect(apiMock.denyApprovalRequest).not.toHaveBeenCalled();
  });

  it("keeps personal PAM independent when the same inbox has an eligible workload request", async () => {
    apiMock.approvalRequests.mockResolvedValue([
      approvalRequest({
        ...personalSession,
        resource_name: "postgres/workload-report:reader",
        evidence_refs: ["pam-attestor:kubernetes", "pam-subject:pam-attestor:browser_session"],
      }),
      approvalRequest({
        ...personalSession,
        id: "approval-request-2",
        intent_digest: "sha256:10c633af",
        resource_id: "pam:personal",
        resource_name: "postgres/personal-report:reader",
      }),
    ]);
    const user = userEvent.setup();
    renderAt("/approvals");
    await user.click(await screen.findByText("All pending requests and evidence", { exact: true }));
    const review = async (name: RegExp) => {
      const row = await screen.findByRole("row", { name });
      await user.click(within(row).getByRole("button", { name: "Review request" }));
      return within(screen.getByRole("dialog", { name: "Review request" }));
    };
    const workload = await review(/workload-report/);
    expect(await workload.findByRole("button", { name: "Approve as the only operator" })).toBeEnabled();
    await user.click(workload.getByRole("button", { name: "Cancel" }));
    const personal = await review(/personal-report/);
    expect(personal.getByText(/personal session needs independent review/i)).toBeVisible();
    expect(personal.queryByRole("button", { name: "Approve as the only operator" })).not.toBeInTheDocument();
    expect(apiMock.approveApprovalRequest).not.toHaveBeenCalled();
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
