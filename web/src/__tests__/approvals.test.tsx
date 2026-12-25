import { getCloudMachineChange } from "@/lib/cloudMachineApi";
import type { CloudMachineChange } from "@/lib/api-types.gen";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AuthProvider } from "@/auth/AuthProvider";
import { AppRoutes } from "@/App";
import { ApiError, UnauthorizedError, type PendingApprovalRequest } from "@/lib/api";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    me: vi.fn(),
    singleOperator: vi.fn().mockResolvedValue({ enabled: false }),
    authMethods: vi.fn().mockResolvedValue({ oidc: true, saml: false, ldap: false }),
    identities: vi.fn(),
    approvalRequests: vi.fn(),
    pamServiceReconciliationReview: vi.fn(),
    pamServiceReconciliationReviewPage: vi.fn(),
    pamServiceDependentReviewPage: vi.fn(),
    approvalRequestHistory: vi.fn(),
    getProfileVersion: vi.fn(),
    profileEditApprovals: vi.fn(),
    approveProfileEditApproval: vi.fn(),
    issuanceRequests: vi.fn(),
    ticketIntakeSchedules: vi.fn(),
    approveApprovalRequest: vi.fn(),
    denyApprovalRequest: vi.fn(),
    withdrawApprovalRequest: vi.fn(),
    approveIssuanceRequest: vi.fn(),
    denyIssuanceRequest: vi.fn(),
    approveEphemeralCredential: vi.fn(),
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

vi.mock("@/lib/cloudMachineApi", async (orig) => {
  const actual = await orig<typeof import("@/lib/cloudMachineApi")>();
  return { ...actual, getCloudMachineChange: vi.fn() };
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

describe("dedicated approvals inbox", () => {
  beforeEach(() => {
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "ra-1", tenant_id: "t1", email: "ra@example.test" });
    apiMock.approvalRequests.mockResolvedValue([]);
    apiMock.approvalRequestHistory.mockResolvedValue({ items: [], next_cursor: "" });
    apiMock.profileEditApprovals.mockResolvedValue({ items: [] });
    apiMock.issuanceRequests.mockResolvedValue({ items: [], open: 0, guidance: "" });
    apiMock.ticketIntakeSchedules.mockResolvedValue({ items: [] });
    apiMock.approveApprovalRequest.mockResolvedValue({
      id: "approval-request-1",
      status: "approved",
      approval_count: 2,
      required_approvals: 2,
    });
    apiMock.denyApprovalRequest.mockResolvedValue({
      id: "approval-request-1",
      status: "denied",
      approval_count: 1,
      required_approvals: 2,
    });
    apiMock.approveIssuanceRequest.mockImplementation(async (id: string) => ({
      id,
      tenant_id: "t1",
      subject: "payments-jit-mtls",
      owner_id: "owner-payments",
      profile: "service-mtls:4",
      requester: "requester@example.test",
      justification: "Temporary mTLS access for the approved deployment window",
      status: "approved",
      decided_by: "ra-1",
      expires_at: "2026-09-06T16:00:00Z",
      created_at: "2026-08-30T16:00:00Z",
    }));
    apiMock.denyIssuanceRequest.mockImplementation(async (id: string, reason: string) => ({
      id,
      tenant_id: "t1",
      subject: "payments-jit-mtls",
      owner_id: "owner-payments",
      profile: "service-mtls:4",
      requester: "requester@example.test",
      justification: "Temporary mTLS access for the approved deployment window",
      status: "denied",
      decided_by: "ra-1",
      decision_reason: reason,
      expires_at: "2026-09-06T16:00:00Z",
      created_at: "2026-08-30T16:00:00Z",
    }));
    apiMock.approveEphemeralCredential.mockResolvedValue({
      id: "019fec49-6641-7131-ae7f-17f7ea4b5e0e",
      intent_digest: "sha256:ephemeral",
      resource: "jit-client-7",
      action: "issue",
      approver: "ra-1",
      approvals: 1,
      approval_count: 1,
      required_approvals: 2,
      status: "pending",
    });
    apiMock.approveIdentityAction.mockResolvedValue({ resource: "jit-1", action: "issue", approver: "ra", approvals: 2 });
    apiMock.auditEvents.mockResolvedValue([]);
    apiMock.auditWindow.mockResolvedValue({ events: [] });
    apiMock.exportAudit.mockResolvedValue({ format: "jws", bundle: "sealed" });
  });

  it.each([true, false])("compares a proposed rule with its pinned version and checks whether it is still active (%s)", async (active) => {
    apiMock.profileEditApprovals.mockResolvedValue({
      items: [
        {
          id: "pinned",
          kind: "profile_edit",
          resource: "profile:ridge",
          profile_name: "ridge",
          requester: "someone-else",
          spec: { max_validity: "192h", allowed_protocols: ["api"] },
          spec_sha256: "sha256:abcd",
          required_approvals: 1,
          approvals: [],
          state: "awaiting_approval",
          expected_active_version: 2,
          created_at: "2026-06-19T17:00:00Z",
          expires_at: "2026-06-19T18:00:00Z",
        },
      ],
    });
    apiMock.getProfileVersion.mockResolvedValue({
      id: "version-2",
      name: "ridge",
      version: 2,
      active,
      spec: { max_validity: "168h", allowed_protocols: ["api"] },
    });
    const user = userEvent.setup();
    renderAt("/approvals");
    await user.click(await screen.findByRole("button", { name: "Review request" }));
    const dialog = within(screen.getByRole("dialog", { name: "Review request" }));
    if (active) {
      expect(await dialog.findByText("168h")).toBeVisible();
      expect(dialog.getByText("192h")).toBeVisible();
      expect(dialog.getByText("Maximum lifetime")).toBeVisible();
      expect(dialog.getByRole("button", { name: "Approve request" })).toBeEnabled();
    } else {
      expect(await dialog.findByText(/Cannot confirm the current rule/)).toBeVisible();
      expect(dialog.getByRole("button", { name: "Approve request" })).toBeDisabled();
    }
    expect(apiMock.getProfileVersion).toHaveBeenCalledWith("ridge", 2);
    expect(apiMock.approveProfileEditApproval).not.toHaveBeenCalled();
  });

  it("offers exact governed profile changes to an independent reviewer", async () => {
    apiMock.profileEditApprovals.mockResolvedValue({
      items: [
        {
          id: "profile-approval-1",
          kind: "profile_edit",
          resource: "profile:qa-rule",
          profile_name: "qa-rule",
          requester: "requester@example.test",
          spec: { requires_approval: true, max_validity: "24h", key_algorithm: "ecdsa-p256" },
          spec_sha256: "sha256:1234abcd",
          required_approvals: 1,
          approvals: [],
          state: "awaiting_approval",
          created_at: "2026-06-19T17:00:00Z",
          expires_at: "2026-06-19T18:00:00Z",
        },
      ],
    });
    apiMock.approveProfileEditApproval.mockResolvedValue({
      id: "profile-approval-1",
      state: "issued",
      profile_name: "qa-rule",
    });
    const user = userEvent.setup();
    renderAt("/approvals");

    expect(await screen.findByText("1 request is waiting for a decision")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Review request" }));
    const dialog = screen.getByRole("dialog", { name: "Review request" });
    expect(within(dialog).getByText("qa-rule")).toBeInTheDocument();
    expect(within(dialog).getByText("requester@example.test")).toBeInTheDocument();
    expect(within(dialog).getByText(/sha256:1234abcd/)).toBeInTheDocument();
    expect(within(dialog).getByText(/"max_validity": "24h"/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Approve request" }));
    await waitFor(() => expect(apiMock.approveProfileEditApproval).toHaveBeenCalledWith("profile-approval-1"));
  });

  it("shows a requester's governed profile change without offering self approval", async () => {
    apiMock.profileEditApprovals.mockResolvedValue({
      items: [
        {
          id: "profile-approval-own",
          kind: "profile_edit",
          resource: "profile:qa-own",
          profile_name: "qa-own",
          requester: "ra-1",
          spec: { requires_approval: true },
          spec_sha256: "sha256:abcd",
          required_approvals: 1,
          approvals: [],
          state: "awaiting_approval",
          created_at: "2026-06-19T17:00:00Z",
          expires_at: "2026-06-19T18:00:00Z",
        },
      ],
    });
    const user = userEvent.setup();
    renderAt("/approvals");
    expect(await screen.findByText("1 request is waiting for a decision")).toBeInTheDocument();
    expect(screen.getByTestId("page-depth-operate").querySelector("button")).toBeDisabled();
    await user.click(screen.getByText("All pending requests and evidence"));
    const queue = screen.getByRole("region", { name: "Certificate rule changes waiting for review" });
    await user.click(within(queue).getByRole("button", { name: "Review request" }));
    const dialog = screen.getByRole("dialog", { name: "Review request" });
    expect(within(dialog).getByText(/A different person must approve or deny it/)).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeDisabled();
    expect(apiMock.approveProfileEditApproval).not.toHaveBeenCalled();
  });

  it("moves a stale profile proposal out of the review queue with a recovery instruction", async () => {
    apiMock.profileEditApprovals.mockResolvedValue({
      items: [
        {
          id: "profile-approval-stale",
          kind: "profile_edit",
          resource: "profile:qa-stale",
          profile_name: "qa-stale",
          requester: "requester@example.test",
          spec: { max_validity: "48h" },
          spec_sha256: "sha256:old",
          expected_active_version: 1,
          required_approvals: 1,
          approvals: [],
          state: "superseded",
          created_at: "2026-06-19T17:00:00Z",
          expires_at: "2026-06-19T18:00:00Z",
        },
        {
          id: "profile-approval-initial",
          kind: "profile_edit",
          resource: "profile:shop-web",
          profile_name: "shop-web",
          requester: "requester@example.test",
          spec: { max_validity: "72h" },
          spec_sha256: "sha256:first",
          required_approvals: 1,
          approvals: [],
          state: "superseded",
          created_at: "2026-06-19T17:00:00Z",
          expires_at: "2026-06-19T18:00:00Z",
        },
      ],
    });
    const user = userEvent.setup();
    renderAt("/approvals");
    await user.click(await screen.findByText("Decision lifecycle and history"));
    expect(await screen.findByText(/qa-stale: the rule changed since this request was opened against version 1/)).toBeInTheDocument();
    expect(screen.getByText(/Another proposal activated shop-web first/)).toBeVisible();
    expect(screen.queryByText(/version 0/)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Review request" })).toBeDisabled();
    expect(apiMock.approveProfileEditApproval).not.toHaveBeenCalled();
  });

  it("lets a profile-only reviewer use the inbox without reading unrelated approval domains", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["profiles:read", "profiles:write"], subject: "profile-reviewer", tenant_id: "t1" });
    apiMock.profileEditApprovals.mockResolvedValue({
      items: [
        {
          id: "profile-approval-scoped",
          kind: "profile_edit",
          resource: "profile:qa-scoped",
          profile_name: "qa-scoped",
          requester: "profile-requester",
          spec: { requires_approval: true },
          spec_sha256: "sha256:abcd",
          required_approvals: 1,
          approvals: [],
          state: "awaiting_approval",
          created_at: "2026-06-19T17:00:00Z",
          expires_at: "2026-06-19T18:00:00Z",
        },
      ],
    });
    renderAt("/approvals");
    expect(await screen.findByText("1 request is waiting for a decision")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Review request" })).toBeEnabled();
    expect(apiMock.approvalRequests).not.toHaveBeenCalled();
    expect(apiMock.issuanceRequests).not.toHaveBeenCalled();
  });

  it("never asks a restricted author to read the tenant's administrator setting", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["profiles:read", "profiles:write"], subject: "author", tenant_id: "t1" });
    apiMock.singleOperator.mockResolvedValue({ enabled: true, available: true });
    apiMock.profileEditApprovals.mockResolvedValue({
      items: [
        {
          id: "own-draft",
          kind: "profile_edit",
          resource: "profile:ridge-web",
          profile_name: "ridge-web",
          requester: "author",
          spec: { max_validity: "168h" },
          spec_sha256: "sha256:abcd",
          required_approvals: 1,
          approvals: [],
          state: "awaiting_approval",
          created_at: "2026-06-19T17:00:00Z",
          expires_at: "2026-06-19T18:00:00Z",
        },
      ],
    });
    renderAt("/approvals");
    expect(await screen.findByText("1 request is waiting for a decision")).toBeInTheDocument();
    expect(apiMock.singleOperator).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: /approve as the only operator/i })).not.toBeInTheDocument();
  });

  it("lets a profile reader inspect a request but does not offer a decision", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["profiles:read"], subject: "profile-reader", tenant_id: "t1" });
    apiMock.profileEditApprovals.mockResolvedValue({
      items: [
        {
          id: "profile-approval-read-only",
          kind: "profile_edit",
          resource: "profile:qa-read-only",
          profile_name: "qa-read-only",
          requester: "profile-requester",
          spec: { requires_approval: true },
          spec_sha256: "sha256:abcd",
          required_approvals: 1,
          approvals: [],
          state: "awaiting_approval",
          created_at: "2026-06-19T17:00:00Z",
          expires_at: "2026-06-19T18:00:00Z",
        },
      ],
    });
    const user = userEvent.setup();
    renderAt("/approvals");
    expect(await screen.findByText("1 request is waiting for a decision")).toBeInTheDocument();
    expect(screen.getByText(/profiles:write is required to decide it/)).toBeInTheDocument();
    await user.click(screen.getByText("All pending requests and evidence"));
    const queue = screen.getByRole("region", { name: "Certificate rule changes waiting for review" });
    await user.click(within(queue).getByRole("button", { name: "Review request" }));
    expect(within(screen.getByRole("dialog", { name: "Review request" })).getByRole("button", { name: "Approve request" })).toBeDisabled();
    expect(apiMock.approveProfileEditApproval).not.toHaveBeenCalled();
  });

  it("counts the certificate requests waiting on the server, not the ones in the newest page", async () => {
    apiMock.issuanceRequests.mockResolvedValue({
      items: [
        {
          id: "only-one",
          tenant_id: "t1",
          subject: "a.test",
          requester: "someone",
          status: "requested",
          created_at: "2026-06-19T17:00:00Z",
          expires_at: "2026-06-19T18:00:00Z",
        },
      ],
      open: 300,
      total: 450,
      guidance: "",
    });
    renderAt("/approvals");
    expect(await screen.findByText("300 requests are waiting for a decision")).toBeVisible();
  });

  it("surfaces a failed signing attempt even when no reviewer decision is pending", async () => {
    apiMock.issuanceRequests.mockResolvedValue({
      items: [
        ...Array.from({ length: 25 }, (_, i) => ({
          id: "historical-" + i,
          status: "issued",
          subject: "old" + i + ".test",
          tenant_id: "t1",
          requester: "demo-admin",
        })),
        {
          id: "lost-reply",
          tenant_id: "t1",
          subject: "orders.test",
          requester: "demo-admin",
          identity_id: "vault-id",
          status: "approved",
          issuance_status: "issuance_failed",
          issuance_failure_code: "external_ca_vault_result_unconfirmed",
          created_at: "2026-06-19T17:00:00Z",
          expires_at: "2026-06-19T18:00:00Z",
        },
      ],
      open: 0,
      guidance: "",
    });
    renderAt("/approvals");
    expect(await screen.findByText(/Vault may already have signed/)).toBeVisible();
    expect(screen.getByText("0 requests are waiting for a decision")).toBeVisible();
    expect(screen.getByRole("button", { name: "Check signing status for orders.test" })).toBeVisible();
    expect(screen.getByText("Decision lifecycle and history").closest("details")).not.toHaveAttribute("open");
    expect(screen.queryByText("Nothing needs approval right now")).toBeNull();
    expect(screen.queryByText("old0.test")).toBeNull();
    await userEvent.setup().click(screen.getByText("Decision lifecycle and history"));
    expect(await screen.findByText("old0.test")).toBeVisible();
    expect(screen.getAllByText(/Vault may already have signed/)).toHaveLength(1);
  });

  it("answers what needs approval before revealing request history and specialized tools", async () => {
    apiMock.issuanceRequests.mockResolvedValue({
      items: [
        {
          id: "issuance-request-issued-1",
          tenant_id: "t1",
          subject: "qa-design-partner-mtls",
          requester: "demo-admin",
          status: "issued",
          created_at: "2026-06-19T17:00:00Z",
          expires_at: "2026-06-19T18:00:00Z",
          issued_by: "se-demo-operator",
          justification: "Design-partner QA proof for a service mTLS certificate",
        },
      ],
      open: 0,
      guidance: "",
    });
    const user = userEvent.setup();
    renderAt("/approvals");

    expect(await screen.findByRole("heading", { level: 1, name: "Requests waiting for approval" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Requests waiting for approval" })).toHaveAttribute("href", "/approvals");
    expect(screen.getByText("What change is requested, why, and its consequence.", { exact: true })).toBeInTheDocument();
    expect(screen.getByText("Policy result, requester, evidence, dual-control history.", { exact: true })).toBeInTheDocument();
    expect(await screen.findByRole("heading", { level: 2, name: "Nothing needs approval right now" })).toBeInTheDocument();
    expect(screen.getByText("0 requests are waiting for a decision", { exact: true })).toBeInTheDocument();

    const actions = screen.getByTestId("page-depth-operate");
    expect(within(actions).getAllByRole("button")).toHaveLength(1);
    expect(within(actions).getByRole("button", { name: "Review request" })).toBeDisabled();
    expect(screen.queryByRole("form")).not.toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    expect(document.querySelectorAll("main input, main select, main textarea")).toHaveLength(0);
    expect(apiMock.ticketIntakeSchedules).not.toHaveBeenCalled();

    for (const title of ["All pending requests and evidence", "Decision lifecycle and history", "Specialized approval tools"]) {
      expect(screen.getByText(title, { exact: true }).closest("details")).not.toHaveAttribute("open");
    }

    await user.click(await screen.findByText("Decision lifecycle and history", { exact: true }));
    expect(await screen.findByRole("heading", { name: "Issuance requests" })).toBeInTheDocument();
    expect(screen.getByText("qa-design-partner-mtls", { exact: true })).toBeInTheDocument();
    await waitFor(() => expect(apiMock.ticketIntakeSchedules).toHaveBeenCalledTimes(1));

    await user.click(screen.getByText("Specialized approval tools", { exact: true }));
    expect(screen.getByRole("form", { name: "Approve ephemeral credential" })).toBeInTheDocument();
  });

  const identifiers = {
    common_name: "gateway.example.test",
    dns_names: ["api.example.test", "payments.example.test"],
    ip_addresses: ["192.0.2.31"],
    email_addresses: ["ra-team@example.test"],
    uris: ["spiffe://example.test/payments"],
    requested_ekus: ["serverAuth", "clientAuth"],
    key_algorithm: "ECDSA",
    key_bits: 256,
    spki_sha256: "public-key-fingerprint",
    csr_sha256: "request-der-fingerprint",
  };
  const intake = {
    id: "request-origin",
    tenant_id: "t1",
    subject: "Payments gateway",
    requester: "operator@example.test",
    status: "requested",
    created_at: "2026-08-30T16:00:00Z",
    expires_at: "2026-09-06T16:00:00Z",
    csr_supplied: true,
    csr_identifiers: identifiers,
    requested_ttl_seconds: 2592000,
  };

  it("shows the actual signing names, key and requested lifetime before an intake decision", async () => {
    apiMock.issuanceRequests.mockResolvedValue({ items: [intake], open: 1, guidance: "" });
    const user = userEvent.setup();
    renderAt("/approvals");
    expect(await screen.findByRole("heading", { name: "Issue a credential for Payments gateway" })).toBeInTheDocument();
    await user.click(screen.getByTestId("page-depth-operate").querySelector("button")!);
    const dialog = await screen.findByRole("dialog", { name: "Review request" });
    for (const fact of [
      "gateway.example.test",
      "api.example.test",
      "payments.example.test",
      "192.0.2.31",
      "ra-team@example.test",
      "spiffe://example.test/payments",
      "serverAuth",
      "clientAuth",
      "ECDSA",
      "256 bits",
      "public-key-fingerprint",
      "request-der-fingerprint",
      "Requested certificate lifetime",
      "30 days",
      "Decision window ends",
    ])
      expect(dialog).toHaveTextContent(fact);
    expect(dialog).not.toHaveTextContent("Effective certificate lifetime");
    expect(apiMock.approveIssuanceRequest).not.toHaveBeenCalled();
  });

  it("shows the exact reviewed rule limit separately from the requested lifetime before approval", async () => {
    apiMock.issuanceRequests.mockResolvedValue({ items: [{ ...intake, profile: "payments:2", profile_limited_ttl_seconds: 172800 }], open: 1, guidance: "" });
    const user = userEvent.setup();
    renderAt("/approvals");
    await user.click(await screen.findByRole("button", { name: "Review request" }));
    const dialog = await screen.findByRole("dialog", { name: "Review request" });
    for (const fact of ["Requested certificate lifetime", "30 days", "Maximum lifetime for this request", "48 hours", "payments:2"]) {
      expect(dialog).toHaveTextContent(fact);
    }
    expect(dialog).not.toHaveTextContent("Effective certificate lifetime");
    expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeEnabled();
  });

  it("keeps the evidence readable and explains both unavailable certificate decisions to a viewer", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["certs:read"], subject: "viewer", tenant_id: "t1" });
    apiMock.issuanceRequests.mockResolvedValue({ items: [intake], open: 1, guidance: "" });
    const user = userEvent.setup();
    renderAt("/approvals");
    const review = await screen.findByRole("button", { name: "Review request" });
    await waitFor(() => expect(review).toBeEnabled());
    await user.click(review);
    const dialog = await screen.findByRole("dialog", { name: "Review request" });
    expect(dialog).toHaveTextContent(intake.id);
    for (const name of ["Approve request", "Deny request"]) {
      const decision = within(dialog).getByRole("button", { name });
      expect(decision).toBeDisabled();
      expect(decision).toHaveAccessibleDescription(/certs:issue/i);
      await user.click(decision);
    }
    expect(review).toHaveAccessibleDescription(/certs:issue/i);
    expect(within(dialog).getByText(/share the request ID/i)).toBeVisible();
    expect(apiMock.approveIssuanceRequest).not.toHaveBeenCalled();
    expect(apiMock.denyIssuanceRequest).not.toHaveBeenCalled();
  });

  it("explains why the old rule cannot be approved while leaving rejection available", async () => {
    apiMock.issuanceRequests.mockResolvedValue({
      items: [{ ...intake, profile: "payments:1", profile_limited_ttl_seconds: 86400, profile_inactive: true }],
      open: 1,
      guidance: "",
    });
    const user = userEvent.setup();
    renderAt("/approvals");
    await user.click(await screen.findByRole("button", { name: "Review request" }));
    const dialog = await screen.findByRole("dialog", { name: "Review request" });
    expect(dialog).toHaveTextContent("This certificate rule is no longer active");
    expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeDisabled();
    expect(within(dialog).getByRole("button", { name: "Approve request" })).toHaveAccessibleDescription(/no longer active/i);
    expect(within(dialog).getByRole("button", { name: "Deny request" })).toBeEnabled();
  });

  it("uses the signing record for the policy limit and CSR even when the request list contains a lookalike", async () => {
    apiMock.approvalRequests.mockResolvedValue([
      approvalRequest({
        certificate_review: {
          issuance_request_id: intake.id,
          csr_supplied: true,
          csr_identifiers: identifiers,
          requested_ttl_seconds: 2592000,
          effective_ttl_seconds: 21600,
          profile: "payments",
          profile_version: 7,
        },
      }),
    ]);
    apiMock.issuanceRequests.mockResolvedValue({
      items: [{ ...intake, id: "lookalike", identity_id: "jit-1", status: "approved", csr_identifiers: { ...identifiers, common_name: "stale.example.test" } }],
      open: 0,
      guidance: "",
    });
    const user = userEvent.setup();
    renderAt("/approvals");
    await user.click(await screen.findByRole("button", { name: "Review request" }));
    const dialog = await screen.findByRole("dialog", { name: "Review request" });
    for (const fact of [
      "request-origin",
      "payments:7",
      "gateway.example.test",
      "Requested certificate lifetime",
      "30 days",
      "Effective certificate lifetime",
      "6 hours",
      "256 bits",
    ])
      expect(dialog).toHaveTextContent(fact);
    expect(dialog).not.toHaveTextContent("stale.example.test");
  });

  it("never borrows CSR fields from another approval when the bound signing details are unavailable", async () => {
    apiMock.approvalRequests.mockResolvedValue([
      approvalRequest({ certificate_review: { csr_supplied: true, requested_ttl_seconds: 3600, effective_ttl_seconds: 90 } }),
    ]);
    apiMock.issuanceRequests.mockResolvedValue({ items: [{ ...intake, identity_id: "jit-1", status: "approved" }], open: 0, guidance: "" });
    const user = userEvent.setup();
    renderAt("/approvals");
    await user.click(await screen.findByRole("button", { name: "Review request" }));
    const dialog = await screen.findByRole("dialog", { name: "Review request" });
    expect(dialog).toHaveTextContent("1 hour");
    expect(dialog).toHaveTextContent("90 seconds");
    expect(dialog).toHaveTextContent("The public signing request details are unavailable");
    expect(dialog).not.toHaveTextContent("gateway.example.test");
    expect(dialog).not.toHaveTextContent("No requester CSR");
  });

  it("reviews a first-class JIT certificate request directly, then reveals the safe issuance step", async () => {
    apiMock.issuanceRequests.mockResolvedValue({
      items: [
        {
          id: "issuance-request-jit-1",
          tenant_id: "t1",
          subject: "payments-jit-mtls",
          owner_id: "owner-payments",
          profile: "service-mtls:4",
          requester: "requester@example.test",
          justification: "Temporary mTLS access for the approved deployment window",
          status: "requested",
          expires_at: "2026-09-06T16:00:00Z",
          created_at: "2026-08-30T16:00:00Z",
        },
      ],
      open: 1,
      guidance: "Approval is a decision; issuance is a separate, recoverable step.",
    });
    const user = userEvent.setup();
    renderAt("/approvals");

    expect(await screen.findByRole("heading", { name: "Issue a credential for payments-jit-mtls" })).toBeInTheDocument();
    await user.click(screen.getByTestId("page-depth-operate").querySelector("button")!);

    const dialog = screen.getByRole("dialog", { name: "Review request" });
    expect(within(dialog).getByText("Temporary mTLS access for the approved deployment window")).toBeInTheDocument();
    expect(within(dialog).getByText("service-mtls:4")).toBeInTheDocument();
    expect(within(dialog).getByText("owner-payments")).toBeInTheDocument();
    expect(within(dialog).getByText("issuance-request-jit-1")).toBeInTheDocument();
    expect(within(dialog).getAllByText(/permits a separate issuance step/i).length).toBeGreaterThan(0);
    expect(within(dialog).getByRole("link", { name: /audit trail/i })).toHaveAttribute("href", "/audit?q=issuance-request-jit-1");

    await user.click(within(dialog).getByRole("button", { name: "Approve request" }));
    await waitFor(() => expect(apiMock.approveIssuanceRequest).toHaveBeenCalledWith("issuance-request-jit-1"));
    expect(await screen.findByRole("status")).toHaveTextContent(/issue approval recorded/i);
    expect(screen.getByText("Decision lifecycle and history", { exact: true }).closest("details")).toHaveAttribute("open");
  });

  it("requires a reason before denying a first-class JIT certificate request", async () => {
    apiMock.issuanceRequests.mockResolvedValue({
      items: [
        {
          id: "issuance-request-jit-deny",
          tenant_id: "t1",
          subject: "payments-jit-mtls",
          owner_id: "owner-payments",
          profile: "service-mtls:4",
          requester: "requester@example.test",
          justification: "Temporary mTLS access for the approved deployment window",
          status: "requested",
          expires_at: "2026-09-06T16:00:00Z",
          created_at: "2026-08-30T16:00:00Z",
        },
      ],
      open: 1,
      guidance: "",
    });
    const user = userEvent.setup();
    renderAt("/approvals");

    await user.click(await screen.findByRole("button", { name: "Review request" }));
    const dialog = screen.getByRole("dialog", { name: "Review request" });
    await user.click(within(dialog).getByRole("button", { name: "Deny request" }));
    const reason = within(dialog).getByRole("textbox", { name: "Why is this request being denied?" });
    await user.type(reason, "The requested host is outside the approved deployment scope.");
    await user.click(within(dialog).getByRole("button", { name: "Record denial" }));

    await waitFor(() =>
      expect(apiMock.denyIssuanceRequest).toHaveBeenCalledWith("issuance-request-jit-deny", "The requested host is outside the approved deployment scope."),
    );
    expect(await screen.findByRole("status")).toHaveTextContent(/issue request denied/i);
  });

  it("AUD-77 does not invent approval rows from issued or deployed identities", async () => {
    apiMock.identities.mockResolvedValue([
      {
        id: "issued-1",
        name: "issued-without-request",
        kind: "x509_certificate",
        owner_id: "owner-1",
        status: "issued",
      },
      {
        id: "deployed-1",
        name: "deployed-without-request",
        kind: "x509_certificate",
        owner_id: "owner-1",
        status: "deployed",
      },
    ]);
    apiMock.approvalRequests.mockResolvedValue([]);

    renderAt("/approvals");

    expect(await screen.findByRole("heading", { name: "Nothing needs approval right now" })).toBeInTheDocument();
    expect(screen.queryByRole("table", { name: "Pending approval requests" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /approve revoke for/i })).not.toBeInTheDocument();
    expect(apiMock.approvalRequests).toHaveBeenCalledTimes(1);
    expect(apiMock.identities).not.toHaveBeenCalled();
  });

  it("A264 blocks cloud approval until the exact native change intent is visible", async () => {
    apiMock.approvalRequests.mockResolvedValue([
      approvalRequest({ resource_kind: "cloud_machine", action: "tighten_policy", resource_id: "cloud-plan", resource_name: "owned-workload" }),
    ]);
    let complete!: (value: CloudMachineChange) => void;
    vi.mocked(getCloudMachineChange).mockReturnValue(
      new Promise<CloudMachineChange>((resolve) => {
        complete = resolve;
      }),
    );
    const user = userEvent.setup();
    renderAt("/approvals");
    expect(await screen.findByRole("heading", { name: "Restrict a captured permission for owned-workload" })).toBeInTheDocument();
    await user.click(screen.getByTestId("page-depth-operate").querySelector("button")!);
    const dialog = await screen.findByRole("dialog", { name: "Review request" });
    expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeDisabled();
    complete({
      id: "cloud-plan",
      intent_digest: "sha256:8ec59a9c",
      intent: {
        action: "tighten_policy",
        principal_arn: "arn:aws:iam::111122223333:user/owned-workload",
        policy_document: btoa('{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::owned/report"}]}'),
      },
    } as CloudMachineChange);
    expect(await within(dialog).findByText(/"Effect":"Deny"/)).toBeInTheDocument();
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeEnabled());
    await user.click(within(dialog).getByRole("button", { name: "Approve request" }));
    await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledWith("approval-request-1", "sha256:8ec59a9c"));
  });

  it("reviews a pending PAM activation and submits the exact request and digest", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["access:approve"], subject: "reviewer", tenant_id: "t1" });
    apiMock.approvalRequests.mockResolvedValue([
      {
        ...approvalRequest(),
        resource_kind: "pam",
        resource_id: "pam:lab-session",
        resource_name: "postgres/lab:reader",
        action: "activate",
        reason: "Inspect the reporting replica",
        from_state: "attested",
        to_state: "active",
        evidence_refs: ["pam-ttl-seconds:900", "pam-subject:lab-operator"],
      },
    ]);
    const user = userEvent.setup();
    renderAt("/approvals");
    expect(await screen.findByRole("heading", { name: "Allow temporary access to postgres/lab:reader" })).toBeInTheDocument();
    await user.click(screen.getByTestId("page-depth-operate").querySelector("button")!);
    const dialog = screen.getByRole("dialog", { name: "Review request" });
    expect(within(dialog).getByText(/requester can activate/i)).toBeInTheDocument();
    expect(within(dialog).getByText("pam-ttl-seconds:900")).toBeInTheDocument();
    expect(within(dialog).getAllByText("Inspect the reporting replica").length).toBeGreaterThan(0);
    await user.click(within(dialog).getByRole("button", { name: "Approve request" }));
    await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledWith("approval-request-1", "sha256:8ec59a9c"));
    expect(apiMock.approveIdentityAction).not.toHaveBeenCalled();
  });

  it("keeps a future operation visible without offering an uninformed approval", async () => {
    apiMock.approvalRequests.mockResolvedValue([{ ...approvalRequest(), resource_kind: "future", action: "future_change" }]);
    const user = userEvent.setup();
    renderAt("/approvals");
    expect(await screen.findByRole("heading", { name: /future_change.*jit-db/ })).toBeInTheDocument();
    await user.click(screen.getByTestId("page-depth-operate").querySelector("button")!);
    const dialog = screen.getByRole("dialog", { name: "Review request" });
    expect(within(dialog).getByText(/update the console/i)).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeDisabled();
    expect(apiMock.approveApprovalRequest).not.toHaveBeenCalled();
  });

  it("AUD-77 approves a genuine served request by immutable request id and digest", async () => {
    apiMock.identities.mockResolvedValue([]);
    apiMock.approvalRequests.mockResolvedValue([approvalRequest()]);
    const user = userEvent.setup();

    renderAt("/approvals");

    expect(await screen.findByRole("heading", { name: "Issue a credential for jit-db" })).toBeInTheDocument();
    expect(screen.getByText("This permits a separate issuance step. It does not mint a credential by itself.")).toBeInTheDocument();
    await user.click(screen.getByTestId("page-depth-operate").querySelector("button")!);
    const dialog = screen.getByRole("dialog", { name: "Review request" });
    await waitFor(() => expect(within(dialog).getByRole("heading", { name: "Review request" })).toHaveFocus());
    expect(within(dialog).getByText("approval-request-1")).toBeInTheDocument();
    expect(within(dialog).getByText("transition:0")).toBeInTheDocument();
    expect(within(dialog).getAllByText("issue the requested workload credential").length).toBeGreaterThan(0);
    expect(within(dialog).getByText("ticket:SEC-77")).toBeInTheDocument();
    expect(within(dialog).getByText("sha256:8ec59a9c")).toBeInTheDocument();
    expect(within(dialog).getByText(/does not mint a credential by itself/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/server placed this exact intent in the protected queue/i)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Approve request" }));

    await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledWith("approval-request-1", "sha256:8ec59a9c"));
    expect(apiMock.approveIdentityAction).not.toHaveBeenCalled();
  });

  it("keeps a completed general identity approval in paged decision history after the pending queue drains", async () => {
    apiMock.approvalRequests.mockResolvedValue([]);
    apiMock.approvalRequestHistory.mockResolvedValue({
      items: [
        approvalRequest({
          id: "9ad5d227-ce22-56e3-9296-baf4d0f591e6",
          resource_id: "daf71dc5-de6f-4188-a4eb-5ffcc2c16d18",
          resource_name: "qa-identity-approval",
          approval_count: 2,
          required_approvals: 2,
          status: "consumed",
        }),
      ],
      next_cursor: "older-page",
    });
    const user = userEvent.setup();
    renderAt("/approvals");
    expect(await screen.findByRole("heading", { name: "Nothing needs approval right now" })).toBeInTheDocument();
    await user.click(screen.getByText("Decision lifecycle and history", { exact: true }));
    const history = await screen.findByRole("region", { name: "Operation decision history" });
    expect(await within(history).findByText("qa-identity-approval")).toBeInTheDocument();
    expect(within(history).getByText(/9ad5d227-ce22-56e3-9296-baf4d0f591e6/)).toBeInTheDocument();
    expect(within(history).getByText("2/2")).toBeInTheDocument();
    expect(within(history).getByText("Consumed")).toBeInTheDocument();
    expect(within(history).getByRole("link", { name: "Audit trail" })).toHaveAttribute(
      "href",
      "/audit?q=9ad5d227-ce22-56e3-9296-baf4d0f591e6+sha256%3A8ec59a9c",
    );
    expect(apiMock.approvalRequestHistory).toHaveBeenCalledWith({ cursor: "", limit: 100 });
    expect(within(history).getByRole("button", { name: "Load older decisions" })).toBeEnabled();
  });

  it("loads older completed decisions when newer pending requests fill the first history page", async () => {
    apiMock.approvalRequestHistory.mockImplementation(async ({ cursor }: { cursor: string }) =>
      cursor
        ? { items: [approvalRequest({ id: "older-denied-request", status: "denied", approval_count: 0, resource_name: "older-target" })], next_cursor: "" }
        : { items: [approvalRequest({ id: "newer-pending-request", resource_name: "newer-target" })], next_cursor: "older-page" },
    );
    const user = userEvent.setup();
    renderAt("/approvals");
    await user.click(await screen.findByText("Decision lifecycle and history", { exact: true }));
    const history = await screen.findByRole("region", { name: "Operation decision history" });
    expect(within(history).queryByText("newer-target")).not.toBeInTheDocument();
    await user.click(within(history).getByRole("button", { name: "Load older decisions" }));
    expect(await within(history).findByText("older-target")).toBeInTheDocument();
    expect(within(history).getByText("Denied")).toBeInTheDocument();
    expect(within(history).queryByRole("button", { name: "Load older decisions" })).not.toBeInTheDocument();
    expect(apiMock.approvalRequestHistory).toHaveBeenNthCalledWith(1, { cursor: "", limit: 100 });
    expect(apiMock.approvalRequestHistory).toHaveBeenNthCalledWith(2, { cursor: "older-page", limit: 100 });
  });

  it("reviews consequence and records a reasoned rejection against the immutable intent", async () => {
    apiMock.approvalRequests.mockResolvedValue([approvalRequest({ action: "revoke", reason: "credential confirmed compromised" })]);
    const user = userEvent.setup();
    renderAt("/approvals");

    expect(await screen.findByText(/can interrupt systems still using the credential/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Review request" }));
    const dialog = screen.getByRole("dialog", { name: "Review request" });
    expect(dialog).toHaveClass("max-h-[calc(100dvh-2rem)]", "overflow-y-auto", "overscroll-contain");
    expect(within(dialog).getByText(/credential values and private keys never enter this review/i)).toBeInTheDocument();
    expect(dialog.textContent).not.toMatch(/BEGIN .* PRIVATE KEY|raw token/i);
    await user.click(within(dialog).getByRole("button", { name: "Deny request" }));
    await user.type(within(dialog).getByRole("textbox", { name: "Why is this request being denied?" }), "Evidence does not justify the outage");
    await user.click(within(dialog).getByRole("button", { name: "Record denial" }));

    await waitFor(() =>
      expect(apiMock.denyApprovalRequest).toHaveBeenCalledWith("approval-request-1", "sha256:8ec59a9c", "Evidence does not justify the outage"),
    );
    expect(apiMock.approveApprovalRequest).not.toHaveBeenCalled();
  });

  it("describes managed-key deletion honestly while a cloud provider retains material", async () => {
    apiMock.approvalRequests.mockResolvedValue([
      approvalRequest({
        resource_id: "6c42aaca-baff-4585-adba-0006f8e29ac2",
        resource_name: "6c42aaca-baff-4585-adba-0006f8e29ac2",
        resource_kind: "managed_key",
        action: "managedkey:zeroize",
        reason: "authorize one exact managed-key zeroize command",
      }),
    ]);
    const user = userEvent.setup();
    renderAt("/approvals");

    expect(await screen.findByRole("heading", { name: "Request deletion 6c42aaca-baff-4585-adba-0006f8e29ac2" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Review request" }));
    const dialog = screen.getByRole("dialog", { name: "Review request" });
    expect(within(dialog).getByText(/cloud providers retain the key until their deadline/)).toBeInTheDocument();
    expect(within(dialog).queryByText(/permanently remove|permanent removal/i)).not.toBeInTheDocument();
  });

  it("binds an ephemeral client request id to the genuine queue UUID and digest", async () => {
    apiMock.approvalRequests.mockResolvedValue([
      approvalRequest({
        id: "019fec49-6641-7131-ae7f-17f7ea4b5e0e",
        intent_digest: "sha256:ephemeral",
        resource_id: "jit-client-7",
        resource_name: "ephemeral jit-client-7",
        resource_kind: "ephemeral",
      }),
    ]);
    const user = userEvent.setup();

    renderAt("/approvals");

    await user.click(await screen.findByText("Specialized approval tools", { exact: true }));
    const form = screen.getByRole("form", { name: "Approve ephemeral credential" });
    await user.type(within(form).getByRole("textbox", { name: "Request ID" }), "jit-client-7");
    await user.click(within(form).getByRole("button", { name: "Approve issue" }));

    await waitFor(() =>
      expect(apiMock.approveEphemeralCredential).toHaveBeenCalledWith("019fec49-6641-7131-ae7f-17f7ea4b5e0e", {
        action: "issue",
        request_id: "019fec49-6641-7131-ae7f-17f7ea4b5e0e",
        intent_digest: "sha256:ephemeral",
      }),
    );
  });

  it("registers /approvals, points navigation there, and approves as a distinct principal", async () => {
    apiMock.approvalRequests.mockResolvedValue([approvalRequest()]);
    const user = userEvent.setup();
    renderAt("/approvals");

    expect(await screen.findByRole("heading", { name: "Requests waiting for approval" })).toBeInTheDocument();
    // S-C1: the Platform space's sidebar row points here; the "Pending
    // approvals" urgency worklist lives on the Home plane's sidebar.
    expect(screen.getByRole("link", { name: /^Requests waiting for approval$/i })).toHaveAttribute("href", "/approvals");
    expect(await screen.findByText("dev@example.test")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Review request" }));
    const dialog = screen.getByRole("dialog", { name: "Review request" });
    // S-C18: the quorum renders structured have/need plus what is still
    // outstanding, so the raw "1/2" string is now split across elements.
    expect(within(dialog).getByText("1/2")).toBeInTheDocument();
    expect(within(dialog).getByRole("link", { name: /audit trail/i })).toHaveAttribute("href", "/audit?q=approval-request-1+sha256%3A8ec59a9c");

    await user.click(within(dialog).getByRole("button", { name: "Approve request" }));

    await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledWith("approval-request-1", "sha256:8ec59a9c"));
    expect(apiMock.approveIdentityAction).not.toHaveBeenCalled();
    expect(await screen.findByRole("status")).toHaveTextContent("issue approval recorded");
  });

  it("serves rotation approvals from the same inbox and posts the rotate action", async () => {
    apiMock.approveApprovalRequest.mockResolvedValue({ id: "rotation-request-1", status: "approved", approval_count: 2, required_approvals: 2 });
    apiMock.approvalRequests.mockResolvedValue([
      approvalRequest({
        id: "rotation-request-1",
        intent_digest: "sha256:rotate",
        resource_id: "rot-1",
        resource_name: "rotating-db",
        action: "rotate",
        requester: "sre@example.test",
        target_version: "transition:8",
      }),
    ]);
    const user = userEvent.setup();
    renderAt("/approvals");

    expect(await screen.findByRole("heading", { name: "Rotate rotating-db" })).toBeInTheDocument();
    expect(screen.getByText(/current credential stays unchanged until execution/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Review request" }));
    const dialog = screen.getByRole("dialog", { name: "Review request" });
    expect(within(dialog).getByRole("link", { name: /audit trail/i })).toHaveAttribute("href", "/audit?q=rotation-request-1+sha256%3Arotate");

    await user.click(within(dialog).getByRole("button", { name: "Approve request" }));

    await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledWith("rotation-request-1", "sha256:rotate"));
    expect(apiMock.approveIdentityAction).not.toHaveBeenCalled();
    expect(await screen.findByRole("status")).toHaveTextContent("rotate approval recorded");
  });

  it("renders a genuine secret-create request and decides its exact immutable intent", async () => {
    apiMock.approvalRequests.mockResolvedValue([
      approvalRequest({
        id: "secret-create-request-1",
        intent_digest: "sha256:secret-create",
        resource_id: "secret:payments/database",
        resource_name: "payments/database",
        resource_kind: "secret",
        action: "create",
        requester: "platform@example.test",
        target_version: "secret:0",
      }),
    ]);
    const user = userEvent.setup();
    renderAt("/approvals");

    expect(await screen.findByRole("heading", { name: "Create the secret payments/database" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Review request" }));
    await user.click(within(screen.getByRole("dialog", { name: "Review request" })).getByRole("button", { name: "Approve request" }));

    await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledWith("secret-create-request-1", "sha256:secret-create"));
    expect(apiMock.approveIdentityAction).not.toHaveBeenCalled();
  });

  it("disables self-approval with an accessible explanation", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "dev-1", tenant_id: "t1", email: "dev@example.test" });
    apiMock.approvalRequests.mockResolvedValue([approvalRequest({ resource_name: "own-request", requester: "dev@example.test", approval_count: 0 })]);
    renderAt("/approvals");

    await screen.findByRole("heading", { name: "1 request is waiting" });
    const primaryReview = screen.getByRole("button", { name: "Review request" });
    expect(primaryReview).toBeDisabled();
    expect(primaryReview).toHaveAccessibleDescription(/different person must decide/i);
    const user = userEvent.setup();
    await user.click(screen.getByText("All pending requests and evidence", { exact: true }));
    expect(await screen.findByRole("group", { name: "Scrollable columns for Pending approval requests" })).toHaveAttribute("tabindex", "0");
    const row = await screen.findByRole("row", { name: /own-request/i });
    await user.click(within(row).getByRole("button", { name: "Review request" }));
    const dialog = screen.getByRole("dialog", { name: "Review request" });
    const approve = within(dialog).getByRole("button", { name: "Approve request" });
    expect(approve).toBeDisabled();
    expect(approve).toHaveAccessibleDescription(/different person must approve or deny/i);
    expect(within(dialog).getByText(/audit record proves an independent review/i)).toBeInTheDocument();
  });

  it("renders empty, loading, permission-denied, and problem states", async () => {
    apiMock.approvalRequests.mockResolvedValueOnce([]);
    const empty = renderAt("/approvals");
    expect(await screen.findByRole("heading", { name: "Nothing needs approval right now" })).toBeInTheDocument();
    await userEvent.setup().click(screen.getByText("All pending requests and evidence", { exact: true }));
    expect(empty.container.querySelector('[data-state-primitive="empty"]')).toBeInTheDocument();
    empty.unmount();

    apiMock.approvalRequests.mockReturnValueOnce(new Promise(() => undefined));
    const loading = renderAt("/approvals");
    expect(await screen.findByRole("heading", { name: /checking what needs approval/i })).toBeInTheDocument();
    await userEvent.setup().click(screen.getByText("All pending requests and evidence", { exact: true }));
    expect(loading.container.querySelector('[data-state-primitive="loading"]')).toBeInTheDocument();
    loading.unmount();

    apiMock.approvalRequests.mockRejectedValue(new ApiError(403, JSON.stringify({ title: "Forbidden", detail: "missing required permission" })));
    const denied = renderAt("/approvals");
    expect(await screen.findByText("Permission denied", {}, { timeout: 3_000 })).toBeInTheDocument();
    expect(denied.container.querySelector('[data-state-primitive="permission-denied"]')).toBeInTheDocument();
    denied.unmount();

    // A session that ended is no missing right: the person signs in again and comes back.
    apiMock.approvalRequests.mockRejectedValue(new UnauthorizedError());
    const ended = renderAt("/approvals");
    expect(await screen.findByTestId("brand-mark", {}, { timeout: 3_000 })).toBeInTheDocument();
    expect(screen.queryByText("Permission denied")).toBeNull();
    ended.unmount();

    apiMock.approvalRequests.mockReset();
    apiMock.approvalRequests.mockRejectedValue(new ApiError(503, JSON.stringify({ title: "Bulkhead shed", detail: "approval queue is shedding" })));
    const failed = renderAt("/approvals");
    expect(await screen.findByRole("alert", {}, { timeout: 3_000 })).toHaveTextContent(/approval queue is shedding/i);
    expect(failed.container.querySelector('[data-state-primitive="error"]')).toBeInTheDocument();
  });

  it("applies audit query params from approval evidence links", async () => {
    apiMock.identities.mockResolvedValue([]);
    renderAt("/audit?type=identity.approval&q=jit-1+issue");

    await screen.findByRole("heading", { name: "Change history" });
    await waitFor(() =>
      expect(apiMock.auditWindow).toHaveBeenCalledWith(
        {
          type: "identity.approval",
          q: "jit-1 issue",
          limit: 50,
          window: "latest",
        },
        expect.any(AbortSignal),
      ),
    );
  });
});

it("A267 blocks reconciliation approval until its exact native manifest matches the grant", async () => {
  const digest = "frozen-native-intent";
  apiMock.approvalRequests.mockResolvedValue([
    approvalRequest({
      resource_kind: "pam_service_reconcile",
      resource_id: "native-plan",
      action: "reconcile",
      resource_name: "owned-service",
      to_state: digest,
      from_state: "version:7",
      target_version: "7",
      evidence_refs: ["service-dependent-intent:" + digest],
    }),
  ]);
  let release!: (value: unknown) => void;
  apiMock.pamServiceReconciliationReview.mockReturnValue(
    new Promise((resolve) => {
      release = resolve;
    }),
  );
  const user = userEvent.setup();
  renderAt("/approvals?request=approval-request-1");
  const dialog = await screen.findByRole("dialog", { name: "Review request" });
  expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeDisabled();
  release({
    intent_digest: digest,
    intent: {
      mode: "reconcile",
      expected_version: 7,
      reconcile: { dn: "CN=owned-reset,DC=example,DC=test", sid: "S-1-5-21-1-2-3-1002", guid: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
      plan: {
        id: "native-plan",
        account: { dn: "CN=owned-service,DC=example,DC=test", sid: "S-1-5-21-1-2-3-1001", guid: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
        secret_name: "ad/service",
        expires_at: "2099-01-01T00:00:00Z",
        order: [],
        hosts: [],
      },
      probes: [],
    },
  });
  await within(dialog).findByText("CN=owned-reset,DC=example,DC=test");
  await waitFor(() => expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeEnabled());
  await user.click(within(dialog).getByRole("button", { name: "Approve request" }));
  await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledWith("approval-request-1", "sha256:8ec59a9c"));
});

it.each(["digest", "plan", "version"])("A267 refuses a reconciliation manifest with mismatched %s", async (mismatch) => {
  const digest = "frozen-native-intent";
  apiMock.approvalRequests.mockResolvedValue([
    approvalRequest({
      resource_kind: "pam_service_reconcile",
      resource_id: "native-plan",
      action: "reconcile",
      to_state: digest,
      from_state: "version:7",
      target_version: "7",
      evidence_refs: ["service-dependent-intent:" + digest],
    }),
  ]);
  apiMock.pamServiceReconciliationReview.mockResolvedValue({
    intent_digest: mismatch === "digest" ? "other" : digest,
    intent: {
      mode: "reconcile",
      expected_version: mismatch === "version" ? 8 : 7,
      reconcile: { dn: "CN=owned-reset,DC=example,DC=test" },
      plan: { id: mismatch === "plan" ? "other" : "native-plan" },
    },
  });
  renderAt("/approvals?request=approval-request-1");
  const dialog = await screen.findByRole("dialog", { name: "Review request" });
  await waitFor(() => expect(apiMock.pamServiceReconciliationReview).toHaveBeenCalled());
  expect(await within(dialog).findByText(/exact reconciliation manifest is unavailable/)).toBeInTheDocument();
  expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeDisabled();
  expect(apiMock.approveApprovalRequest).not.toHaveBeenCalled();
});

it("A267 keeps paged reconciliation approval closed until every exact page is available with approver-only access", async () => {
  for (const mock of Object.values(apiMock)) mock.mockReset();
  apiMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
  apiMock.me.mockResolvedValue({ permissions: ["access:approve"], subject: "independent-reviewer", tenant_id: "owned-tenant", email: "reviewer@example.test" });
  apiMock.approvalRequestHistory.mockResolvedValue({ items: [] });
  apiMock.profileEditApprovals.mockResolvedValue({ items: [] });
  apiMock.issuanceRequests.mockResolvedValue({ items: [], open: 0, guidance: "" });
  apiMock.ticketIntakeSchedules.mockResolvedValue({ items: [] });
  apiMock.approveApprovalRequest.mockResolvedValue({ status: "approved", approval_count: 2, required_approvals: 2 });
  const digest = "d".repeat(64),
    header = "a".repeat(64),
    first = "b".repeat(64),
    tail = "c".repeat(64);
  const id = "58200000-0000-4000-8000-000000000001";
  const account = {
    account_id: "58200000-0000-4000-8000-000000000002",
    dn: "CN=owned-service,DC=example,DC=test",
    sid: "S-1-5-21-1-2-3-1001",
    guid: "a".repeat(32),
  };
  const host = {
    binding: { account, agent_id: "58200000-0000-4000-8000-000000000003", enabled: true, revision: 7 },
    inventory_run_id: "58200000-0000-4000-8000-000000000004",
    inventory_digest: header,
    observed_at: "2099-01-01T00:00:00Z",
  };
  const intent = {
    mode: "reconcile",
    expected_version: 7,
    reconcile: { dn: "CN=owned-reset,DC=example,DC=test", sid: "S-1-5-21-1-2-3-1002", guid: "e".repeat(32) },
    plan: {
      version: 2,
      id,
      account,
      secret_name: "ad/service",
      expires_at: "2099-01-01T00:00:00Z",
      order: [],
      hosts: [],
      manifest: {
        version: 1,
        id,
        header_digest: header,
        digest,
        tail_digest: tail,
        page_count: 2,
        entry_count: 2,
        host_count: 1,
        expires_at: "2099-01-01T00:00:00Z",
      },
    },
    probes: [],
  };
  const pages = [first, tail].map((hash, n) => ({
    version: 1,
    id,
    header_digest: header,
    page_number: n,
    previous_digest: n ? first : header,
    digest: hash,
    hosts: [host],
    entries: [{ host, ref: { agent_id: host.binding.agent_id, family: "services", name: `owned-service-${n}` }, probe_id: `useful-work-${n}` }],
  }));
  apiMock.approvalRequests.mockResolvedValue([
    approvalRequest({
      resource_kind: "pam_service_reconcile",
      resource_id: id,
      action: "reconcile",
      to_state: digest,
      from_state: "version:7",
      target_version: "7",
      evidence_refs: ["service-dependent-intent:" + digest],
    }),
  ]);
  apiMock.pamServiceReconciliationReview.mockResolvedValue({ intent, intent_digest: digest });
  let release!: (page: unknown) => void;
  apiMock.pamServiceReconciliationReviewPage.mockImplementation(async (_id, n) =>
    n
      ? new Promise((resolve) => {
          release = resolve;
        })
      : pages[0],
  );
  const user = userEvent.setup();
  renderAt("/approvals?request=approval-request-1");
  const dialog = await screen.findByRole("dialog", { name: "Review request" });
  await within(dialog).findByText("CN=owned-reset,DC=example,DC=test");
  expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeDisabled();
  await within(dialog).findByText("owned-service-0", { exact: false });
  await user.click(within(dialog).getByRole("button", { name: "Next review page" }));
  await waitFor(() => expect(apiMock.pamServiceReconciliationReviewPage).toHaveBeenCalledWith(id, 1));
  expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeDisabled();
  release(pages[1]);
  await within(dialog).findByText("owned-service-1", { exact: false });
  await waitFor(() => expect(within(dialog).getByRole("button", { name: "Approve request" })).toBeEnabled());
  expect(apiMock.pamServiceDependentReviewPage).not.toHaveBeenCalled();
  await user.click(within(dialog).getByRole("button", { name: "Approve request" }));
  await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledWith("approval-request-1", "sha256:8ec59a9c"));
});

describe("withdrawing an own approval request", () => {
  it("offers the requester a Withdraw button on their own request and sends the withdrawal", async () => {
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "ra-1", tenant_id: "t1", email: "ra@example.test" });
    apiMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
    apiMock.singleOperator.mockResolvedValue({ enabled: false });
    apiMock.approvalRequests.mockResolvedValue([
      approvalRequest({ id: "own-1", requester: "ra@example.test" }),
      approvalRequest({ id: "other-1", requester: "dev@example.test" }),
    ]);
    apiMock.approvalRequestHistory.mockResolvedValue({ items: [], next_cursor: "" });
    apiMock.profileEditApprovals.mockResolvedValue({ items: [] });
    apiMock.issuanceRequests.mockResolvedValue({ items: [], open: 0, guidance: "" });
    apiMock.ticketIntakeSchedules.mockResolvedValue({ items: [] });
    apiMock.withdrawApprovalRequest.mockResolvedValue(approvalRequest({ id: "own-1", status: "superseded", ended_reason: "withdrawn_by_requester" }));
    const user = userEvent.setup();
    renderAt("/approvals");
    await user.click(await screen.findByText("All pending requests and evidence"));
    const buttons = await screen.findAllByRole("button", { name: "Withdraw" });
    expect(buttons).toHaveLength(1);
    await user.click(buttons[0]);
    await waitFor(() => expect(apiMock.withdrawApprovalRequest).toHaveBeenCalledWith("own-1"));
    expect(await screen.findByText(/withdrawn\. Nobody can approve it now/)).toBeInTheDocument();
  });
});
