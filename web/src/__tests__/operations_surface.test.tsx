import { asServed } from "@/test/asServed";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ApiError } from "@/lib/api";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AuthProvider } from "@/auth/AuthProvider";
import { AppRoutes } from "@/App";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    me: vi.fn(),
    authMethods: vi.fn().mockResolvedValue({ oidc: true, saml: false, ldap: false }),
    profiles: vi.fn(),
    caAuthorities: vi.fn(),
    getProfileVersion: vi.fn(),
    createProfile: vi.fn(),
    previewProfileRestore: vi.fn(),
    restoreProfileVersion: vi.fn(),
    auditEvents: vi.fn(),
    exportAudit: vi.fn(),
    graph: vi.fn(),
    graphBlastRadius: vi.fn(),
    graphReachable: vi.fn(),
    graphQuery: vi.fn(),
    risk: vi.fn(),
    contextualRiskPriorities: vi.fn(),
    nhiPolicyCompliance: vi.fn(),
    nhiOverPrivilegePosture: vi.fn(),
    nhiStalePosture: vi.fn(),
    handOffStaleNHIs: vi.fn(),
    owners: vi.fn(),
    nhiStaticPosture: vi.fn(),
    nhiExposurePosture: vi.fn(),
    nhiPostureAutomation: vi.fn(),
    rotationRuns: vi.fn(),
    rotationRun: vi.fn(),
    connectorDeliveries: vi.fn(),
    identities: vi.fn(),
    approvalRequests: vi.fn(),
    approveApprovalRequest: vi.fn(),
    denyApprovalRequest: vi.fn(),
    agentJobPosture: vi.fn(),
    operationsDashboard: vi.fn(),
    bulkheadStats: vi.fn(),
    renewalSLO: vi.fn(),
    approveIdentityAction: vi.fn(),
    transitionIdentity: vi.fn(),
  },
}));

vi.mock("@/lib/bootstrapApi", async (orig) => {
  const actual = await orig<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: apiMock };
});

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return {
    ...actual,
    api: {
      ...apiMock,
      auditWindow: (...args: Parameters<typeof actual.api.auditEvents>) =>
        apiMock.auditEvents(...args).then((events: Awaited<ReturnType<typeof actual.api.auditEvents>>) => ({ events })),
    },
  };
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

describe("operational console surface", () => {
  beforeEach(() => {
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1", email: "u@example.test" });
    apiMock.caAuthorities.mockResolvedValue({ items: [] });
    apiMock.rotationRuns.mockResolvedValue({ items: [] });
    apiMock.connectorDeliveries.mockResolvedValue({ items: [] });
    apiMock.identities.mockResolvedValue([]);
    apiMock.approvalRequests.mockResolvedValue([]);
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
    apiMock.operationsDashboard.mockResolvedValue({
      queues: { state: "ok", detail: "Draining", pending: 0, processing: 0, stranded: 0, failed: 0 },
    });
    apiMock.agentJobPosture.mockResolvedValue({ served: true, generated_at: "2026-06-19T17:00:00Z", claimable_kinds: [], queues: [] });
    apiMock.bulkheadStats.mockResolvedValue({ served: true, pools: [] });
    apiMock.renewalSLO.mockResolvedValue({
      window_days: 30,
      target_percent: 99,
      observed_percent: 100,
      succeeded: 0,
      failed: 0,
      total: 0,
      breached: false,
      budget_remaining_percent: 100,
      guidance: "No renewal runs in the window.",
    });
    apiMock.nhiPolicyCompliance.mockResolvedValue(emptyNHIPolicyCompliance());
    apiMock.nhiOverPrivilegePosture.mockResolvedValue(emptyNHIOverPrivilegePosture());
    apiMock.nhiStalePosture.mockResolvedValue(emptyNHIStalePosture());
    apiMock.owners.mockResolvedValue([]);
    apiMock.nhiStaticPosture.mockResolvedValue(emptyNHIStaticPosture());
    apiMock.nhiExposurePosture.mockResolvedValue(emptyNHIExposurePosture());
    apiMock.nhiPostureAutomation.mockResolvedValue({
      capability: "CAP-POST-06",
      generated_at: "2026-06-30T00:00:00Z",
      coverage: ["nhi_posture_rules"],
      policy_evaluated: 0,
      policy_evaluation_errors: 0,
      summary: { violations: 0, revoke: 0, right_size: 0, revoke_oauth_grant: 0, block_oauth_app: 0, report_only: 0, not_applicable: 0 },
      items: [],
      evidence_refs: [],
      per_tenant_sweep_limit: 25,
    });
    apiMock.contextualRiskPriorities.mockResolvedValue(emptyContextualRiskPriorities());
    apiMock.approveIdentityAction.mockResolvedValue({ resource: "req-1", action: "issue", approver: "ra", approvals: 1 });
    apiMock.transitionIdentity.mockResolvedValue({ id: "req-1", name: "requested-svc", status: "retired" });
  });

  it("does not present an empty renewal window as a measured 100% success rate", async () => {
    renderAt("/operations");

    const renewal = await screen.findByRole("region", { name: "Renewal reliability" });
    expect(await within(renewal).findByText("No completed renewals in the last 30 days.")).toBeInTheDocument();
    expect(within(renewal).queryByText("100% success")).not.toBeInTheDocument();
  });

  it("asks the server what is current and failed, and says all clear only when it counts none", async () => {
    apiMock.rotationRuns.mockResolvedValue({ items: [], total: 0, failed: 0 });
    apiMock.connectorDeliveries.mockResolvedValue({ items: [], total: 0, failed: 0 });
    renderAt("/operations");
    expect(await screen.findByText("No failed or waiting jobs.")).toBeInTheDocument();
    expect(apiMock.rotationRuns).toHaveBeenCalledWith({ limit: 100, attention: true });
    expect(apiMock.connectorDeliveries).toHaveBeenCalledWith({ limit: 100, attention: true });
  });

  it("does not say nothing failed while the server counts failures that the rows do not show", async () => {
    apiMock.rotationRuns.mockResolvedValue({ items: [], next_cursor: "more", total: 130, failed: 120 });
    apiMock.connectorDeliveries.mockResolvedValue({ items: [], total: 0, failed: 0 });
    renderAt("/operations");
    expect(await screen.findByText("120 failed jobs need review.")).toBeInTheDocument();
    expect(screen.getByText("10 jobs are queued or running.")).toBeInTheDocument();
    expect(screen.queryByText("No failed or waiting jobs.")).not.toBeInTheDocument();
  });

  it("shows the served renewal denominator and failed count with the observed rate", async () => {
    apiMock.renewalSLO.mockResolvedValue({
      window_days: 30,
      target_percent: 99,
      observed_percent: 90,
      succeeded: 9,
      failed: 1,
      total: 10,
      breached: true,
      budget_remaining_percent: 0,
      guidance: "Review failed renewal runs.",
    });
    renderAt("/operations");

    const renewal = await screen.findByRole("region", { name: "Renewal reliability" });
    expect(await within(renewal).findByText("90% success")).toBeInTheDocument();
    expect(within(renewal).getByText("9 succeeded · 1 failed · 10 total in 30 days")).toBeInTheDocument();
    expect(within(renewal).getByText("Below the 99% target")).toBeInTheDocument();
  });

  it("opens the exact linked run outside the loaded page and retains current host retry evidence", async () => {
    apiMock.rotationRuns.mockResolvedValue({ items: [] });
    apiMock.rotationRun.mockResolvedValue({
      id: "exact-run",
      tenant_id: "t1",
      identity_id: "mail-identity",
      status: "succeeded",
      trigger: "scheduled",
      created_at: "2026-09-13T03:21:00Z",
      updated_at: "2026-09-13T03:22:00Z",
      host_job: { id: 281, status: "delivered", attempts: 5, completed_at: "2026-09-13T03:22:00Z" },
    });
    const user = userEvent.setup();
    renderAt("/operations?run=exact-run");
    const dialog = await screen.findByRole("dialog", { name: "Rotation run exact-run" });
    expect(await within(dialog).findByText("mail-identity")).toBeInTheDocument();
    expect(apiMock.rotationRun).toHaveBeenCalledWith("exact-run");
    expect(within(dialog).getByText("Current host job").nextElementSibling).toHaveTextContent("281");
    expect(within(dialog).getByText("Host attempts started").nextElementSibling).toHaveTextContent("5");
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("shows a missing exact run as unavailable and permits recovery without a latest-run fallback", async () => {
    apiMock.rotationRun.mockRejectedValueOnce(new ApiError(404, "missing run")).mockResolvedValue({
      id: "missing-run",
      tenant_id: "t1",
      identity_id: "recovered-identity",
      status: "running",
      trigger: "scheduled",
      created_at: "2026-09-13T03:21:00Z",
      updated_at: "2026-09-13T03:21:00Z",
    });
    const user = userEvent.setup();
    renderAt("/operations?run=missing-run");
    const dialog = await screen.findByRole("dialog", { name: "Rotation run missing-run" });
    expect(await within(dialog).findByText("Rotation run unavailable")).toBeInTheDocument();
    expect(within(dialog).queryByText("succeeded")).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Refresh run" }));
    expect(await within(dialog).findByText("recovered-identity")).toBeInTheDocument();
    expect(within(dialog).getByText("No host job is bound to this run.")).toBeInTheDocument();
    expect(apiMock.rotationRun).toHaveBeenCalledTimes(2);
    expect(apiMock.rotationRun.mock.calls.every(([id]) => id === "missing-run")).toBe(true);
  });

  it("AUD-77 keeps issued and deployed identities out of operations without served approval requests", async () => {
    apiMock.identities.mockResolvedValue([
      { id: "issued-1", name: "issued-without-request", status: "issued" },
      { id: "deployed-1", name: "deployed-without-request", status: "deployed" },
    ]);
    apiMock.approvalRequests.mockResolvedValue([]);

    renderAt("/operations");

    expect(await screen.findByText("No failed or waiting jobs.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /approve revoke for/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /reject revoke for/i })).not.toBeInTheDocument();
    expect(apiMock.approvalRequests).toHaveBeenCalledTimes(1);
    expect(apiMock.identities).not.toHaveBeenCalled();
  });

  it("AUD-77 approves a genuine operations request by immutable request id and digest", async () => {
    apiMock.identities.mockResolvedValue([]);
    apiMock.approvalRequests.mockResolvedValue([
      {
        id: "approval-request-1",
        intent_digest: "sha256:8ec59a9c",
        resource_id: "jit-1",
        resource_name: "jit-db",
        resource_kind: "identity",
        action: "issue",
        requester: "dev@example.test",
        approval_count: 1,
        required_approvals: 2,
        status: "pending",
        created_at: "2026-06-19T17:00:00Z",
        expires_at: "2026-06-19T18:00:00Z",
      },
    ]);
    const user = userEvent.setup();

    renderAt("/operations");

    const approve = await screen.findByRole("button", { name: /approve issue for jit-db/i });
    await user.click(approve);

    await waitFor(() => expect(apiMock.approveApprovalRequest).toHaveBeenCalledWith("approval-request-1", "sha256:8ec59a9c"));
    expect(apiMock.approveIdentityAction).not.toHaveBeenCalled();
  });

  it("submits a governed rule and links the approval receipt without calling the rule active", async () => {
    apiMock.profiles.mockResolvedValue([]);
    apiMock.createProfile.mockResolvedValue({ approval_id: "pending-51", resource: "payments", state: "awaiting_approval" });
    const user = userEvent.setup();
    renderAt("/profiles");
    await user.click(await screen.findByRole("button", { name: "Create rule" }));
    await user.type(screen.getByLabelText("Rule name"), "payments");
    const flag = screen.getByRole("checkbox", { name: "Require approval" });
    expect(flag).not.toBeChecked();
    expect(flag).toHaveAccessibleDescription(/second person approves every certificate for the names this rule allows/i);
    expect(flag).toHaveAccessibleDescription(/renewing a certificate with the same names needs no new approval/i);
    await user.click(flag);
    expect(JSON.parse(screen.getByTestId("profile-spec-preview").textContent!)).toMatchObject({ requires_approval: true });
    await user.click(screen.getByRole("button", { name: "Expert JSON" }));
    expect(JSON.parse((screen.getByLabelText("JSON spec") as HTMLTextAreaElement).value)).toMatchObject({ requires_approval: true });
    await user.click(screen.getByRole("button", { name: "Guided form" }));
    expect(screen.getByRole("checkbox", { name: "Require approval" })).toBeChecked();
    await user.click(screen.getByRole("button", { name: "Create rule" }));
    const receipt = await screen.findByRole("status", { name: "Rule submission" });
    expect(receipt).toHaveTextContent("payments");
    expect(receipt).toHaveTextContent("pending-51");
    expect(receipt).toHaveTextContent(/waiting for approval/i);
    expect(within(receipt).getByRole("link", { name: "Requests waiting for approval" })).toHaveAttribute("href", "/approvals");
    expect(apiMock.createProfile).toHaveBeenCalledWith({ name: "payments", spec: expect.objectContaining({ requires_approval: true }) });
    expect(screen.queryByRole("button", { name: "View payments version 1" })).toBeNull();
  });

  it("sets how long certificates live by default and refuses a default above the maximum", async () => {
    apiMock.profiles.mockResolvedValue([]);
    apiMock.createProfile.mockResolvedValue({ id: "printers", name: "printers", version: 1, active: true });
    const user = userEvent.setup();
    renderAt("/profiles");
    await user.click(await screen.findByRole("button", { name: "Create rule" }));
    await user.type(screen.getByLabelText("Rule name"), "printers");
    const maximum = screen.getByLabelText("Maximum validity");
    const lifetime = screen.getByRole("textbox", { name: /Default lifetime/ });
    expect(lifetime).toHaveAccessibleDescription(/when the request names no lifetime/i);
    await user.clear(maximum);
    await user.type(maximum, "8784h");
    await user.type(lifetime, "9000h");
    await user.click(screen.getByRole("button", { name: "Create rule" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/not longer than the maximum lifetime/i);
    expect(apiMock.createProfile).not.toHaveBeenCalled();

    await user.clear(lifetime);
    await user.type(lifetime, "8760h");
    expect(JSON.parse(screen.getByTestId("profile-spec-preview").textContent!)).toMatchObject({ default_validity: "8760h", max_validity: "8784h" });
    await user.click(screen.getByRole("button", { name: "Create rule" }));
    await waitFor(() =>
      expect(apiMock.createProfile).toHaveBeenCalledWith({
        name: "printers",
        spec: expect.objectContaining({ default_validity: "8760h", max_validity: "8784h" }),
      }),
    );
  });

  it("proposes a lifetime change against the displayed version and keeps every other policy field", async () => {
    const spec = {
      max_validity: "168h",
      requires_approval: true,
      allowed_protocols: ["acme"],
      allowed_dns_suffixes: ["ridge.test"],
      acme_device_attestation: { enabled: true, format: "tpm", identifiers: ["node.ridge.test"] },
    };
    const current = { id: "p2", name: "ridge-web", version: 2, active: true, spec };
    apiMock.me.mockResolvedValue({ permissions: ["profiles:read", "profiles:write"], subject: "author", tenant_id: "t1" });
    apiMock.profiles.mockResolvedValue([current]);
    apiMock.getProfileVersion.mockResolvedValueOnce(current);
    apiMock.createProfile
      .mockRejectedValueOnce(new Error("The active rule changed. Reopen the latest version."))
      .mockResolvedValueOnce({ approval_id: "reviewed-rule", state: "awaiting_approval", resource: "ridge-web" });
    const user = userEvent.setup();
    renderAt("/profiles");
    await user.click(await screen.findByRole("button", { name: "View ridge-web version 2" }));
    await user.click(await screen.findByRole("button", { name: "Propose a change" }));
    const lifetime = screen.getByRole("textbox", { name: "Maximum lifetime" });
    expect(lifetime).toHaveValue("168h");
    expect(screen.getByLabelText(/Rule name/i)).toHaveAttribute("readonly");
    expect(screen.getByRole("button", { name: "Submit for review" })).toBeDisabled();
    await user.clear(lifetime);
    await user.type(lifetime, "192h");
    expect(JSON.parse(screen.getByTestId("profile-spec-preview").textContent!)).toEqual({ ...spec, max_validity: "192h" });
    await user.click(screen.getByRole("button", { name: "Submit for review" }));
    expect(await screen.findByText(/The active rule changed/)).toBeVisible();
    expect(lifetime).toHaveValue("192h");
    expect(apiMock.createProfile).toHaveBeenCalledWith({ name: "ridge-web", spec: { ...spec, max_validity: "192h" }, expected_active_version: 2 });
    await user.click(screen.getByRole("button", { name: "Submit for review" }));
    expect(await screen.findByText(/reviewed-rule/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Submit for review" })).not.toBeInTheDocument();
  });

  it("explains the disabled creation action and hides edits for a read-only operator", async () => {
    const current = { id: "p2", name: "reader-web", version: 2, active: true, spec: { max_validity: "216h" } };
    apiMock.me.mockResolvedValue({ permissions: ["profiles:read"], subject: "reader", tenant_id: "t1" });
    apiMock.profiles.mockResolvedValue([current]);
    apiMock.getProfileVersion
      .mockResolvedValueOnce(current)
      .mockResolvedValueOnce({ ...current, id: "p1", version: 1, active: false, spec: { max_validity: "168h" } });
    const user = userEvent.setup();
    renderAt("/profiles");
    await user.click(await screen.findByRole("button", { name: "View reader-web version 2" }));
    expect(await screen.findByRole("region", { name: /reader-web.*version 2/i })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Propose a change" })).not.toBeInTheDocument();
    const create = screen.getByRole("button", { name: "Create rule" });
    expect(create).toBeDisabled();
    expect(create).toHaveAccessibleDescription(/profiles:write/);
    await user.click(create);
    expect(screen.queryByLabelText(/Rule name/i)).not.toBeInTheDocument();
    expect(apiMock.createProfile).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Diff version" }));
    expect(await screen.findByRole("cell", { name: "168h" })).toBeVisible();
    // The longest lifetime is the default one too when the rule names no other.
    expect(screen.getAllByRole("cell", { name: "216h" })).toHaveLength(2);
    expect(screen.queryByRole("button", { name: "Review recovery" })).not.toBeInTheDocument();
    expect(screen.queryByRole("textbox", { name: "Why is recovery needed?" })).not.toBeInTheDocument();
    expect(apiMock.previewProfileRestore).not.toHaveBeenCalled();
    expect(apiMock.restoreProfileVersion).not.toHaveBeenCalled();
  });

  it("shows active and historical approval settings from the exact rule version", async () => {
    const active = { id: "p2", name: "payments", active: true, version: 2, spec: { requires_approval: true } };
    const prior = { id: "p1", name: "payments", active: false, version: 1, spec: {} };
    apiMock.profiles.mockResolvedValue([active, prior, { id: "p0", name: "unknown", version: 1, active: true }]);
    apiMock.getProfileVersion.mockResolvedValueOnce(prior).mockResolvedValueOnce(active);
    const user = userEvent.setup();
    renderAt("/profiles");
    expect(await screen.findByText("Required by this rule")).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: /issuance and revocation review/i })).toBeVisible();
    expect(screen.getByText("Rule settings unavailable")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "View payments version 1" }));
    const detail = await screen.findByRole("region", { name: /payments.*version 1/i });
    expect(screen.queryByRole("button", { name: "Propose a change" })).not.toBeInTheDocument();
    expect(within(detail).getByText("Issuance and revocation review")).toBeVisible();
    expect(within(detail).getByText("Follow deployment policy")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "View payments version 2" }));
    expect(within(await screen.findByRole("region", { name: /payments.*version 2/i })).getByText("Required by this rule")).toBeVisible();
  });

  it("keeps an approval requirement edited in JSON and refuses to lose unrepresented changes", async () => {
    apiMock.profiles.mockResolvedValue([]);
    const user = userEvent.setup();
    renderAt("/profiles");
    await user.click(await screen.findByRole("button", { name: "Create rule" }));
    await user.click(screen.getByRole("button", { name: "Expert JSON" }));
    const text = screen.getByLabelText("JSON spec") as HTMLTextAreaElement;
    const spec = { ...JSON.parse(text.value), requires_approval: true };
    const changed = JSON.stringify({ ...spec, max_validity: "12h" });
    fireEvent.change(text, { target: { value: changed } });
    await user.click(screen.getByRole("button", { name: "Guided form" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/keep your changes/i);
    expect(screen.getByLabelText("JSON spec")).toHaveValue(changed);
    await user.click(screen.getByRole("button", { name: "Expert JSON" }));
    expect(screen.getByLabelText("JSON spec")).toHaveValue(changed);
    fireEvent.change(text, { target: { value: JSON.stringify(spec) } });
    await user.click(screen.getByRole("button", { name: "Guided form" }));
    expect(screen.getByRole("checkbox", { name: "Require approval" })).toBeChecked();
    expect(apiMock.createProfile).not.toHaveBeenCalled();
  });

  it("routes to profiles, lists versions, and creates a profile", async () => {
    apiMock.profiles
      .mockResolvedValueOnce([{ id: "p1", name: "server", version: 1, active: true, created_by: "ra" }])
      .mockResolvedValueOnce([{ id: "p2", name: "server", version: 2, active: true, created_by: "ra" }]);
    apiMock.createProfile.mockResolvedValue({ id: "p1", name: "server", version: 2, active: true });
    const user = userEvent.setup();
    renderAt("/profiles");

    expect(await screen.findByRole("heading", { name: "Certificate rules" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Create rule/i })).toBeInTheDocument();
    expect(await screen.findByText("server")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Create rule/i }));
    await user.clear(screen.getByLabelText(/Rule name/i));
    await user.type(screen.getByLabelText(/Rule name/i), "server");
    await user.click(screen.getByLabelText("Ed25519"));
    await user.click(screen.getByLabelText("Hybrid-ML-DSA-44-ECDSA-P256"));
    await user.click(screen.getByLabelText("ML-DSA-65"));
    await user.click(screen.getByLabelText("SLH-DSA-SHA2-128s"));
    await user.click(screen.getByRole("button", { name: /Create rule/i }));

    await waitFor(() =>
      expect(apiMock.createProfile).toHaveBeenCalledWith({
        name: "server",
        spec: {
          allowed_key_algorithms: ["ECDSA", "Ed25519", "Hybrid-ML-DSA-44-ECDSA-P256", "ML-DSA-65", "SLH-DSA-SHA2-128s"],
          min_ecdsa_bits: 256,
          allowed_ekus: ["serverAuth"],
          max_validity: "2160h",
          allowed_protocols: ["api", "acme"],
        },
      }),
    );
  });

  it("reports wildcard permission on the selected version and clears the choice when ACME is removed", async () => {
    const active = { id: "p2", name: "payments", active: true, version: 2, spec: { allowed_protocols: ["acme"], allow_wildcards: true } };
    const prior = { id: "p1", name: "payments", active: false, version: 1, spec: { allowed_protocols: ["acme"] } };
    apiMock.profiles.mockResolvedValue([active, prior]);
    apiMock.getProfileVersion.mockResolvedValueOnce(prior).mockResolvedValueOnce(active);
    const user = userEvent.setup();
    renderAt("/profiles");
    await user.click(await screen.findByRole("button", { name: "View payments version 1" }));
    expect(await screen.findByText("Disabled by this rule")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "View payments version 2" }));
    expect(await screen.findByText("Allowed with DNS proof")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Create rule" }));
    const optIn = { name: "Allow ACME wildcard certificates" };
    await user.click(screen.getByRole("checkbox", optIn));
    const protocol = screen.getByRole("checkbox", { name: "acme" });
    await user.click(protocol);
    expect(screen.queryByRole("checkbox", optIn)).toBeNull();
    expect(JSON.parse(screen.getByTestId("profile-spec-preview").textContent!)).not.toHaveProperty("allow_wildcards");
    await user.click(protocol);
    expect(screen.getByRole("checkbox", optIn)).not.toBeChecked();
  });

  it("requires explicit ACME wildcard permission even on a trusted profile", async () => {
    apiMock.profiles.mockResolvedValue([]);
    apiMock.createProfile.mockResolvedValue({ id: "internal", name: "internal-acme", version: 1, active: true });
    const user = userEvent.setup();
    renderAt("/profiles");
    await user.click(await screen.findByRole("button", { name: "Create rule" }));
    await user.type(screen.getByLabelText("Rule name"), "internal-acme");
    await user.click(screen.getByRole("checkbox", { name: "Skip domain checks for EAB-bound internal accounts" }));
    const wildcard = screen.getByRole("checkbox", { name: "Allow ACME wildcard certificates" });
    expect(wildcard).not.toBeChecked();
    expect(wildcard).toHaveAccessibleDescription(/DNS.*even for trusted accounts/i);
    const preview = () => JSON.parse(screen.getByTestId("profile-spec-preview").textContent!);
    expect(preview()).not.toHaveProperty("allow_wildcards");
    await user.click(wildcard);
    expect(preview()).toMatchObject({ allow_wildcards: true, acme_auth_mode: "trust_authenticated" });
    await user.click(screen.getByRole("button", { name: "Expert JSON" }));
    const text = screen.getByLabelText("JSON spec") as HTMLTextAreaElement;
    expect(JSON.parse(text.value)).toMatchObject({ allow_wildcards: true });
    fireEvent.change(text, { target: { value: JSON.stringify({ ...JSON.parse(text.value), allow_wildcards: false }) } });
    await user.click(screen.getByRole("button", { name: "Guided form" }));
    expect(screen.getByRole("checkbox", { name: "Allow ACME wildcard certificates" })).not.toBeChecked();
    await user.click(screen.getByRole("checkbox", { name: "Allow ACME wildcard certificates" }));
    await user.click(screen.getByRole("button", { name: "Create rule" }));
    await waitFor(() =>
      expect(apiMock.createProfile).toHaveBeenCalledWith({
        name: "internal-acme",
        spec: expect.objectContaining({ allow_wildcards: true, acme_auth_mode: "trust_authenticated" }),
      }),
    );
  });

  it("lets an operator explicitly author an EAB-bound internal ACME rule", async () => {
    apiMock.profiles.mockResolvedValue([]);
    apiMock.createProfile.mockResolvedValue({ id: "internal", name: "internal-acme", version: 1, active: true });
    const user = userEvent.setup();
    renderAt("/profiles");
    await user.click(await screen.findByRole("button", { name: /Create rule/i }));
    await user.type(screen.getByLabelText(/Rule name/i), "internal-acme");
    await user.click(screen.getByRole("checkbox", { name: "Skip domain checks for EAB-bound internal accounts" }));
    await user.click(screen.getByRole("button", { name: /Create rule/i }));
    await waitFor(() =>
      expect(apiMock.createProfile).toHaveBeenCalledWith({
        name: "internal-acme",
        spec: expect.objectContaining({ acme_auth_mode: "trust_authenticated" }),
      }),
    );
  });

  it("selects an active private authority by name for enrollment and sends its exact ID", async () => {
    apiMock.profiles.mockResolvedValue([]);
    apiMock.createProfile.mockResolvedValue({ id: "devices", name: "device-rule", version: 1, active: true });
    const issuer = {
      id: "a7b81cfc-b728-4ae7-858c-fc97c4adda2e",
      common_name: "Device issuing CA",
      tenant_id: "t1",
      kind: "intermediate",
      status: "active",
      signer_handle: "fixture",
      not_after: "2099-08-16T10:00:00Z",
    };
    apiMock.caAuthorities.mockResolvedValue({
      items: [
        issuer,
        { ...issuer, id: "inactive", common_name: "Revoked CA", status: "revoked" },
        { ...issuer, id: "retired", common_name: "Former CA", status: "superseded" },
        { ...issuer, id: "offline", common_name: "Offline root", kind: "root", signer_handle: "" },
        { ...issuer, id: "expired", common_name: "Expired CA", not_after: "2000-01-01T00:00:00Z" },
      ],
    });
    const user = userEvent.setup();
    renderAt("/profiles");
    await user.click(await screen.findByRole("button", { name: /Create rule/i }));
    await user.type(screen.getByLabelText(/Rule name/i), "device-rule");
    const choice = await screen.findByRole("option", { name: /Device issuing CA/ });
    expect(screen.queryByRole("option", { name: /Revoked CA|Former CA|Offline root|Expired CA/ })).not.toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Private issuing authority" }), choice);
    expect(screen.getByLabelText("Issue through an external CA (optional)")).toBeDisabled();
    expect(screen.getByText(/ca.default_profile/)).toBeInTheDocument();
    await user.click(screen.getByRole("checkbox", { name: /^est$/i }));
    await user.click(screen.getByRole("button", { name: /Create rule/i }));
    await waitFor(() =>
      expect(apiMock.createProfile).toHaveBeenCalledWith({
        name: "device-rule",
        spec: expect.objectContaining({ managed_ca_id: issuer.id, allowed_protocols: ["acme", "est"] }),
      }),
    );
    expect(apiMock.createProfile.mock.calls[0][0].spec).not.toHaveProperty("upstream_external_ca");
  });

  it("A159 routes a rule's protocol issuance to a named external CA", async () => {
    apiMock.profiles.mockResolvedValue([]);
    apiMock.createProfile.mockResolvedValue({ id: "adcs", name: "adcs-web", version: 1, active: true });
    const user = userEvent.setup();
    renderAt("/profiles");
    await user.click(await screen.findByRole("button", { name: /Create rule/i }));
    await user.type(screen.getByLabelText(/Rule name/i), "adcs-web");
    await user.type(screen.getByLabelText("Issue through an external CA (optional)"), "corp-adcs-web");
    await user.click(screen.getByRole("button", { name: /Create rule/i }));
    await waitFor(() =>
      expect(apiMock.createProfile).toHaveBeenCalledWith({
        name: "adcs-web",
        spec: expect.objectContaining({ upstream_external_ca: "corp-adcs-web" }),
      }),
    );
  });

  it("surfaces served profile validation problems from the JSON fallback", async () => {
    apiMock.profiles.mockResolvedValue([]);
    apiMock.createProfile.mockRejectedValue(new ApiError(422, JSON.stringify({ detail: "max_validity exceeds the tenant profile ceiling" })));
    const user = userEvent.setup();
    renderAt("/profiles");

    await user.click(await screen.findByRole("button", { name: /Create rule/i }));
    await user.type(screen.getByLabelText(/Rule name/i), "oversized");
    await user.click(screen.getByRole("button", { name: /Expert JSON/i }));
    fireEvent.change(screen.getByLabelText(/JSON spec/i), {
      target: { value: '{"max_validity":"999999h"}' },
    });
    await user.click(screen.getByRole("button", { name: /Create rule/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent("max_validity exceeds the tenant profile ceiling");
  });

  it("configures and shows explicit TPM device-attest-01 profile status", async () => {
    apiMock.profiles
      .mockResolvedValueOnce([
        {
          id: "p1",
          name: "devices",
          version: 1,
          active: true,
          created_by: "ra",
          spec: {
            acme_device_attestation: {
              enabled: true,
              format: "tpm",
              attestation_roots_pem: ["-----BEGIN CERTIFICATE-----\nold\n-----END CERTIFICATE-----"],
              allowed_identifiers: ["host-01.example.com"],
              allowed_algorithms: [-7],
              max_age: "5m",
            },
          },
        },
      ])
      .mockResolvedValueOnce([]);
    apiMock.createProfile.mockResolvedValue({ id: "p2", name: "devices", version: 2, active: true });
    const user = userEvent.setup();
    renderAt("/profiles");

    expect(await screen.findByText("TPM enabled")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Create rule/i }));
    await user.type(screen.getByLabelText(/Rule name/i), "devices");
    await user.click(screen.getByLabelText("Enable device-attest-01 for this profile"));
    fireEvent.change(screen.getByLabelText("Operator attestation roots (PEM)"), {
      target: { value: "-----BEGIN CERTIFICATE-----\nnew-root\n-----END CERTIFICATE-----" },
    });
    await user.type(screen.getByLabelText(/identifiers/i), "host-01.example.com");
    await user.click(screen.getByRole("button", { name: /Create rule/i }));

    await waitFor(() =>
      expect(apiMock.createProfile).toHaveBeenCalledWith({
        name: "devices",
        spec: expect.objectContaining({
          acme_device_attestation: {
            enabled: true,
            format: "tpm",
            attestation_roots_pem: ["-----BEGIN CERTIFICATE-----\nnew-root\n-----END CERTIFICATE-----"],
            allowed_identifiers: ["host-01.example.com"],
            allowed_algorithms: [-7],
            max_age: "5m",
          },
        }),
      }),
    );
  });

  it("TPM-O1 requires host renewal keys made and attested in the host's TPM, and shows where a rule's host keys are made", async () => {
    apiMock.profiles
      .mockResolvedValueOnce([
        {
          id: "p1",
          name: "edge-web",
          version: 1,
          active: true,
          created_by: "ra",
          spec: {
            host_key_attestation: {
              required: true,
              format: "tpm",
              attestation_roots_pem: ["-----BEGIN CERTIFICATE-----\nold\n-----END CERTIFICATE-----"],
            },
          },
        },
        { id: "p3", name: "plain-web", version: 1, active: true, created_by: "ra", spec: {} },
      ])
      .mockResolvedValueOnce([]);
    apiMock.createProfile.mockResolvedValue({ id: "p2", name: "edge-web", version: 2, active: true });
    const user = userEvent.setup();
    renderAt("/profiles");

    expect(await screen.findByText("In the host's TPM")).toBeInTheDocument();
    expect(screen.getByText("Host agent")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Create rule/i }));
    await user.type(screen.getByLabelText(/Rule name/i), "edge-web");
    const required = screen.getByRole("checkbox", { name: "Require host renewal keys made and attested in the host's TPM" });
    expect(required).not.toBeChecked();
    await user.click(required);
    await user.click(screen.getByRole("button", { name: /Create rule/i }));
    expect(await screen.findByText("TPM-held host keys require at least one PEM attestation root.")).toBeInTheDocument();
    expect(apiMock.createProfile).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText("Attestation key roots (PEM)"), {
      target: { value: "-----BEGIN CERTIFICATE-----\nak-root\n-----END CERTIFICATE-----" },
    });
    await user.click(screen.getByRole("button", { name: /Create rule/i }));

    await waitFor(() =>
      expect(apiMock.createProfile).toHaveBeenCalledWith({
        name: "edge-web",
        spec: expect.objectContaining({
          host_key_attestation: {
            required: true,
            format: "tpm",
            attestation_roots_pem: ["-----BEGIN CERTIFICATE-----\nak-root\n-----END CERTIFICATE-----"],
          },
        }),
      }),
    );
  });

  it("TPM-O1-L2 names the services that serve a TPM-held host key", async () => {
    apiMock.profiles.mockResolvedValue([]);
    const user = userEvent.setup();
    renderAt("/profiles");
    await user.click(await screen.findByRole("button", { name: /Create rule/i }));
    expect(
      screen.getByText(/The key never leaves the TPM: nginx, HAProxy and Postfix with Dovecot serve it through OpenSSL 3's tpm2 provider\./),
    ).toBeInTheDocument();
  });

  it("A178 marks a rule as issuing publicly trusted TLS certificates and requires serverAuth for it", async () => {
    apiMock.profiles.mockResolvedValue([]);
    apiMock.createProfile.mockResolvedValue({ id: "public", name: "web-public", version: 1, active: true });
    const user = userEvent.setup();
    renderAt("/profiles");
    await user.click(await screen.findByRole("button", { name: /Create rule/i }));
    await user.type(screen.getByLabelText(/Rule name/i), "web-public");
    const publicTLS = screen.getByRole("checkbox", { name: "Issues publicly trusted TLS server certificates" });
    expect(publicTLS).not.toBeChecked();
    expect(screen.getByText(/from 2027-03-15 100 days, and from 2029-03-15 47 days/)).toBeInTheDocument();
    await user.click(publicTLS);
    await user.click(screen.getByLabelText("serverAuth"));
    await user.click(screen.getByLabelText("clientAuth"));
    await user.click(screen.getByRole("button", { name: /Create rule/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent("A public TLS profile must allow serverAuth.");
    expect(apiMock.createProfile).not.toHaveBeenCalled();

    await user.click(screen.getByLabelText("serverAuth"));
    await user.click(screen.getByRole("button", { name: /Create rule/i }));
    await waitFor(() =>
      expect(apiMock.createProfile).toHaveBeenCalledWith({
        name: "web-public",
        spec: expect.objectContaining({ public_tls: true, allowed_ekus: ["clientAuth", "serverAuth"], max_validity: "2160h" }),
      }),
    );
  });

  it("fails closed in the profile console when TPM roots are missing", async () => {
    apiMock.profiles.mockResolvedValue([]);
    const user = userEvent.setup();
    renderAt("/profiles");

    await user.click(await screen.findByRole("button", { name: /Create rule/i }));
    await user.type(screen.getByLabelText(/Rule name/i), "devices");
    await user.click(screen.getByLabelText("Enable device-attest-01 for this profile"));
    await user.click(screen.getByRole("button", { name: /Create rule/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent("requires at least one PEM trust root");
    expect(apiMock.createProfile).not.toHaveBeenCalled();
  });

  it("loads concrete profile versions and diffs selected rules against the active version", async () => {
    const versionOne = {
      id: "p1",
      name: "server",
      version: 1,
      active: false,
      created_by: "ra",
      spec: {
        allowed_key_algorithms: ["RSA"],
        min_rsa_bits: 2048,
        allowed_ekus: ["serverAuth"],
        max_validity: "720h",
      },
    };
    const versionTwo = {
      id: "p2",
      name: "server",
      version: 2,
      active: true,
      created_by: "ra",
      spec: {
        allowed_key_algorithms: ["ECDSA"],
        min_ecdsa_bits: 256,
        allowed_ekus: ["serverAuth"],
        max_validity: "2160h",
        allowed_dns_suffixes: ["example.com"],
      },
    };
    apiMock.profiles.mockResolvedValue([versionOne, versionTwo]);
    apiMock.getProfileVersion.mockImplementation((_name: string, version: number) => Promise.resolve(version === 1 ? versionOne : versionTwo));
    const user = userEvent.setup();
    renderAt("/profiles");

    await user.click(await screen.findByRole("button", { name: "View server version 1" }));
    expect(await screen.findByRole("heading", { name: "server version 1" })).toBeInTheDocument();
    expect(screen.getByText(/does not rewrite past decisions/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Diff version/i }));

    await waitFor(() => expect(apiMock.getProfileVersion).toHaveBeenCalledWith("server", 2));
    expect(await screen.findByText(/Comparing selected v1 to v2/i)).toBeInTheDocument();
    expect(screen.getByText("max_validity")).toBeInTheDocument();
    expect(screen.getAllByText("Changed").length).toBeGreaterThan(0);
  });

  it("previews a historical profile recovery before creating one new active version", async () => {
    const versionOne = {
      id: "p1",
      name: "server",
      version: 1,
      active: false,
      created_by: "ra",
      spec: { allowed_key_algorithms: ["ECDSA"], max_validity: "24h", allowed_protocols: ["api", "acme"] },
    };
    const versionTwo = {
      id: "p2",
      name: "server",
      version: 2,
      active: true,
      created_by: "ra",
      spec: { allowed_key_algorithms: ["ECDSA"], max_validity: "1h", allowed_protocols: ["api"] },
    };
    const versionThree = { ...versionOne, id: "p3", version: 3, active: true };
    apiMock.profiles.mockResolvedValue([versionOne, versionTwo]);
    apiMock.getProfileVersion.mockImplementation((_name: string, version: number) => Promise.resolve(version === 1 ? versionOne : versionTwo));
    apiMock.previewProfileRestore.mockResolvedValue({
      capability: "certificate_profile_recovery",
      operation: "restore_as_new_version",
      ready: true,
      name: "server",
      source_version: 1,
      active_version: 2,
      next_version: 3,
      reason: "Recover the known-good web TLS rule",
      source_spec_digest: "sha256:known-good",
      request_fingerprint: "sha256:reviewed-request",
      required_permission: "profiles:write",
      changes: ["Create version 3 from version 1"],
      risks: ["New issuance will use the restored rule"],
      verification_steps: ["Confirm version 3 is active"],
      preview_writes: [],
      preview_external_effects: [],
      source_spec: versionOne.spec,
    });
    apiMock.restoreProfileVersion.mockResolvedValue(versionThree);
    const user = userEvent.setup();

    renderAt("/profiles");
    expect(await screen.findByRole("region", { name: "Certificate rules" })).toHaveClass("min-w-0", "grid-cols-1");
    // The page region renders with a loading state; the versions grid appears only once the rule list arrives.
    expect(await screen.findByRole("region", { name: "Certificate rule versions" })).toHaveClass("min-w-0", "grid-cols-1");
    expect(screen.getByRole("group", { name: "Scrollable columns for Certificate rule versions" })).toHaveClass("min-w-0", "max-w-full");
    await user.click(await screen.findByRole("button", { name: "View server version 1" }));
    await user.click(screen.getByRole("button", { name: /Diff version/i }));
    await user.type(await screen.findByLabelText("Why is recovery needed?"), "Recover the known-good web TLS rule");
    const reviewTrigger = screen.getByRole("button", { name: "Review recovery" });
    await user.click(reviewTrigger);

    await waitFor(() =>
      expect(apiMock.previewProfileRestore).toHaveBeenCalledWith("server", 1, {
        expected_active_version: 2,
        reason: "Recover the known-good web TLS rule",
      }),
    );
    const dialog = await screen.findByRole("dialog", { name: "Review rule recovery" });
    expect(within(dialog).getByText("Nothing has changed yet")).toBeInTheDocument();
    expect(dialog).toHaveClass("min-w-0", "overflow-x-hidden");
    expect(within(dialog).getByRole("region", { name: "Effect-free recovery preview" }).parentElement).toHaveClass("min-w-0", "grid-cols-1");
    expect(within(dialog).getByText("Recover the known-good web TLS rule")).toHaveClass("wrap-break-word");
    expect(apiMock.restoreProfileVersion).not.toHaveBeenCalled();

    await user.click(within(dialog).getByRole("button", { name: "Go back" }));
    expect(screen.queryByRole("dialog", { name: "Review rule recovery" })).not.toBeInTheDocument();
    expect(reviewTrigger).toHaveFocus();

    await user.click(reviewTrigger);
    const confirmedDialog = await screen.findByRole("dialog", { name: "Review rule recovery" });
    await user.click(within(confirmedDialog).getByRole("button", { name: "Restore as new version" }));
    await waitFor(() =>
      expect(apiMock.restoreProfileVersion).toHaveBeenCalledWith("server", 1, {
        expected_active_version: 2,
        reason: "Recover the known-good web TLS rule",
      }),
    );
    expect(await screen.findByText(/Version 3 is now active/i)).toBeInTheDocument();
  });

  it("routes to audit events and exports signed evidence", async () => {
    apiMock.auditEvents.mockResolvedValue([
      {
        sequence: 7,
        id: "evt-7",
        type: "identity.issued",
        tenant_id: "t1",
        time: "2026-06-17T12:00:00Z",
        hash: "abc",
        actor: { email: "ra@example.test" },
        data: { resource_id: "cert-1" },
      },
    ]);
    apiMock.exportAudit.mockResolvedValue(
      asServed({
        schema_version: 1,
        format: "jws",
        bundle: "sealed.bundle",
        chain_head: "head-1",
        anchor: { kind: "", chain_head: "head-1", anchored_at: "0001-01-01T00:00:00Z", detail: "TSA not configured" },
      }),
    );
    const user = userEvent.setup();
    renderAt("/audit");

    expect(await screen.findByRole("heading", { name: "Change history" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Change history" })).toHaveAttribute("href", "/audit");
    await user.click(screen.getByRole("button", { name: "Search activity" }));
    expect(await screen.findByText("identity.issued")).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Tenant audit events" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "View options" }));
    expect(screen.getByRole("button", { name: /Columns/i })).toBeInTheDocument();

    await user.click(screen.getByText("Signatures and evidence export", { exact: true }));
    await user.click(screen.getByRole("button", { name: /Export evidence/i }));
    expect(await screen.findByText("jws: sealed.bundle")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Download signed bundle" })).toHaveAttribute("download", "audit-evidence.jws.json");
    expect(apiMock.exportAudit).toHaveBeenCalledWith({ limit: "all" }, expect.any(AbortSignal));
  });

  it("distinguishes a catalog action from an event type and preserves scope through signed export", async () => {
    apiMock.auditEvents
      .mockResolvedValueOnce([])
      .mockResolvedValue([{ sequence: 4, id: "evt-4", type: "certificate.recorded", tenant_id: "t1", time: "2026-06-17T11:00:00Z" }]);
    apiMock.exportAudit.mockResolvedValue(
      asServed({
        schema_version: 1,
        format: "jws",
        bundle: "filtered",
        chain_head: "head",
        anchor: { kind: "", chain_head: "head", anchored_at: "0001-01-01T00:00:00Z", detail: "TSA not configured" },
      }),
    );
    const user = userEvent.setup();
    renderAt("/audit?feature_id=F1&action=certificate.recorded&as_of=10&q=app&limit=12");
    expect(await screen.findByText("No audit events match these filters")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Filters/ }));
    expect(screen.getByLabelText("Action")).toHaveAccessibleDescription(/ingest/);
    expect(screen.getByLabelText("Type")).toHaveAccessibleDescription(/certificate.recorded/);
    expect(screen.getByLabelText("As of sequence")).toHaveAccessibleDescription(/later events/);
    expect(apiMock.auditEvents).toHaveBeenCalledTimes(1);
    await user.click(screen.getByRole("button", { name: "Search as event type" }));
    expect(await screen.findByText("certificate.recorded")).toBeVisible();
    const expected = { featureID: "F1", type: "certificate.recorded", asOf: 10, q: "app", limit: 12, window: "latest" };
    expect(apiMock.auditEvents).toHaveBeenLastCalledWith(expected, expect.any(AbortSignal));
    await user.click(screen.getByText("Signatures and evidence export", { exact: true }));
    await user.click(screen.getByRole("button", { name: /Export evidence/i }));
    // The page size belongs to the list; an export holds every match.
    const everyMatch = { featureID: "F1", type: "certificate.recorded", asOf: 10, q: "app", limit: "all" };
    await waitFor(() => expect(apiMock.exportAudit).toHaveBeenCalledWith(everyMatch, expect.any(AbortSignal)));
  });

  it("filters audit events through served params and opens the event detail drawer", async () => {
    apiMock.auditEvents
      .mockResolvedValueOnce([{ sequence: 1, id: "evt-1", type: "identity.requested", tenant_id: "t1", time: "2026-06-17T11:00:00Z" }])
      .mockResolvedValueOnce([
        {
          sequence: 7,
          id: "evt-7",
          type: "identity.issued",
          tenant_id: "t1",
          time: "2026-06-17T12:00:00Z",
          hash: "sha256:abcdef0123456789",
          actor: { email: "ra@example.test" },
          data: { resource_id: "cert/payments", reason: "approved by second RA" },
        },
      ]);
    const user = userEvent.setup();
    renderAt("/audit");

    await user.click(await screen.findByRole("button", { name: "Search activity" }));
    expect(await screen.findByText("identity.requested")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Filters" }));
    await user.type(screen.getByLabelText("Type"), "identity.issued");
    await user.type(screen.getByLabelText("Search activity"), "payments");
    await user.type(screen.getByLabelText("Since"), "2026-06-17T00:00:00Z");
    await user.clear(screen.getByLabelText("Limit"));
    await user.type(screen.getByLabelText("Limit"), "25");
    await user.click(screen.getByRole("button", { name: "Apply filters" }));

    await waitFor(() =>
      expect(apiMock.auditEvents).toHaveBeenLastCalledWith(
        {
          type: "identity.issued",
          since: "2026-06-17T00:00:00Z",
          q: "payments",
          limit: 25,
          window: "latest",
        },
        expect.any(AbortSignal),
      ),
    );
    expect(await screen.findByText("cert/payments")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "View event 7" }));

    expect(await screen.findByRole("heading", { name: "Event detail" })).toBeInTheDocument();
    expect(screen.getAllByText("sha256:abcdef0123456789").length).toBeGreaterThan(0);
    expect(screen.getAllByText(/approved by second RA/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/ra@example.test/).length).toBeGreaterThan(0);
  });

  it("shows a current endpoint observation and lets the operator inspect the earliest window", async () => {
    apiMock.auditEvents.mockResolvedValue([
      {
        sequence: 420,
        id: "evt-endpoint",
        type: "endpoint.verification.observed",
        tenant_id: "t1",
        time: "2026-10-01T06:08:35Z",
        data: { reached: true, expected_fingerprint: "sha256:match", observed_fingerprint: "sha256:match" },
      },
    ]);
    const user = userEvent.setup();
    renderAt("/audit");
    expect(await screen.findByText("Certificate at endpoint matched the expected fingerprint")).toBeInTheDocument();
    expect(screen.getByText(/newest matching records \(1\)/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Search activity" }));
    await user.click(screen.getByRole("button", { name: "Filters" }));
    expect(screen.getByText("1–100 events in the list")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Result window"), "earliest");
    await user.click(screen.getByRole("button", { name: "Apply filters" }));
    await waitFor(() => expect(apiMock.auditEvents).toHaveBeenLastCalledWith({ limit: 50, window: "earliest" }, expect.any(AbortSignal)));
  });

  it("shows audit empty and permission-denied states without leaking tenant details", async () => {
    const user = userEvent.setup();
    apiMock.auditEvents.mockResolvedValueOnce([]);
    const empty = renderAt("/audit");

    expect(await screen.findByRole("heading", { name: "No changes found in this window" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Search activity" }));
    expect(await screen.findByText("No audit events match these filters")).toBeInTheDocument();
    expect(empty.container.querySelector('[data-state-primitive="empty"]')).toBeInTheDocument();
    empty.unmount();

    apiMock.auditEvents.mockReset();
    apiMock.auditEvents.mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "tenant t2 audit stream exists but is forbidden" })));
    renderAt("/audit");

    expect(await screen.findByRole("heading", { name: "Change history is unavailable" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Search activity" }));
    expect(await screen.findByText("Permission denied")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("Your session cannot read tenant audit evidence.");
    expect(screen.queryByText(/tenant t2/i)).not.toBeInTheDocument();
  });

  it("surfaces audit export problem+json errors", async () => {
    apiMock.auditEvents.mockResolvedValue([{ sequence: 7, id: "evt-7", type: "identity.issued", tenant_id: "t1", time: "2026-06-17T12:00:00Z", hash: "abc" }]);
    apiMock.exportAudit.mockRejectedValue(new ApiError(422, JSON.stringify({ detail: "audit export window too large" })));
    const user = userEvent.setup();
    renderAt("/audit");

    await screen.findByRole("heading", { name: "1 change is ready to search" });
    await user.click(screen.getByText("Signatures and evidence export", { exact: true }));
    await user.click(screen.getByRole("button", { name: /Export evidence/i }));

    expect(await screen.findByText(/Could not export evidence: audit export window too large/)).toBeInTheDocument();
  });

  it("traps focus in the operations rejection dialog and returns focus to the opener", async () => {
    apiMock.approvalRequests.mockResolvedValue([
      {
        id: "approval-request-1",
        intent_digest: "sha256:request",
        resource_id: "req-1",
        resource_name: "requested-svc",
        resource_kind: "identity",
        action: "issue",
        requester: "app-team",
        target_version: "transition:0",
        reason: "issue requested service identity",
        evidence_refs: [],
        approval_count: 1,
        required_approvals: 2,
        status: "pending",
        created_at: "2026-06-30T00:00:00Z",
        expires_at: "2026-07-01T00:00:00Z",
      },
    ]);
    const user = userEvent.setup();
    renderAt("/operations");

    const opener = await screen.findByRole("button", { name: "Deny issue for requested-svc" });
    await user.click(opener);

    const dialog = await screen.findByRole("dialog", { name: "Deny issue for requested-svc" });
    const reason = within(dialog).getByLabelText("Reason");
    const cancel = within(dialog).getByRole("button", { name: "Cancel" });

    expect(reason).toHaveFocus();

    await user.tab({ shift: true });
    expect(cancel).toHaveFocus();

    await user.tab();
    expect(reason).toHaveFocus();

    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "Deny issue for requested-svc" })).not.toBeInTheDocument();
    expect(opener).toHaveFocus();
  });

  it("records an immutable denial and never retires the approval target", async () => {
    apiMock.approvalRequests.mockResolvedValue([
      {
        id: "approval-request-1",
        intent_digest: "sha256:request",
        resource_id: "secret:payments/api-key",
        resource_name: "payments/api-key",
        resource_kind: "secret",
        action: "rotate",
        requester: "app-team",
        target_version: "7",
        reason: "rotate application secret",
        evidence_refs: [],
        approval_count: 0,
        required_approvals: 2,
        status: "pending",
        created_at: "2026-06-30T00:00:00Z",
        expires_at: "2026-07-01T00:00:00Z",
      },
    ]);
    const user = userEvent.setup();
    renderAt("/operations");

    await user.click(await screen.findByRole("button", { name: "Deny rotate for payments/api-key" }));
    const dialog = await screen.findByRole("dialog", { name: "Deny rotate for payments/api-key" });
    await user.type(within(dialog).getByLabelText("Reason"), "unsafe rollout window");
    await user.click(within(dialog).getByRole("button", { name: "Deny request" }));

    await waitFor(() => expect(apiMock.denyApprovalRequest).toHaveBeenCalledWith("approval-request-1", "sha256:request", "unsafe rollout window"));
    expect(apiMock.transitionIdentity).not.toHaveBeenCalled();
    expect(await screen.findByRole("status")).toHaveTextContent("request denied for payments/api-key");
  });

  it("routes to graph inventory and runs blast-radius analysis", async () => {
    apiMock.graph.mockResolvedValue({
      nodes: [
        { id: "cert:1", kind: "credential", name: "payments-cert" },
        { id: "res:1", kind: "resource", name: "payments-api" },
      ],
      edges: [{ from: "cert:1", to: "res:1", type: "DEPLOYED_TO" }],
    });
    apiMock.graphBlastRadius.mockResolvedValue({
      node: { id: "cert:1", kind: "credential", name: "payments-cert" },
      affected: [{ id: "res:1", kind: "resource", name: "payments-api" }],
      by_kind: {},
    });
    apiMock.graphReachable.mockResolvedValue({
      from: "cert:1",
      nodes: [{ id: "res:1", kind: "resource", name: "payments-api" }],
    });
    const user = userEvent.setup();
    renderAt("/graph");

    expect(await screen.findByRole("heading", { name: "What could be affected" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /What could be affected/i })).toHaveAttribute("href", "/graph");
    await waitFor(() => expect(screen.getByLabelText("Credential to explore")).toHaveValue("cert:1"));

    await user.click(screen.getByRole("button", { name: "Explore impact" }));
    await waitFor(() => expect(apiMock.graphBlastRadius).toHaveBeenCalledWith("cert:1"));
    expect(screen.getByRole("heading", { name: "1 known target could be affected" })).toBeInTheDocument();
  });

  it("renders graph nodes and edges, filters by kind, and opens URL-safe node detail links", async () => {
    apiMock.graph.mockResolvedValue({
      nodes: [
        { id: "cert:cert/unsafe", kind: "credential", name: "payments-cert", attrs: { serial: "01" } },
        { id: "workload:payments", kind: "workload", name: "payments-api", attrs: { owner: "team-a" } },
      ],
      edges: [{ from: "cert:cert/unsafe", to: "workload:payments", type: "DEPLOYED_TO" }],
    });
    const user = userEvent.setup();
    renderAt("/graph");

    await waitFor(() => expect(screen.getByLabelText("Credential to explore")).toHaveValue("cert:cert/unsafe"));
    await user.click(screen.getByText("Relationship map and filters"));
    await user.click(screen.getByText("Graph edges, sources, confidence, and blast-radius export"));
    await user.click(screen.getByText("Node inventory, exact attributes, and advanced query"));
    expect(screen.getByTestId("graph-visualization")).toBeInTheDocument();
    expect(screen.getAllByTestId("graph-node")).toHaveLength(2);
    expect(screen.getAllByTestId("graph-node").map((node) => node.getAttribute("data-node-kind"))).toEqual(["credential", "workload"]);
    expect(screen.getAllByTestId("graph-edge")).toHaveLength(1);
    expect(screen.getByTestId("graph-text-fallback")).toBeInTheDocument();
    expect(screen.getByText("The credential is deployed to that workload or resource.")).toBeInTheDocument();

    await user.clear(screen.getByLabelText("Search"));
    await user.type(screen.getByLabelText("Search"), "payments-api");
    expect(screen.queryByRole("button", { name: "Select payments-cert" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Select payments-api" }));
    expect(screen.getByRole("heading", { name: "Node detail" })).toBeInTheDocument();
    expect(screen.getAllByText("workload:payments").length).toBeGreaterThan(0);

    await user.clear(screen.getByLabelText("Search"));
    await user.click(screen.getByRole("button", { name: "Graph node payments-cert" }));
    expect(screen.getAllByText("cert:cert/unsafe").length).toBeGreaterThan(0);

    await user.click(screen.getByLabelText("Show Deployed to edges"));
    expect(screen.queryAllByTestId("graph-edge")).toHaveLength(0);
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(screen.getAllByTestId("graph-edge")).toHaveLength(1);

    await user.selectOptions(screen.getByLabelText("Kind"), "credential");
    expect(screen.getAllByTestId("graph-node-name").map((cell) => cell.textContent)).toEqual(["payments-cert"]);

    await user.click(screen.getByRole("button", { name: "Select payments-cert" }));

    expect(await screen.findByRole("heading", { name: "Node detail" })).toBeInTheDocument();
    expect(screen.getAllByText("cert:cert/unsafe").length).toBeGreaterThan(0);
    expect(screen.getByText("01")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Certificate detail" })).toHaveAttribute("href", "/certificates?credential=cert%2Funsafe");
    expect(screen.getByRole("link", { name: "Risk row" })).toHaveAttribute("href", "/risk?node=cert%3Acert%2Funsafe");
    expect(screen.getByRole("link", { name: "Audit evidence" })).toHaveAttribute("href", "/audit?node=cert%3Acert%2Funsafe");
  });

  it("renders blast-radius by-kind, reachable nodes, graph query rows, and export", async () => {
    apiMock.graph.mockResolvedValue({
      nodes: [
        { id: "cert:payments", kind: "credential", name: "payments-cert" },
        { id: "res:db", kind: "resource", name: "payments-db" },
      ],
      edges: [{ from: "cert:payments", to: "res:db", type: "GRANTS_ACCESS" }],
    });
    apiMock.graphBlastRadius.mockResolvedValue({
      node: { id: "cert:payments", kind: "credential", name: "payments-cert" },
      affected: [{ id: "res:db", kind: "resource", name: "payments-db" }],
      by_kind: { resource: 1 },
    });
    apiMock.graphReachable.mockResolvedValue({
      from: "cert:payments",
      nodes: [{ id: "res:db", kind: "resource", name: "payments-db" }],
    });
    apiMock.graphQuery.mockResolvedValue({ rows: [{ credential: "payments-cert", resource: "payments-db" }] });
    const user = userEvent.setup();
    renderAt("/graph");

    await waitFor(() => expect(screen.getByLabelText("Credential to explore")).toHaveValue("cert:payments"));
    await user.click(screen.getByRole("button", { name: "Explore impact" }));
    await waitFor(() => expect(apiMock.graphBlastRadius).toHaveBeenCalledWith("cert:payments"));
    expect(apiMock.graphReachable).toHaveBeenCalledWith("cert:payments");
    expect(await screen.findByRole("heading", { name: "1 known target could be affected" })).toBeInTheDocument();
    expect(screen.getAllByText("Resource").length).toBeGreaterThan(0);
    expect(screen.getAllByText("payments-db").length).toBeGreaterThan(0);
    await user.click(screen.getByText("Graph edges, sources, confidence, and blast-radius export"));
    expect(await screen.findByRole("heading", { name: "Reachable nodes" })).toBeInTheDocument();

    await user.click(screen.getByText("Node inventory, exact attributes, and advanced query"));
    fireEvent.change(screen.getByLabelText("Cypher-style query"), {
      target: { value: "MATCH (a)-[:DEPLOYED_TO]->(b) RETURN a,b" },
    });
    await user.click(screen.getByRole("button", { name: "Run graph query" }));
    await waitFor(() => expect(apiMock.graphQuery).toHaveBeenCalledWith("MATCH (a)-[:DEPLOYED_TO]->(b) RETURN a,b"));
    expect((await screen.findAllByText(/payments-db/)).length).toBeGreaterThan(0);
    expect(screen.getByRole("link", { name: "Export query rows" })).toHaveAttribute("download", "graph-query-results.json");
  });

  it("shows graph empty and permission-denied states without leaking tenant details", async () => {
    apiMock.graph.mockResolvedValueOnce({ nodes: [], edges: [] });
    const empty = renderAt("/graph");

    expect(await screen.findByText("No graph nodes yet")).toBeInTheDocument();
    expect(empty.container.querySelector('[data-state-primitive="empty"]')).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Explore impact" })).toBeDisabled();
    empty.unmount();

    apiMock.graph.mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "tenant t2 graph scope exists but is forbidden" })));
    renderAt("/graph");

    expect(await screen.findByText("Permission denied")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("Your session cannot read the credential graph for this tenant.");
    expect(screen.queryByText(/tenant t2/i)).not.toBeInTheDocument();
  });

  it("shows served graph problem details and 429 retry hints for graph actions", async () => {
    apiMock.graph.mockResolvedValue({
      nodes: [{ id: "cert:payments", kind: "credential", name: "payments-cert" }],
      edges: [],
    });
    apiMock.graphBlastRadius.mockResolvedValue({ node: { id: "cert:payments", kind: "credential", name: "payments-cert" }, affected: [], by_kind: {} });
    apiMock.graphReachable.mockRejectedValue(new ApiError(429, "queue full", 7));
    apiMock.graphQuery.mockRejectedValue(new ApiError(422, JSON.stringify({ detail: "query parser rejected RETURN" })));
    const user = userEvent.setup();
    renderAt("/graph");

    await waitFor(() => expect(screen.getByLabelText("Credential to explore")).toHaveValue("cert:payments"));
    await user.click(screen.getByRole("button", { name: "Explore impact" }));
    expect(await screen.findByText(/Could not compute reachability: retry in 7s/)).toBeInTheDocument();

    await user.click(screen.getByText("Node inventory, exact attributes, and advanced query"));
    await user.clear(screen.getByLabelText("Cypher-style query"));
    await user.type(screen.getByLabelText("Cypher-style query"), "RETURN");
    await user.click(screen.getByRole("button", { name: "Run graph query" }));
    expect(await screen.findByText(/Could not run graph query: query parser rejected RETURN/)).toBeInTheDocument();
  });

  it("makes risk a quiet what-to-fix-first worklist while retaining exact proof", async () => {
    apiMock.risk.mockResolvedValue([
      riskRow({
        credential_id: "cert-payments",
        subject: "payments-api.prod",
        score: 64.4,
        owner_active: true,
      }),
    ]);
    apiMock.contextualRiskPriorities.mockResolvedValue({
      ...emptyContextualRiskPriorities(),
      capability: "CAP-POST-05",
      generated_at: "2026-08-20T12:00:00Z",
      coverage: ["credential_risk_scores", "graph_blast_radius", "cbom_crypto_context"],
      summary: {
        ...emptyContextualRiskPriorities().summary,
        total_analyzed: 2,
        certificates_analyzed: 1,
        priorities: 2,
        critical: 1,
        high_blast_radius: 1,
        weak_crypto_context: 1,
        recommendations: 1,
      },
      urgent_summary: {
        status: "complete",
        scope: "All served risk projections for this tenant.",
        included_projections: ["credential_risk_scores", "contextual_priorities"],
        unique_analyzed: 2,
        urgent: 2,
        critical: 1,
        high: 1,
        credential_risk: { analyzed: 1, critical: 0, high: 0 },
        contextual_priorities: { analyzed: 2, critical: 1, high: 1 },
      },
      priorities: [
        {
          rank: 1,
          credential_id: "cert-payments",
          subject: "payments-api.prod",
          kind: "certificate",
          severity: "critical",
          contextual_score: 96.4,
          base_score: 64.4,
          blast_radius: 4,
          resource_blast_radius: 1,
          workload_blast_radius: 0,
          credential_blast_radius: 0,
          crypto_asset_blast_radius: 3,
          weak_crypto_context: 3,
          privilege: 2,
          sensitivity: 1,
          owner_active: true,
          expires_at: "2026-08-29T00:00:00Z",
          components: { age: 0.8, rotation: 0.7, privilege: 0.7, exposure: 0.2, owner: 0, sensitivity: 0.5 },
          priority_reasons: ["high_blast_radius", "weak_crypto_context"],
          evidence_refs: ["credential:cert-payments", "graph:blast-radius:cert:cert-payments"],
          recommended_action:
            "Rotate and redeploy this credential before lower-impact work. Check every known affected item and replace outdated cryptography first.",
        },
        {
          rank: 2,
          credential_id: "cert-unnamed",
          subject: "",
          kind: "certificate",
          severity: "high",
          contextual_score: 81.2,
          base_score: 58.1,
          blast_radius: 1,
          resource_blast_radius: 1,
          workload_blast_radius: 0,
          credential_blast_radius: 0,
          crypto_asset_blast_radius: 0,
          weak_crypto_context: 0,
          privilege: 1,
          sensitivity: 1,
          owner_active: false,
          expires_at: "2026-09-02T00:00:00Z",
          components: { age: 0.5, rotation: 0.6, privilege: 0.4, exposure: 0.2, owner: 1, sensitivity: 0.5 },
          key_findings: ["weak key: RSA-1024 is below the 2048-bit minimum"],
          priority_reasons: ["replace_key", "orphaned_owner"],
          evidence_refs: ["credential:cert-unnamed"],
          recommended_action: "Assign an active owner before the next rotation.",
        },
      ],
    });
    const user = userEvent.setup();

    renderAt("/risk");

    expect(await screen.findByRole("heading", { name: "What to fix first" })).toBeInTheDocument();
    expect(screen.getByText("Which credentials create the greatest real-world risk.")).toBeInTheDocument();
    const pageAction = screen.getByRole("button", { name: "Review top risk" });
    const topReview = await screen.findByRole("button", { name: "Review payments-api.prod" });
    expect(screen.getByRole("heading", { name: "Highest-risk credentials" })).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Highest-risk credentials and known affected items" })).toBeInTheDocument();
    expect(screen.getByText("Credentials with a concrete next action: 2")).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "Known affected items" })).toBeInTheDocument();
    expect(within(topReview.closest("tr") as HTMLElement).getByText("4")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Review Unnamed TLS certificate #2" })).toBeInTheDocument();
    expect(screen.getByText("Wide impact")).toBeInTheDocument();
    expect(screen.getByText("Outdated cryptography")).toBeInTheDocument();
    expect(screen.getByText("Weak or distrusted key")).toBeInTheDocument();
    expect(screen.getByText("weak key: RSA-1024 is below the 2048-bit minimum")).toBeInTheDocument();
    expect(screen.queryByText("high_blast_radius, weak_crypto_context")).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Crypto migration sequencing" })).not.toBeVisible();

    await user.click(pageAction);
    expect(topReview).toHaveFocus();
    await user.click(topReview);
    expect(screen.getByRole("heading", { name: "Review payments-api.prod" })).toBeInTheDocument();
    expect(
      screen.getByText(
        "Rotate and redeploy this credential before lower-impact work. Check every known affected item and replace outdated cryptography first.",
      ),
    ).toBeInTheDocument();

    const exactEvidence = screen.getByText("Exact score and evidence").closest("details");
    expect(exactEvidence).not.toHaveAttribute("open");
    expect(screen.getByText("cert-payments")).not.toBeVisible();
    await user.click(screen.getByText("Exact score and evidence"));
    expect(screen.getByText("cert-payments")).toBeVisible();
    expect(screen.queryByText("CAP-POST-05")).not.toBeInTheDocument();
    expect(screen.getByText("Impact breakdown")).toBeVisible();
    expect(screen.getByText("resources=1, workloads=0, credentials=0, cryptography=3")).toBeVisible();
    expect(screen.getByText("graph:blast-radius:cert:cert-payments")).toBeVisible();
    expect(screen.getByText("credential_risk_scores, graph_blast_radius, cbom_crypto_context")).toBeVisible();

    const supporting = screen.getByText("Score inputs and supporting projections").closest("details");
    expect(supporting).not.toHaveAttribute("open");
    await user.click(screen.getByText("Score inputs and supporting projections"));
    expect(screen.getByRole("heading", { name: "Crypto migration sequencing" })).toBeVisible();
  });

  it("routes to risk, expands all six served components, and sends server-side sort and filters", async () => {
    apiMock.risk.mockResolvedValue([
      riskRow({
        credential_id: "cert-root",
        subject: "root-ca.example.test",
        score: 91,
        owner_active: false,
        components: { age: 0.2, rotation: 0.4, privilege: 0.9, exposure: 0.95, owner: 1, sensitivity: 0.7 },
      }),
      riskRow({
        credential_id: "cert-old",
        subject: "old-leaf.example.test",
        score: 40,
        owner_active: true,
        components: { age: 0.97, rotation: 0.3, privilege: 0.2, exposure: 0.1, owner: 0, sensitivity: 0.1 },
      }),
    ]);
    apiMock.nhiOverPrivilegePosture.mockResolvedValue({
      ...emptyNHIOverPrivilegePosture(),
      summary: {
        total_analyzed: 2,
        overprivileged: 1,
        critical: 0,
        high: 1,
        medium: 0,
        low: 0,
        least_privilege_plans: 1,
        unused_grants: 2,
        wildcard_grants: 1,
      },
      findings: [
        {
          inventory_id: "finding/oauth-1",
          kind: "oauth_app",
          source: "discovery_finding",
          display_name: "legacy-github-app",
          status: "open",
          severity: "high",
          risk_score: 82,
          finding_types: ["unused_grants", "usage_driven_scope_delta"],
          granted_scopes: ["repo", "admin:org", "workflow"],
          used_scopes: ["repo"],
          unused_scopes: ["admin:org", "workflow"],
          recommended_scopes: ["repo"],
          unused_ratio: 0.67,
          recommendation: "Remove unused grants admin:org, workflow; keep observed least-privilege grants repo.",
          evidence_refs: ["inventory:finding/oauth-1", "metadata:granted_permissions", "metadata:observed_permissions"],
        },
      ],
    });
    apiMock.nhiStalePosture.mockResolvedValue({
      ...emptyNHIStalePosture(),
      summary: { total_analyzed: 5, findings: 3, stale: 2, dormant: 1, unused: 1, orphaned: 1, critical: 0, high: 1, medium: 2, low: 0, recommendations: 3 },
      findings: [
        {
          inventory_id: "finding/pat-1",
          kind: "token",
          source: "discovery_finding",
          display_name: "dormant-github-pat",
          owner_status: "owned",
          status: "open",
          severity: "high",
          risk_score: 88,
          finding_types: ["stale_activity", "dormant_activity"],
          activity_age_days: 420,
          created_age_days: 420,
          created_at: "2025-05-01T00:00:00Z",
          recommendation: "Quarantine or revoke the dormant NHI unless the owner reattests a current workload dependency.",
          evidence_refs: ["inventory:finding/pat-1", "metadata:last_used_at"],
        },
      ],
    });
    apiMock.nhiStaticPosture.mockResolvedValue({
      ...emptyNHIStaticPosture(),
      summary: {
        total_analyzed: 4,
        findings: 2,
        long_lived: 1,
        static_credentials: 2,
        no_expiry: 1,
        rotation_overdue: 2,
        critical: 1,
        high: 1,
        medium: 0,
        low: 0,
        recommendations: 2,
      },
      findings: [
        {
          inventory_id: "identity/static-1",
          kind: "api_key",
          source: "identity",
          display_name: "legacy-static-api-key",
          owner_status: "owned",
          status: "deployed",
          severity: "critical",
          risk_score: 96,
          finding_types: ["long_lived_credential", "static_credential", "rotation_overdue"],
          credential_age_days: 500,
          ttl_days: 1000,
          rotation_age_days: 500,
          created_at: "2025-02-01T00:00:00Z",
          recommendation: "Shorten the credential lifetime and rotate it before reissuing with an expiry-bound profile.",
          evidence_refs: ["inventory:identity/static-1", "metadata:expires_at", "metadata:last_rotated_at"],
        },
      ],
    });
    apiMock.nhiPostureAutomation.mockResolvedValue({
      capability: "CAP-POST-06",
      generated_at: "2026-06-30T00:00:00Z",
      coverage: ["nhi_posture_rules", "revoke", "right_size", "lifecycle_gate", "playbook_evidence"],
      policy_module_sha256: "a".repeat(64),
      policy_evaluated: 3,
      policy_evaluation_errors: 0,
      summary: { violations: 3, revoke: 1, right_size: 1, revoke_oauth_grant: 1, block_oauth_app: 0, report_only: 0, not_applicable: 0 },
      items: [
        {
          inventory_id: "identity/dormant-1",
          display_name: "legacy-batch-key",
          kind: "api_key",
          status: "deployed",
          posture: ["stale"],
          rule: "dormant-managed-revoke",
          severity: "high",
          reason: "dormant managed NHIs are revoked",
          remediation: "revoke",
          action: "revoke",
          last_run: {
            id: "11111111-1111-1111-1111-111111111111",
            playbook_id: "identity-revoke",
            status: "refused",
            phase: "lifecycle_gate_refused",
            created_at: "2026-06-30T00:00:00Z",
          },
        },
        {
          inventory_id: "identity/wide-1",
          display_name: "payments-bot",
          kind: "service_account",
          status: "deployed",
          posture: ["overprivilege"],
          rule: "unused-scopes-trim",
          severity: "medium",
          remediation: "right_size",
          action: "right_size",
        },
        {
          inventory_id: "finding/oauth-1",
          display_name: "00u-alice",
          kind: "oauth_grant_abuse",
          status: "open",
          posture: ["oauth_abuse"],
          rule: "abusive-oauth-revoke",
          severity: "critical",
          remediation: "revoke_oauth_grant",
          action: "revoke_oauth_grant",
          last_run: {
            id: "22222222-2222-2222-2222-222222222222",
            playbook_id: "",
            status: "confirmed",
            phase: "revoke_grant",
            created_at: "2026-06-30T00:00:00Z",
          },
        },
      ],
      evidence_refs: ["projection:nhi_inventory"],
      per_tenant_sweep_limit: 25,
    });
    apiMock.nhiExposurePosture.mockResolvedValue({
      ...emptyNHIExposurePosture(),
      summary: {
        total_analyzed: 4,
        findings: 2,
        internet_exposed: 2,
        insecure_transport: 1,
        weak_authentication: 1,
        public_callbacks: 1,
        missing_network_policy: 1,
        wildcard_reachability: 1,
        critical: 1,
        high: 1,
        medium: 0,
        low: 0,
        recommendations: 2,
      },
      findings: [
        {
          inventory_id: "identity/exposed-1",
          kind: "api_key",
          source: "identity",
          display_name: "public-ci-api-key",
          owner_status: "owned",
          status: "deployed",
          severity: "critical",
          risk_score: 99,
          finding_types: ["internet_exposed", "insecure_transport", "weak_authentication", "wildcard_reachability"],
          exposure_level: "internet",
          network_surface: "public-ingress",
          public_endpoints: ["http://ci-token.example.test/api-key"],
          callback_urls: [],
          transport_security: "plaintext_http",
          auth_mode: "none",
          recommendation: "Remove the public route, require strong service-to-service authentication, and re-enable TLS before this NHI is used again.",
          evidence_refs: ["inventory:identity/exposed-1", "metadata:public_endpoint"],
        },
      ],
    });
    apiMock.nhiPolicyCompliance.mockResolvedValue({
      ...emptyNHIPolicyCompliance(),
      summary: {
        total_analyzed: 3,
        compliant: 1,
        violations: 2,
        rotation_violations: 1,
        scope_violations: 2,
        geo_violations: 1,
        expiry_violations: 1,
        business_purpose_missing: 1,
        critical: 1,
        high: 1,
        medium: 0,
        low: 0,
      },
      findings: [
        {
          inventory_id: "identity/governed-ci-token",
          kind: "api_key",
          source: "identity",
          display_name: "governed-ci-token",
          status: "deployed",
          policy_status: "violating",
          severity: "critical",
          risk_score: 96,
          violation_types: ["rotation_overdue", "scope_out_of_policy", "geo_out_of_policy", "business_purpose_missing"],
          disallowed_scopes: ["admin:org"],
          disallowed_geos: ["RU"],
          recommendation: "Bring the NHI back inside policy: rotate the credential; remove disallowed scopes admin:org.",
          evidence_refs: ["inventory:identity/governed-ci-token", "metadata:allowed_scopes", "metadata:business_purpose"],
        },
      ],
    });
    apiMock.contextualRiskPriorities.mockResolvedValue({
      ...emptyContextualRiskPriorities(),
      summary: {
        total_analyzed: 2,
        certificates_analyzed: 1,
        priorities: 2,
        critical: 1,
        high: 0,
        medium: 1,
        low: 0,
        high_blast_radius: 1,
        weak_crypto_context: 1,
        orphaned: 0,
        near_expiry: 1,
        recommendations: 2,
      },
      priorities: [
        {
          rank: 1,
          credential_id: "cert-payments",
          subject: "payments-api.prod",
          kind: "certificate",
          severity: "critical",
          contextual_score: 96.4,
          base_score: 64.4,
          blast_radius: 4,
          resource_blast_radius: 1,
          workload_blast_radius: 0,
          credential_blast_radius: 0,
          crypto_asset_blast_radius: 3,
          weak_crypto_context: 3,
          privilege: 2,
          sensitivity: 1,
          owner_active: true,
          expires_at: "2026-07-29T00:00:00Z",
          components: { age: 0.8, rotation: 0.7, privilege: 0.7, exposure: 0.2, owner: 0, sensitivity: 0.5 },
          priority_reasons: ["high_blast_radius", "weak_crypto_context"],
          evidence_refs: ["credential:cert-payments", "graph:blast-radius:cert:cert-payments"],
          recommended_action:
            "Rotate and redeploy this credential before lower-impact work. Check every known affected item and replace outdated cryptography first.",
        },
      ],
    });
    const user = userEvent.setup();
    renderAt("/risk");

    expect(await screen.findByRole("heading", { name: "What to fix first" })).toBeInTheDocument();
    await waitFor(() => expect(apiMock.risk).toHaveBeenCalledWith({ sort: "score" }));
    await waitFor(() => expect(apiMock.contextualRiskPriorities).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(apiMock.nhiPolicyCompliance).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(apiMock.nhiOverPrivilegePosture).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(apiMock.nhiStalePosture).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(apiMock.nhiStaticPosture).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(apiMock.nhiExposurePosture).toHaveBeenCalledTimes(1));
    expect(screen.getByRole("heading", { name: "Highest-risk credentials" })).toBeInTheDocument();
    expect(screen.getByText("Items analyzed (certificates, keys, identities and findings): 2. Certificates among them: 1.")).toBeInTheDocument();
    expect(screen.getByText("payments-api.prod")).toBeInTheDocument();
    expect(screen.getByText("Wide impact")).toBeInTheDocument();
    expect(screen.getByText("Outdated cryptography")).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "Known affected items" })).toBeInTheDocument();
    expect(within(screen.getByRole("button", { name: "Review payments-api.prod" }).closest("tr") as HTMLElement).getByText("4")).toBeInTheDocument();
    await user.click(screen.getByText("Score inputs and supporting projections"));
    expect(screen.getByRole("heading", { name: "NHI policy compliance" })).toBeInTheDocument();
    expect(screen.getByText(/2 policy violations across 3 governed machine identities/)).toBeInTheDocument();
    expect(screen.getByText("governed-ci-token")).toBeInTheDocument();
    expect(screen.getByText("rotation_overdue, scope_out_of_policy, geo_out_of_policy, business_purpose_missing")).toBeInTheDocument();
    expect(screen.getByText("Scopes: admin:org / Geos: RU")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "NHI over-privilege" })).toBeInTheDocument();
    expect(screen.getByText(/1 over-privileged of 2 machine identities with usage records; 2 unused grants/)).toBeInTheDocument();
    expect(screen.getByText("legacy-github-app")).toBeInTheDocument();
    expect(screen.getByText("admin:org, workflow")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Stale and dormant NHIs" })).toBeInTheDocument();
    expect(screen.getByText(/3 of 5 machine identities need a look/)).toBeInTheDocument();
    expect(screen.getByText("dormant-github-pat")).toBeInTheDocument();
    expect(screen.getByText("Not used for a while, Dormant for a long time")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Static credentials" })).toBeInTheDocument();
    expect(screen.getByText(/2 static or long-lived of 4 analyzed machine identities/)).toBeInTheDocument();
    expect(screen.getByText("legacy-static-api-key")).toBeInTheDocument();
    expect(screen.getByText("Lives too long, Fixed credential, Rotation overdue")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Exposed NHI deployments" })).toBeInTheDocument();
    expect(screen.getByText(/2 exposure findings across 4 analyzed machine identities/)).toBeInTheDocument();
    expect(screen.getByText("public-ci-api-key")).toBeInTheDocument();
    expect(screen.getByText("Reachable from the internet, Unencrypted connection, Weak sign-in, Reachable from anywhere")).toBeInTheDocument();
    expect(screen.getByText("internet / none / plaintext_http")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Automatic NHI posture actions" })).toBeInTheDocument();
    expect(screen.getByText(/3 rule matches; 1 to revoke, 1 to right-size, 1 OAuth grants to revoke and 0 apps to block at the provider/)).toBeInTheDocument();
    const automatic = screen.getByText("dormant-managed-revoke").closest("tr")!;
    expect(within(automatic).getByText("Revoke through the lifecycle gate")).toBeInTheDocument();
    expect(within(automatic).getByText("refused")).toBeInTheDocument();
    const rightSize = screen.getByText("unused-scopes-trim").closest("tr")!;
    expect(within(rightSize).getByText("Queue right-size of unused grants")).toBeInTheDocument();
    expect(within(rightSize).getByText("None yet")).toBeInTheDocument();
    const oauthRevoke = screen.getByText("abusive-oauth-revoke").closest("tr")!;
    expect(within(oauthRevoke).getByText("Revoke the OAuth grant at the provider")).toBeInTheDocument();
    expect(within(oauthRevoke).getByText("confirmed")).toBeInTheDocument();
    expect(screen.getAllByTestId("risk-subject").map((cell) => cell.textContent)).toEqual(["root-ca.example.test", "old-leaf.example.test"]);
    expect(screen.queryByRole("heading", { name: "Risk band legend" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Risk bands" })).toHaveAccessibleDescription(/Critical 90-100/);

    const rootRow = screen.getByText("root-ca.example.test").closest("tr")!;
    expect(within(rootRow).getByText("High")).toHaveAttribute("title", "Raw privilege value 2");
    expect(within(rootRow).getByText("Internal")).toHaveAttribute("title", "Raw sensitivity value 1");
    await user.click(within(rootRow).getByRole("button", { name: /show factors/i }));
    for (const factor of ["age", "rotation", "privilege", "exposure", "owner", "sensitivity"]) {
      expect(screen.getByTestId(`risk-factor-${factor}`)).toBeInTheDocument();
    }
    expect(screen.getByTestId("risk-factor-exposure")).toHaveTextContent("95");
    expect(screen.getAllByText(/raw 2/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/raw 1/i).length).toBeGreaterThan(0);

    await user.click(screen.getByRole("button", { name: /expires/i }));
    await waitFor(() => expect(apiMock.risk).toHaveBeenLastCalledWith({ sort: "expiry" }));

    await user.click(screen.getByRole("button", { name: "Filters" }));
    await user.clear(screen.getByLabelText("Minimum score"));
    await user.type(screen.getByLabelText("Minimum score"), "80");
    // The words that the API takes. It refused the numbers and owner names that this form used to send.
    await user.selectOptions(screen.getByLabelText("Privilege"), "Critical");
    await user.selectOptions(screen.getByLabelText("Owner"), "Without an active owner");
    await user.click(screen.getByRole("button", { name: "Apply risk filters" }));
    await waitFor(() =>
      expect(apiMock.risk).toHaveBeenLastCalledWith({
        sort: "expiry",
        minScore: 80,
        privilege: "critical",
        owner: "inactive",
      }),
    );
  });

  it("shows each stale credential's recorded usage beside its finding (M1-L3)", async () => {
    apiMock.risk.mockResolvedValue([]);
    apiMock.contextualRiskPriorities.mockResolvedValue(emptyContextualRiskPriorities());
    apiMock.nhiStalePosture.mockResolvedValue({
      ...emptyNHIStalePosture(),
      summary: { total_analyzed: 2, findings: 2, stale: 0, dormant: 0, unused: 1, orphaned: 0, critical: 0, high: 0, medium: 2, low: 0, recommendations: 2 },
      findings: [
        {
          inventory_id: "api-token/t1",
          kind: "api_token",
          source: "access_api_token",
          display_name: "ci-deployer",
          owner_status: "subject_bound",
          status: "active",
          severity: "medium",
          risk_score: 40,
          finding_types: ["new_source"],
          activity_age_days: 1,
          created_age_days: 60,
          created_at: "2026-09-13T00:00:00Z",
          recommendation: "Confirm the new source is expected.",
          evidence_refs: ["usage:new_source:198.51.100.0/24"],
          usage: {
            tracked_since: "2026-10-03T00:00:00Z",
            last_used_at: "2026-11-11T12:00:00Z",
            last_used_source: "198.51.100.0/24",
            sources: [
              {
                source_kind: "network",
                source: "198.51.100.0/24",
                days_seen: 1,
                first_seen_at: "2026-11-11T12:00:00Z",
                last_seen_at: "2026-11-11T12:00:00Z",
                new: true,
              },
              {
                source_kind: "network",
                source: "203.0.113.0/24",
                days_seen: 9,
                first_seen_at: "2026-10-13T12:00:00Z",
                last_seen_at: "2026-11-10T12:00:00Z",
                new: false,
              },
            ],
          },
        },
        {
          inventory_id: "api-token/t2",
          kind: "api_token",
          source: "access_api_token",
          display_name: "forgotten-token",
          owner_status: "subject_bound",
          status: "active",
          severity: "medium",
          risk_score: 35,
          finding_types: ["unused_no_activity"],
          activity_age_days: 0,
          created_age_days: 45,
          created_at: "2026-09-28T00:00:00Z",
          recommendation: "Revoke the token unless its owner still needs it.",
          evidence_refs: ["usage:no_recorded_use_since:2026-10-03"],
          usage: { tracked_since: "2026-10-03T00:00:00Z", sources: [] },
        },
      ],
    });
    const user = userEvent.setup();
    renderAt("/risk");
    await waitFor(() => expect(apiMock.nhiStalePosture).toHaveBeenCalledTimes(1));
    await user.click(await screen.findByText("Score inputs and supporting projections"));
    const table = await screen.findByRole("table", { name: /stale/i });
    expect(within(table).getByRole("columnheader", { name: "Usage" })).toBeInTheDocument();
    const active = within(table).getByText("ci-deployer").closest("tr") as HTMLElement;
    expect(active).toHaveTextContent(/Last used .* from 198\.51\.100\.0\/24/);
    const sources = within(active).getByRole("list", { name: "Sources it was used from" });
    expect(
      within(sources)
        .getAllByRole("listitem")
        .map((item) => item.textContent),
    ).toEqual(["198.51.100.0/24, on 1 days (new)", "203.0.113.0/24, on 9 days"]);
    const idle = within(table).getByText("forgotten-token").closest("tr") as HTMLElement;
    expect(idle).toHaveTextContent(/No recorded use since/);
  });

  function staleFindings(count: number) {
    return Array.from({ length: count }, (_, index) => ({
      inventory_id: `api-token/t${index + 1}`,
      kind: "api_token",
      source: "access_api_token",
      display_name: `idle-token-${index + 1}`,
      owner_status: "orphaned" as const,
      status: "active",
      severity: "medium" as const,
      risk_score: 35,
      finding_types: ["unused_no_activity"],
      activity_age_days: 0,
      created_age_days: 45,
      created_at: "2026-09-28T00:00:00Z",
      recommendation: "Revoke the token unless its owner still needs it.",
      evidence_refs: [],
    }));
  }

  it("reaches every unused identity behind the count, not only the first five", async () => {
    apiMock.risk.mockResolvedValue([]);
    apiMock.nhiStalePosture.mockResolvedValue({
      ...emptyNHIStalePosture(),
      summary: { ...emptyNHIStalePosture().summary, total_analyzed: 40, findings: 37, unused: 37 },
      findings: staleFindings(37),
    });
    const user = userEvent.setup();
    renderAt("/risk");
    await user.click(await screen.findByText("Score inputs and supporting projections"));
    const table = await screen.findByRole("table", { name: /stale/i });
    expect(within(table).queryByText("idle-token-6")).not.toBeInTheDocument();
    const section = table.closest("section") as HTMLElement;
    expect(within(section).getByText("Showing 5 of 37")).toBeInTheDocument();
    await user.click(within(section).getByRole("button", { name: "Show 20 more" }));
    expect(within(section).getByText("Showing 25 of 37")).toBeInTheDocument();
    expect(within(table).getByText("idle-token-25")).toBeInTheDocument();
    await waitFor(() => expect(within(table).getByText("idle-token-6").closest("tr")).toHaveFocus());
    await user.click(within(section).getByRole("button", { name: "Show 12 more" }));
    expect(within(table).getByText("idle-token-37")).toBeInTheDocument();
    expect(within(section).getByText("Showing all 37")).toBeInTheDocument();
  });

  it("hands selected unused identities to a new owner and reports who had them and who was told", async () => {
    apiMock.risk.mockResolvedValue([]);
    apiMock.nhiStalePosture.mockResolvedValue({
      ...emptyNHIStalePosture(),
      summary: { ...emptyNHIStalePosture().summary, total_analyzed: 3, findings: 3, unused: 3 },
      findings: staleFindings(3),
    });
    apiMock.owners.mockResolvedValue([{ id: "owner-1", name: "Payments Platform", kind: "team", environment: "prod" }]);
    apiMock.handOffStaleNHIs.mockResolvedValue({
      owner_id: "owner-1",
      assigned_by: "user-1",
      assigned_at: "2026-11-11T12:00:00Z",
      notice_queued: true,
      items: [
        { inventory_id: "api-token/t1", display_name: "idle-token-1", kind: "api_token", from_owner_status: "orphaned", finding_types: ["unused_no_activity"] },
        { inventory_id: "api-token/t2", display_name: "idle-token-2", kind: "api_token", from_owner_status: "orphaned", finding_types: ["unused_no_activity"] },
      ],
    });
    const user = userEvent.setup();
    renderAt("/risk");
    await user.click(await screen.findByText("Score inputs and supporting projections"));
    const table = await screen.findByRole("table", { name: /stale/i });
    const section = table.closest("section") as HTMLElement;
    expect(within(section).getByRole("button", { name: "Hand over 0 selected" })).toBeDisabled();
    await user.click(within(table).getByRole("checkbox", { name: "Select idle-token-1 for hand-over" }));
    await user.click(within(table).getByRole("checkbox", { name: "Select idle-token-2 for hand-over" }));
    await user.click(within(section).getByRole("button", { name: "Hand over 2 selected" }));
    const dialog = await screen.findByRole("dialog");
    await user.selectOptions(await within(dialog).findByLabelText("New owner"), "owner-1");
    await user.type(within(dialog).getByLabelText("Reason"), "Team reorganized");
    await user.click(within(dialog).getByRole("button", { name: "Hand over 2" }));
    await waitFor(() =>
      expect(apiMock.handOffStaleNHIs).toHaveBeenCalledWith(
        { owner_id: "owner-1", inventory_ids: ["api-token/t1", "api-token/t2"], reason: "Team reorganized" },
        expect.any(String),
      ),
    );
    const receipt = await screen.findByTestId("stale-handoff-receipt");
    expect(receipt).toHaveTextContent("Handed over to Payments Platform: 2.");
    expect(receipt).toHaveTextContent("Payments Platform was told");
    expect(receipt).toHaveTextContent("idle-token-1");
    expect(receipt).toHaveTextContent("Before: orphaned");
    await waitFor(() => expect(apiMock.nhiStalePosture).toHaveBeenCalledTimes(2));
  });

  it("says which permission is missing instead of offering a hand-over", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["risk:read", "nhi:read"], subject: "user-1", tenant_id: "t1", email: "u@example.test" });
    apiMock.risk.mockResolvedValue([]);
    apiMock.nhiStalePosture.mockResolvedValue({ ...emptyNHIStalePosture(), findings: staleFindings(2) });
    const user = userEvent.setup();
    renderAt("/risk");
    await user.click(await screen.findByText("Score inputs and supporting projections"));
    const table = await screen.findByRole("table", { name: /stale/i });
    const section = table.closest("section") as HTMLElement;
    expect(within(section).getByText(/You need permission to change owners to hand identities over/)).toBeInTheDocument();
    expect(within(section).getByRole("button", { name: /Hand over/ })).toBeDisabled();
    expect(within(table).getByRole("checkbox", { name: "Select idle-token-1 for hand-over" })).toBeDisabled();
  });

  it("links a risk row to certificate detail, graph blast-radius, owner state, and audit evidence", async () => {
    apiMock.risk.mockResolvedValue([
      riskRow({
        credential_id: "cert/unsafe",
        subject: "edge.example.test",
        score: 87,
        owner_active: false,
        components: { age: 0.3, rotation: 1, privilege: 0.6, exposure: 0.8, owner: 1, sensitivity: 0.4 },
      }),
    ]);
    const user = userEvent.setup();
    renderAt("/risk");

    const row = (await screen.findByText("edge.example.test")).closest("tr")!;
    await user.click(within(row).getByRole("button", { name: /show factors/i }));

    expect(screen.getByRole("link", { name: "Credential detail" })).toHaveAttribute("href", "/certificates?credential=cert%2Funsafe");
    expect(screen.getByRole("link", { name: "Owner status orphaned" })).toHaveAttribute("href", "/owners?status=orphaned");
    expect(screen.getByRole("link", { name: "Graph blast radius" })).toHaveAttribute("href", "/graph?node=cert%3Acert%2Funsafe");
    expect(screen.getByRole("link", { name: "Audit evidence" })).toHaveAttribute("href", "/audit?credential=cert%2Funsafe");
  });

  it("shows served contextual priorities for non-certificate risk without the old certificate-only gap copy", async () => {
    apiMock.risk.mockResolvedValue([
      riskRow({
        credential_id: "ssh-1",
        subject: "ssh-key-prod",
        kind: "ssh_key",
        score: 99,
        components: { age: 1, rotation: 1, privilege: 1, exposure: 1, owner: 1, sensitivity: 1 },
      }),
    ]);
    apiMock.contextualRiskPriorities.mockResolvedValue({
      ...emptyContextualRiskPriorities(),
      summary: {
        total_analyzed: 1,
        certificates_analyzed: 1,
        priorities: 1,
        critical: 1,
        high: 0,
        medium: 0,
        low: 0,
        high_blast_radius: 1,
        weak_crypto_context: 0,
        orphaned: 1,
        near_expiry: 0,
        recommendations: 1,
      },
      priorities: [
        {
          rank: 1,
          credential_id: "ssh-1",
          subject: "ssh-key-prod",
          kind: "ssh_key",
          severity: "critical",
          contextual_score: 94,
          base_score: 80,
          blast_radius: 6,
          resource_blast_radius: 4,
          workload_blast_radius: 0,
          credential_blast_radius: 1,
          crypto_asset_blast_radius: 0,
          weak_crypto_context: 0,
          privilege: 2,
          sensitivity: 2,
          owner_active: false,
          expires_at: "2026-09-01T00:00:00Z",
          components: { age: 1, rotation: 1, privilege: 1, exposure: 1, owner: 1, sensitivity: 1 },
          priority_reasons: ["high_blast_radius", "orphaned_owner"],
          evidence_refs: ["credential:ssh-1", "graph:blast-radius:ssh:ssh-1"],
          recommended_action: "Assign an owner, then use the known affected-item list to decide whether to rotate or revoke.",
        },
      ],
    });
    renderAt("/risk");

    expect(await screen.findByText("ssh-key-prod")).toBeInTheDocument();
    expect(screen.getByText("Items analyzed (certificates, keys, identities and findings): 1. Certificates among them: 1.")).toBeInTheDocument();
    expect(screen.getByText("Wide impact")).toBeInTheDocument();
    expect(screen.getByText("No active owner")).toBeInTheDocument();
    expect(screen.queryByText("Certificates only today")).not.toBeInTheDocument();
    expect(screen.queryByText(/Risk scoring covers certificates today/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/waiting on console support/i)).not.toBeInTheDocument();
    expect(screen.getByText(/No certificate risk scores match/i)).toBeInTheDocument();
  });

  it("AUD-67 gives the Risk headline the canonical contextual critical count and scope", async () => {
    apiMock.risk.mockResolvedValue([]);
    apiMock.contextualRiskPriorities.mockResolvedValue({
      ...emptyContextualRiskPriorities(),
      summary: {
        ...emptyContextualRiskPriorities().summary,
        total_analyzed: 3,
        priorities: 3,
        critical: 3,
        recommendations: 3,
      },
      urgent_summary: {
        status: "complete",
        scope: "All served credential-risk and contextual-priority projections for this tenant; totals deduplicate credential_id.",
        included_projections: ["credential_risk_scores", "contextual_priorities"],
        unique_analyzed: 3,
        urgent: 3,
        critical: 3,
        high: 0,
        credential_risk: { analyzed: 0, critical: 0, high: 0 },
        contextual_priorities: { analyzed: 3, critical: 3, high: 0 },
      },
    });

    renderAt("/risk");

    const critical = await screen.findByText("Critical urgent");
    const tile = critical.closest("div.rounded-panel");
    expect(tile).not.toBeNull();
    expect(within(tile as HTMLElement).getByText("3")).toBeInTheDocument();
    expect(screen.getByText(/all served credential-risk and contextual-priority projections/i)).toBeInTheDocument();
    expect(screen.queryByText("Critical (90+)")).not.toBeInTheDocument();
  });
});

function riskRow(overrides: Partial<ReturnType<typeof riskRowBase>> = {}) {
  return { ...riskRowBase(), ...overrides, components: { ...riskRowBase().components, ...overrides.components } };
}

function emptyNHIPolicyCompliance() {
  return {
    capability: "CAP-GOV-03",
    generated_at: "2026-06-29T00:00:00Z",
    coverage: ["managed_identities", "discovery_findings", "rotation_cadence", "allowed_scopes", "allowed_geographies", "expiry_policy", "business_purpose"],
    summary: {
      total_analyzed: 0,
      compliant: 0,
      violations: 0,
      rotation_violations: 0,
      scope_violations: 0,
      geo_violations: 0,
      expiry_violations: 0,
      business_purpose_missing: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    },
    findings: [],
    recommended_actions: [],
    evidence_refs: ["projection:nhi_inventory"],
  };
}

function emptyNHIOverPrivilegePosture() {
  return {
    capability: "CAP-POST-01",
    generated_at: "2026-06-29T00:00:00Z",
    coverage: ["managed_identities", "discovery_findings", "usage_driven_scope_delta", "least_privilege_recommendations"],
    summary: { total_analyzed: 0, overprivileged: 0, critical: 0, high: 0, medium: 0, low: 0, least_privilege_plans: 0, unused_grants: 0, wildcard_grants: 0 },
    findings: [],
  };
}

function emptyNHIStalePosture() {
  return {
    capability: "CAP-POST-02",
    generated_at: "2026-06-29T00:00:00Z",
    coverage: ["managed_identities", "discovery_findings", "stale_activity", "unused_no_activity", "orphaned_detection", "dormant_detection"],
    thresholds: { stale_activity_days: 90, dormant_activity_days: 365, unused_no_activity_days: 90 },
    summary: { total_analyzed: 0, findings: 0, stale: 0, dormant: 0, unused: 0, orphaned: 0, critical: 0, high: 0, medium: 0, low: 0, recommendations: 0 },
    findings: [],
  };
}

function emptyNHIStaticPosture() {
  return {
    capability: "CAP-POST-03",
    generated_at: "2026-06-29T00:00:00Z",
    coverage: ["managed_identities", "discovery_findings", "long_lived_credentials", "static_credential_detection", "no_expiry_detection", "rotation_age"],
    thresholds: { long_lived_credential_days: 365, rotation_overdue_days: 180, no_expiry_minimum_age_days: 90 },
    summary: {
      total_analyzed: 0,
      findings: 0,
      long_lived: 0,
      static_credentials: 0,
      no_expiry: 0,
      rotation_overdue: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      recommendations: 0,
    },
    findings: [],
  };
}

function emptyNHIExposurePosture() {
  return {
    capability: "CAP-POST-04",
    generated_at: "2026-06-30T00:00:00Z",
    coverage: ["managed_identities", "discovery_findings", "internet_exposure", "insecure_transport", "weak_authentication", "network_policy"],
    summary: {
      total_analyzed: 0,
      findings: 0,
      internet_exposed: 0,
      insecure_transport: 0,
      weak_authentication: 0,
      public_callbacks: 0,
      missing_network_policy: 0,
      wildcard_reachability: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      recommendations: 0,
    },
    findings: [],
  };
}

function emptyContextualRiskPriorities() {
  return {
    capability: "CAP-POST-05",
    generated_at: "2026-06-29T00:00:00Z",
    coverage: ["credential_risk_scores", "graph_blast_radius", "resource_reachability", "cbom_crypto_context", "owner_and_rotation_context"],
    summary: {
      total_analyzed: 0,
      certificates_analyzed: 0,
      priorities: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      high_blast_radius: 0,
      weak_crypto_context: 0,
      orphaned: 0,
      near_expiry: 0,
      recommendations: 0,
    },
    priorities: [],
  };
}

function riskRowBase() {
  return {
    credential_id: "cert-1",
    subject: "svc.example.test",
    kind: "certificate",
    privilege: 2,
    sensitivity: 1,
    exposure: 3,
    owner_active: true,
    expires_at: "2026-07-01T00:00:00Z",
    score: 50,
    components: {
      age: 0.1,
      rotation: 0.2,
      privilege: 0.3,
      exposure: 0.4,
      owner: 0,
      sensitivity: 0.5,
    },
  };
}
