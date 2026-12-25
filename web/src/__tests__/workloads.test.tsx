import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { Workloads } from "@/pages/Workloads";
import { kubernetesControllerBadgeValue } from "@/pages/workloads/KubernetesControllerState";
import { CapabilityFixtureProvider } from "@/lib/capabilities";
import { AppQueryProvider } from "@/lib/query";
import { RbacProvider } from "@/components/rbac";
import { brokerHistoryPage } from "./support/brokerIdentity";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    agents: vi.fn(),
    connectorDeliveries: vi.fn(),
    contextualRiskPriorities: vi.fn(),
    identities: vi.fn(),
    brokerAgentIdentities: vi.fn(),
    kubernetesCSRSupport: vi.fn(),
    kubernetesCertManagerRequests: vi.fn(),
    kubernetesCertificates: vi.fn(),
    kubernetesTrustBundles: vi.fn(),
    kubernetesTrustRollouts: vi.fn(),
    rotationRuns: vi.fn(),
    sshFleet: vi.fn(),
    sshStatus: vi.fn(),
    workloadAttesterTrustSources: vi.fn(),
    revokeWorkloadAttesterTrustSource: vi.fn(),
    updateWorkloadAttesterTrustSource: vi.fn(),
    myDynamicLeases: vi.fn(),
    issueDynamicLease: vi.fn(),
    renewDynamicLease: vi.fn(),
    revokeDynamicLease: vi.fn(),
    getDynamicLease: vi.fn(),
  },
}));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

function renderWorkloads(route = "/workloads", permissions: readonly string[] | null = null) {
  return render(
    <MemoryRouter initialEntries={[route]}>
      <RbacProvider permissions={permissions}>
        <AppQueryProvider>
          <Workloads />
        </AppQueryProvider>
      </RbacProvider>
    </MemoryRouter>,
  );
}

describe("workload identity disclosure surface", () => {
  beforeEach(() => {
    apiMock.issueDynamicLease.mockReset();
    apiMock.renewDynamicLease.mockReset();
    apiMock.revokeDynamicLease.mockReset();
    apiMock.getDynamicLease.mockReset();
    apiMock.brokerAgentIdentities.mockReset().mockResolvedValue(brokerHistoryPage([]));
    apiMock.kubernetesCSRSupport.mockReset().mockResolvedValue(kubernetesCSRSupportFixture());
    apiMock.kubernetesCertManagerRequests.mockReset().mockResolvedValue({
      capability: "cert-manager-certificate-requests",
      served: true,
      generated_at: "2026-10-06T23:45:30Z",
      last_sync: "2026-10-06T23:45:30Z",
      summary: { controllers: 1, complete_controllers: 1, stale_controllers: 0, observed: 1, ready: 1, pending: 0, failed: 0 },
      controllers: [],
      objects: [
        {
          cluster_id: "sha256:cluster",
          controller_id: "controller-1",
          namespace: "apps",
          name: "workload-6",
          uid: "request-uid-6",
          resource_version: "8",
          state: "ready",
          reason: "signed",
          public_hash: "d".repeat(64),
          parent_name: "workload",
          parent_uid: "certificate-uid",
        },
      ],
    });
    apiMock.kubernetesCertificates.mockReset().mockResolvedValue({
      capability: "native-certificates",
      served: true,
      generated_at: "2026-10-06T23:45:30Z",
      last_sync: "2026-10-06T23:45:30Z",
      summary: { controllers: 1, complete_controllers: 1, stale_controllers: 0, observed: 1, ready: 0, pending: 0, failed: 1 },
      controllers: [],
      objects: [
        {
          cluster_id: "sha256:cluster",
          controller_id: "controller-1",
          namespace: "shop",
          name: "web",
          uid: "native-uid",
          resource_version: "9",
          state: "failed",
          reason: "secret_access_denied",
        },
        {
          cluster_id: "sha256:cluster",
          controller_id: "controller-1",
          namespace: "shop",
          name: "api",
          uid: "native-uid-2",
          resource_version: "10",
          state: "failed",
          reason: "token_refused",
        },
      ],
    });
    apiMock.kubernetesTrustBundles.mockReset().mockResolvedValue(kubernetesTrustBundleFixture());
    apiMock.kubernetesTrustRollouts.mockReset().mockResolvedValue({ items: [] });
    apiMock.workloadAttesterTrustSources.mockReset().mockResolvedValue({ items: [] });
    apiMock.revokeWorkloadAttesterTrustSource.mockReset();
    apiMock.updateWorkloadAttesterTrustSource.mockReset();
    apiMock.agents.mockReset().mockResolvedValue([
      {
        id: "agent-1",
        name: "build-host-7",
        status: "offline",
        last_seen_at: new Date(Date.now() - 3_600_000).toISOString(),
        workload_api: { state: "not_serving", svids_issued: 0, detail: "The host socket is off." },
      },
      {
        // Healthy, and without a Workload API socket, which a host serves only when it is
        // asked to. It used to count as needing attention.
        id: "agent-2",
        name: "certificates-only-host",
        status: "active",
        last_seen_at: new Date().toISOString(),
        workload_api: { state: "not_serving", svids_issued: 0, detail: "The host socket is off." },
      },
    ]);
    apiMock.identities.mockReset().mockResolvedValue([
      {
        id: "workload-1",
        kind: "workload_identity",
        name: "spiffe://prod/payments-api",
        status: "issued",
        owner_id: "",
        not_after: new Date(Date.now() + 5 * 86_400_000).toISOString(),
      },
      { id: "ssh-1", kind: "ssh_key", name: "legacy-build-key", status: "active", owner_id: "team-1" },
    ]);
    apiMock.contextualRiskPriorities.mockReset().mockResolvedValue({
      generated_at: new Date().toISOString(),
      capability: "contextual-risk",
      coverage: ["workload_identity", "ssh_key"],
      summary: {},
      urgent_summary: { status: "complete", urgent: 1 },
      priorities: [
        {
          credential_id: "workload-1",
          subject: "spiffe://prod/payments-api",
          kind: "workload_identity",
          severity: "critical",
          contextual_score: 96,
          expires_at: new Date(Date.now() + 5 * 86_400_000).toISOString(),
          owner_active: false,
          priority_reasons: ["near_expiry", "orphaned_owner"],
          recommended_action: "Assign the Payments team, then renew the SVID.",
        },
      ],
    });
    apiMock.sshStatus.mockReset().mockResolvedValue({ tenant_id: "tenant-1", served: true, krl_version: 3, revoked_count: 1, attestors: [] });
    apiMock.sshFleet.mockReset().mockResolvedValue({
      host_count: 8,
      hosts: [],
      key_count: 12,
      orphaned_key_count: 2,
      standing_key_count: 4,
    });
    apiMock.connectorDeliveries.mockReset().mockResolvedValue({
      items: [
        {
          id: "delivery-1",
          tenant_id: "tenant-1",
          identity_id: "workload-1",
          connector: "kubernetes",
          target: "prod-cluster",
          destination: "Deployment/payments-api",
          status: "failed",
          attempts: 3,
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        },
      ],
    });
    apiMock.rotationRuns.mockReset().mockResolvedValue({ items: [] });
    apiMock.issueDynamicLease.mockReset();
    apiMock.renewDynamicLease.mockReset();
    apiMock.getDynamicLease.mockReset();
  });

  it("keeps standing grants visible with SSH certificates off without fetching the disabled CA", async () => {
    render(
      <MemoryRouter initialEntries={["/workloads"]}>
        <RbacProvider permissions={null}>
          <AppQueryProvider>
            <CapabilityFixtureProvider
              view={{
                schema_version: 2,
                contract_schema_version: 3,
                enforcement_note: "Each operation",
                license: { tier: "community", state: "community" },
                items: [],
                operations: [
                  { operation_id: "getSSHStatus", state: "unavailable", code: "dependency_not_configured", detail: "No SSH CA" },
                  { operation_id: "getSSHFleet", state: "allowed" },
                ],
              }}
            >
              <Workloads />
            </CapabilityFixtureProvider>
          </AppQueryProvider>
        </RbacProvider>
      </MemoryRouter>,
    );
    const health = await screen.findByRole("list", { name: "Machine and workload health" });
    expect(await within(health).findByRole("link", { name: /4 standing SSH grants.*SSH certificates off/i })).toHaveAttribute("href", "/ssh");
    expect(apiMock.sshStatus).not.toHaveBeenCalled();
    expect(apiMock.sshFleet).toHaveBeenCalledTimes(1);
    // A check that does not apply is not a failed check.
    expect(screen.queryByText(/checks could not be read/)).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Machine and workload urgency is not fully known" })).not.toBeInTheDocument();
  });

  it("lists the connected clusters and their last contact at the start of the page, with the evidence still closed", async () => {
    const current = await apiMock.kubernetesCertificates();
    apiMock.kubernetesCertificates.mockResolvedValue({
      ...current,
      controllers: [
        {
          controller_id: "controller-1",
          cluster_id: "sha256:cluster",
          report_id: "r1",
          reconcile_complete: true,
          last_sync: "2026-10-06T23:45:30Z",
          stale: false,
          observed: 1,
          ready: 0,
          pending: 0,
          failed: 1,
        },
      ],
    });
    renderWorkloads();

    const clusters = await screen.findByRole("region", { name: "1 connected Kubernetes clusters" });
    expect(within(clusters).getByText("sha256:cluster")).toBeInTheDocument();
    expect(within(clusters).getByText(/Last contact/)).toBeInTheDocument();
    expect(apiMock.kubernetesCSRSupport).not.toHaveBeenCalled();
    await userEvent.setup().click(within(clusters).getByRole("button", { name: "Show controller evidence" }));
    expect(await screen.findByText("Signer controller")).toBeInTheDocument();
  });

  it("shows no cluster list when no controller has reported", async () => {
    renderWorkloads();
    expect(await screen.findByRole("heading", { level: 1, name: "Workloads & Machines" })).toBeInTheDocument();
    expect(screen.queryByText(/connected Kubernetes clusters/)).not.toBeInTheDocument();
  });

  it("opens as a served Machine and Workload cockpit and keeps unopened Kubernetes diagnostics quiet", async () => {
    const user = userEvent.setup();
    renderWorkloads();

    expect(await screen.findByRole("heading", { level: 1, name: "Workloads & Machines" })).toBeInTheDocument();
    const attention = await screen.findByRole("list", { name: "Machine and workload attention" });
    expect(within(attention).getByText("spiffe://prod/payments-api")).toBeInTheDocument();
    expect(within(attention).getByText(/expires in 5 days/i)).toBeInTheDocument();
    expect(within(attention).getByText(/no accountable owner/i)).toBeInTheDocument();
    expect(within(attention).getByRole("link", { name: "Review workload identity" })).toHaveAttribute("href", "/identities");

    const health = screen.getByRole("list", { name: "Machine and workload health" });
    expect(within(health).getByRole("link", { name: "2 registered identities" })).toHaveAttribute("href", "/identities");
    expect(screen.getByRole("link", { name: "Browse issued certificates" })).toHaveAttribute("href", "/certificates");
    expect(within(health).getByRole("link", { name: /1 agent needs attention/i })).toHaveAttribute("href", "/agents");
    expect(within(health).getByRole("link", { name: /4 standing SSH grants/i })).toHaveAttribute("href", "/ssh");
    expect(within(health).getByRole("link", { name: /1 failed workload delivery/i })).toHaveAttribute("href", "/connectors");

    expect(apiMock.kubernetesCSRSupport).not.toHaveBeenCalled();
    expect(apiMock.kubernetesTrustBundles).not.toHaveBeenCalled();
    expect(apiMock.kubernetesCertManagerRequests).not.toHaveBeenCalled();
    await user.click(screen.getByText("Kubernetes controller evidence"));
    expect(await screen.findByText("Signer controller")).toBeInTheDocument();
    expect(apiMock.kubernetesCSRSupport).toHaveBeenCalledTimes(1);
    expect(apiMock.kubernetesTrustBundles).toHaveBeenCalledTimes(1);
    expect(apiMock.kubernetesCertManagerRequests).toHaveBeenCalledTimes(1);
    const native = await screen.findByRole("table", { name: "Observed objects for trstctl Certificates" });
    expect(within(native).getByText("shop/web")).toBeInTheDocument();
    expect(within(native).getByText(/The agent may not write this Secret/)).toBeInTheDocument();
    expect(within(native).getByText(/The control plane refused the controller's issuer token/)).toBeInTheDocument();
  });

  it("bases SSH urgency on observed standing grants, not an unobserved CA posture", async () => {
    apiMock.sshFleet.mockResolvedValueOnce({
      host_count: 2,
      key_count: 2,
      standing_key_count: 1,
      orphaned_key_count: 0,
      hosts: [],
    });
    renderWorkloads();

    expect(screen.getByText(/where standing SSH keys remain/)).toBeInTheDocument();
    const health = await screen.findByRole("list", { name: "Machine and workload health" });
    expect(within(health).getByRole("link", { name: "1 standing SSH grant" })).toHaveAttribute("href", "/ssh");
    expect(screen.getByText("1 standing grant remains; it can bypass short-lived certificate checks.")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /outside the SSH CA/i })).not.toBeInTheDocument();
  });

  it("shows authenticated Kubernetes report counts and exact object state", async () => {
    renderWorkloads();
    await userEvent.setup().click(screen.getByText("Kubernetes controller evidence"));

    const trustObjects = await screen.findByRole("table", { name: "Observed objects for Kubernetes trust-bundle distribution" });
    expect(within(trustObjects).getByText("qa-j5-agent-ca")).toBeInTheDocument();
    expect(within(trustObjects).getByText("distributed")).toBeInTheDocument();
    expect(within(trustObjects).getByText("324c0a9b75…82608f")).toBeInTheDocument();
    expect(screen.getAllByText("1 of 1 controllers completed their last reported pass.")).toHaveLength(4);
    expect(screen.getAllByText("Stale controllers:")).toHaveLength(4);
  });

  it("says when a controller lists only part of a cluster", async () => {
    const base = await apiMock.kubernetesCertManagerRequests();
    apiMock.kubernetesCertManagerRequests.mockResolvedValue({
      ...base,
      controllers: [
        {
          controller_id: "controller-1",
          cluster_id: "sha256:cluster",
          report_id: "report-1",
          reconcile_complete: false,
          failure_code: "too_many",
          total: 5000,
          last_sync: "2026-10-06T23:45:30Z",
          stale: false,
          observed: 2000,
          ready: 2000,
          pending: 0,
          failed: 0,
        },
      ],
    });
    renderWorkloads();
    await userEvent.setup().click(screen.getByText("Kubernetes controller evidence"));

    expect(await screen.findByText(/A cluster holds 5000 of these objects\. The controller lists 2000 in each report/)).toBeInTheDocument();
  });

  it("says that a cert-manager request waits for an approver", async () => {
    const base = await apiMock.kubernetesCertManagerRequests();
    apiMock.kubernetesCertManagerRequests.mockResolvedValue({
      ...base,
      summary: { ...base.summary, ready: 0, pending: 1 },
      objects: [{ ...base.objects[0], state: "pending", reason: "approval_pending", public_hash: undefined }],
    });
    renderWorkloads();
    await userEvent.setup().click(screen.getByText("Kubernetes controller evidence"));

    const table = await screen.findByRole("table", { name: "Observed objects for cert-manager CertificateRequests" });
    expect(within(table).getByText(/No approver has approved this request yet/)).toBeInTheDocument();
  });

  it("opens the exact cert-manager request from a certificate link", async () => {
    renderWorkloads("/workloads?kubernetes_request=request-uid-6");
    const table = await screen.findByRole("table", { name: "Observed objects for cert-manager CertificateRequests" });
    expect(within(table).getByText("apps/workload-6")).toBeInTheDocument();
    expect(within(table).getByText("apps/workload · certificate-uid")).toBeInTheDocument();
    expect(screen.getByText(/Showing request UID request-uid-6/)).toBeInTheDocument();
  });

  it("explains native CSR issuer binding failures with an operator action", async () => {
    const fixture = kubernetesCSRSupportFixture();
    apiMock.kubernetesCSRSupport.mockResolvedValueOnce({
      ...fixture,
      summary: { ...fixture.summary, observed: 2, ready: 0, failed: 2 },
      objects: [
        { ...fixture.objects[0], uid: "binding-mismatch", name: "binding-mismatch", state: "failed", reason: "issuer_binding_mismatch" },
        { ...fixture.objects[0], uid: "extra-path", name: "extra-path", state: "failed", reason: "invalid_signer_name" },
      ],
    });

    renderWorkloads();
    await userEvent.setup().click(await screen.findByText("Kubernetes controller evidence"));
    expect(await screen.findByText("Issuer annotation conflicts with signer name. Correct and resubmit the CSR.")).toHaveAttribute(
      "title",
      "issuer_binding_mismatch",
    );
    expect(screen.getByText("Signer name has an extra path segment. Correct and resubmit the CSR.")).toHaveAttribute("title", "invalid_signer_name");
  });

  it("does not call a stale or failed controller active", () => {
    const healthy = kubernetesTrustBundleFixture();
    expect(kubernetesControllerBadgeValue(healthy)).toBe("active");
    expect(kubernetesControllerBadgeValue({ ...healthy, summary: { ...healthy.summary, stale_controllers: 1 } })).toBe("pending");
    expect(kubernetesControllerBadgeValue({ ...healthy, summary: { ...healthy.summary, failed: 1 } })).toBe("failed");
    expect(kubernetesControllerBadgeValue(healthy, true)).toBe("failed");
    expect(kubernetesControllerBadgeValue({ ...healthy, summary: undefined })).toBe("pending");
  });

  it("renders missing overview evidence as unknown instead of safe zeroes", async () => {
    apiMock.agents.mockResolvedValueOnce([]);
    apiMock.identities.mockRejectedValueOnce(new Error("identity read unavailable"));
    apiMock.contextualRiskPriorities.mockResolvedValueOnce({ priorities: [] });
    apiMock.sshStatus.mockResolvedValueOnce({ served: true });
    apiMock.sshFleet.mockResolvedValueOnce({ standing_key_count: 0, hosts: [] });
    apiMock.connectorDeliveries.mockResolvedValueOnce({ items: [] });
    apiMock.rotationRuns.mockResolvedValueOnce({ items: [] });

    renderWorkloads();

    expect(await screen.findByRole("heading", { name: "Machine and workload urgency is not fully known" })).toBeInTheDocument();
    expect(screen.getByText("These checks could not be read: identities. Retry before treating this workspace as healthy.")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "No urgent machine or workload work" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Identity health unavailable" })).toHaveAttribute("href", "/identities");
    expect(screen.getByRole("link", { name: "0 agents need attention" })).toBeInTheDocument();
  });

  it("asks for the current failures and says unread only when that read fails", async () => {
    renderWorkloads();
    await screen.findByRole("heading", { name: /need attention|No urgent|not fully known/ });
    expect(apiMock.connectorDeliveries).toHaveBeenCalledWith({ limit: 100, attention: true });
    expect(apiMock.rotationRuns).toHaveBeenCalledWith({ limit: 100, attention: true });
  });

  it("does not call the workspace healthy when the failures read fails", async () => {
    apiMock.connectorDeliveries.mockReset().mockRejectedValue(new Error("deliveries unavailable"));

    renderWorkloads();

    expect(await screen.findByText(/one or more checks could not be read, so this may not be the full list/)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "No urgent machine or workload work" })).not.toBeInTheDocument();
  });

  it("opens only a blank review workflow from an attested replacement link", async () => {
    render(
      <MemoryRouter initialEntries={["/workloads?workflow=attested"]}>
        <AppQueryProvider>
          <Workloads />
        </AppQueryProvider>
      </MemoryRouter>,
    );
    expect(await screen.findByRole("button", { name: "Issue attested SVID" })).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByLabelText("Attestation proof payload (base64)")).toHaveValue("");
    expect(screen.getByLabelText("Workload public key")).toHaveValue("");
    expect(screen.queryByRole("button", { name: "Verify proof and issue" })).not.toBeInTheDocument();
  });

  it("renders dynamic lease controls with expiry visualization and no fixture lease rows", async () => {
    const user = userEvent.setup();
    renderWorkloads();

    expect(screen.getByRole("heading", { name: "Workloads & Machines" })).toBeInTheDocument();
    expect(screen.getByText(/which machine identities may stop working.*agents are stale/i)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "No tenant trust source is enabled" })).toBeInTheDocument();
    expect(screen.getByText(/Preview also checks trust configured by your platform operator/)).toBeInTheDocument();
    expect(screen.queryByText(/Issuance stays disabled until then/)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Set up workload identity" })).toHaveAttribute("aria-expanded", "false");
    await user.click(screen.getByText("Kubernetes controller evidence"));
    expect(await screen.findByText("Signer controller")).toBeInTheDocument();
    expect(await screen.findByText("Trust bundle controller")).toBeInTheDocument();
    expect(screen.getByText("trustbundles/status: update, patch")).toBeInTheDocument();
    expect(screen.getByText("ConfigMap ca-bundle.pem in each target namespace")).toBeInTheDocument();
    expect(screen.getByText("trstctl.com/trstctl")).toBeInTheDocument();
    expect(screen.getByText("certificatesigningrequests/status: update, patch")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Ephemeral credential leases" })).toBeInTheDocument();
    expect(screen.getAllByText("Issued").length).toBeGreaterThan(0);
    expect(screen.getByText("Renewed")).toBeInTheDocument();
    expect(screen.getByText("Expired or revoked")).toBeInTheDocument();
    expect(screen.getByText(/provider removal is queued; confirm completion/)).toBeInTheDocument();
    expect(screen.getByLabelText("Provider")).toHaveValue("postgresql");
    expect(screen.getByLabelText("Role")).toHaveValue("readonly-reporting");
    expect(screen.getByLabelText("TTL seconds")).toHaveValue(1200);
    expect(screen.getByRole("button", { name: "Issue lease" })).toBeInTheDocument();
    expect(
      screen.getByText(
        "The provider credential appears once after issue or renewal. Copy it for the target, then dismiss it; the lease table retains metadata only.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("No lease has been issued in this browser session.")).toBeInTheDocument();
    expect(screen.getByText("Lease history isn't in the console yet")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Request a temporary workload certificate" })).toBeInTheDocument();
    expect(screen.getByText(/review the exact no-change plan/i)).toBeInTheDocument();
    expect(screen.queryByText("15 minute default TTL, 5 minute renew window")).not.toBeInTheDocument();
    expect(screen.queryByText("JWT-SVID")).not.toBeInTheDocument();
    expect(screen.queryByText("PKI secret bundle")).not.toBeInTheDocument();
    expect(screen.queryByText(/BEGIN PRIVATE KEY/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /revoke now|renew now/i })).not.toBeInTheDocument();
  });

  it("reveals a rotated Kubernetes token once and follows the replacement lease", async () => {
    const issuedAt = new Date().toISOString();
    const expiresAt = new Date(Date.now() + 15 * 60_000).toISOString();
    const base = { provider: "kubernetes", role: "reader", state: "active", issued_at: issuedAt, expires_at: expiresAt, max_expires_at: expiresAt };
    apiMock.issueDynamicLease.mockResolvedValue({ ...base, id: "lease-old", credential: "first-token" });
    apiMock.renewDynamicLease.mockResolvedValue({ ...base, id: "lease-new", credential: "replacement-token" });
    apiMock.getDynamicLease.mockResolvedValue({ ...base, id: "lease-old", state: "revoked" });
    const user = userEvent.setup();
    renderWorkloads();

    await user.click(screen.getByText("Dynamic secret leases"));
    await user.clear(screen.getByLabelText("Provider"));
    await user.type(screen.getByLabelText("Provider"), "kubernetes");
    await user.clear(screen.getByLabelText("Role"));
    await user.type(screen.getByLabelText("Role"), "reader");
    await user.click(screen.getByRole("button", { name: "Issue lease" }));
    expect(await screen.findByText("first-token")).toBeInTheDocument();
    expect(apiMock.issueDynamicLease).toHaveBeenCalledWith({ provider: "kubernetes", role: "reader", ttl_seconds: 1200 }, expect.stringMatching(/.+/));

    await user.click(screen.getByRole("button", { name: "Renew 5m" }));
    expect(await screen.findByText("replacement-token")).toBeInTheDocument();
    expect(screen.queryByText("first-token")).not.toBeInTheDocument();
    expect(apiMock.getDynamicLease).toHaveBeenCalledWith("lease-old");
    expect(screen.getByText("Reveal-once credential for lease-new")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByText("replacement-token")).not.toBeInTheDocument();
  });

  it("reuses one issue key after a lost reply and can find the original lease without a local ID", async () => {
    const user = userEvent.setup();
    const item = {
      id: "lease-recovered",
      provider: "postgresql",
      role: "readonly-reporting",
      requested_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 60000).toISOString(),
      revocation_status: "none",
      state: "active",
    };
    apiMock.myDynamicLeases.mockResolvedValue({ items: [item] });
    apiMock.getDynamicLease.mockResolvedValue({ ...item, issued_at: item.requested_at });
    apiMock.issueDynamicLease.mockRejectedValue(new TypeError("Failed to fetch"));
    renderWorkloads();
    await user.click(screen.getByText("Dynamic secret leases"));
    await user.click(screen.getByRole("button", { name: "Issue lease" }));
    await user.click(await screen.findByRole("button", { name: "Retry the exact request" }));
    expect(apiMock.issueDynamicLease).toHaveBeenCalledTimes(2);
    expect(apiMock.issueDynamicLease.mock.calls[0][1]).toMatch(/.+/);
    expect(apiMock.issueDynamicLease.mock.calls[1]).toEqual(apiMock.issueDynamicLease.mock.calls[0]);
    await user.click(await screen.findByRole("button", { name: "Inspect lease-recovered" }));
    expect(await screen.findByRole("button", { name: "Refresh lease lease-recovered" })).toBeInTheDocument();
    expect(apiMock.getDynamicLease).toHaveBeenCalledWith("lease-recovered");
    expect(apiMock.issueDynamicLease).toHaveBeenCalledTimes(2);
  });

  it("loads a failed lease after restart and retries only its provider removal", async () => {
    const issuedAt = new Date().toISOString();
    const expiresAt = new Date(Date.now() - 60_000).toISOString();
    const base = {
      id: "lease-failed",
      provider: "u2-kubernetes",
      role: "reader",
      state: "revoked",
      issued_at: issuedAt,
      expires_at: expiresAt,
      max_expires_at: expiresAt,
    };
    apiMock.getDynamicLease.mockResolvedValueOnce({ ...base, revocation_status: "failed" }).mockResolvedValueOnce({ ...base, revocation_status: "completed" });
    apiMock.revokeDynamicLease.mockResolvedValue({ ...base, revocation_status: "pending" });
    const user = userEvent.setup();
    renderWorkloads();

    await user.click(screen.getByText("Dynamic secret leases"));
    await user.type(screen.getByLabelText("Lease ID"), "lease-failed");
    await user.click(screen.getByRole("button", { name: "Load lease" }));
    expect(await screen.findByText("Provider removal failed; inspect the provider and retry")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Retry provider removal for lease lease-failed" }));
    expect(apiMock.revokeDynamicLease).toHaveBeenCalledWith("lease-failed");
    expect(await screen.findByText("Provider removal pending")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Refresh lease lease-failed" }));
    expect(await screen.findByText("Provider removal confirmed")).toBeInTheDocument();
    expect(screen.queryByText(/first-token|replacement-token/)).not.toBeInTheDocument();
  });

  it("describes configured tenant trust without claiming the workload proof is already verified", async () => {
    apiMock.workloadAttesterTrustSources.mockResolvedValue({
      items: [{ id: "trust-1", name: "Payments Kubernetes", method: "k8s_sat", enabled: true, rotation_version: 1 }],
    });
    renderWorkloads();

    expect(await screen.findByRole("heading", { name: "Tenant trust is configured" })).toBeInTheDocument();
    expect(screen.getByText(/Only issuance verifies the workload proof and creates its certificate/)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Workload identity is ready to issue" })).not.toBeInTheDocument();
  });

  it("reveals trust setup on request and keeps proof and rotation forms closed while allowing server-owned trust preview", async () => {
    const user = userEvent.setup();
    renderWorkloads();

    expect(await screen.findByRole("heading", { level: 1, name: "Workloads & Machines" })).toBeInTheDocument();
    expect(screen.getByText("Workload attestation chain")).toBeInTheDocument();
    const setup = screen.getByRole("button", { name: "Set up workload identity" });
    expect(setup).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByLabelText("Trust source name")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Rotation JWKS JSON")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Attestation proof payload (base64)")).not.toBeInTheDocument();
    // Deployment-managed trust is not in the tenant trust-source list. Opening
    // this wizard is safe; its server preview decides whether issuance can run.
    expect(screen.getByRole("button", { name: "Issue attested SVID" })).toHaveAttribute("aria-expanded", "false");

    await user.click(setup);

    expect(setup).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByLabelText("Trust source name")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create trust source" })).toBeInTheDocument();
    expect(screen.getByText("No attester trust source has been configured.")).toBeInTheDocument();
    const trustSources = screen.getByRole("group", { name: "Attester trust sources" });
    expect(trustSources).toHaveAttribute("tabindex", "0");
    const trustSourceTable = within(trustSources).getByRole("table", { name: "Attester trust sources" });
    expect(within(trustSourceTable).getAllByRole("columnheader")).toHaveLength(5);
    expect(within(trustSourceTable).queryByRole("columnheader", { name: "Version" })).not.toBeInTheDocument();
    expect(within(trustSourceTable).queryByRole("columnheader", { name: "Last rotated" })).not.toBeInTheDocument();
    expect(
      screen.getByText("No tenant trust source is enabled. Preview also checks operator-managed trust; otherwise add a trust source before issuing."),
    ).toBeInTheDocument();
    expect(screen.getByText("Proof is cleared after successful issuance")).toBeInTheDocument();
    expect(screen.getByText(/Your proof is sent to the server for preview and issuance/)).toBeInTheDocument();
    expect(screen.queryByText("Raw attestation evidence stays out of the browser")).not.toBeInTheDocument();
    expect(screen.queryByText("Workload attestation fixtures")).not.toBeInTheDocument();
    expect(screen.queryByText("accepted")).not.toBeInTheDocument();
    expect(screen.queryByText("wrong-tenant")).not.toBeInTheDocument();
    expect(screen.queryByText(/eyJ[a-z0-9_-]+/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/BEGIN PRIVATE KEY/)).not.toBeInTheDocument();
  });

  it("shows a retained trust change as pending and denies the old source in the operator view", async () => {
    apiMock.workloadAttesterTrustSources.mockResolvedValue({
      items: [
        {
          id: "source-1",
          tenant_id: "tenant-1",
          name: "qa-k8s",
          method: "k8s_sat",
          jwks: {},
          root_certs_pem: [],
          enabled: false,
          authority_pending: true,
          rotation_version: 1,
          created_at: "2026-10-14T00:00:00Z",
          updated_at: "2026-10-14T00:00:00Z",
        },
      ],
    });
    renderWorkloads();
    expect(await screen.findByText("Change pending; old trust denied")).toBeInTheDocument();
    expect(
      screen.getByText("No tenant trust source is enabled. Preview also checks operator-managed trust; otherwise add a trust source before issuing."),
    ).toBeInTheDocument();
  });

  it("restricts trust administration and lets an issuer administrator review historical authority", async () => {
    const source = {
      id: "source-legacy",
      tenant_id: "tenant-1",
      name: "legacy-k8s",
      method: "k8s_sat",
      issuer: "https://kubernetes.default.svc",
      audience: "trstctl",
      jwks: { keys: [] },
      root_certs_pem: [],
      self_authenticating: false,
      allowed_owners: [],
      enabled: false,
      configured_enabled: false,
      admin_review_required: true,
      rotation_version: 1,
      created_at: "2026-10-14T00:00:00Z",
      updated_at: "2026-10-14T00:00:00Z",
    };
    apiMock.workloadAttesterTrustSources.mockResolvedValue({ items: [source] });
    const issuerOnly = renderWorkloads("/workloads", ["certs:read", "certs:issue"]);
    expect(await screen.findByText("Issuer review required")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Review configuration" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Rotate trust material" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Issue attested SVID" })).toBeInTheDocument();
    issuerOnly.unmount();

    apiMock.updateWorkloadAttesterTrustSource.mockResolvedValue({ ...source, admin_review_required: false });
    renderWorkloads("/workloads", ["certs:read", "issuers:write"]);
    await screen.findByText("Issuer review required");
    await userEvent.click(screen.getByRole("button", { name: "Review configuration" }));
    expect(apiMock.updateWorkloadAttesterTrustSource).not.toHaveBeenCalled();
    const review = screen.getByRole("alertdialog", { name: "Review legacy-k8s trust configuration" });
    expect(within(review).getByText(/"configured_enabled": false/)).toBeInTheDocument();
    expect(within(review).getByText(/"issuer": "https:\/\/kubernetes.default.svc"/)).toBeInTheDocument();
    await userEvent.click(within(review).getByRole("button", { name: "Approve this configuration" }));
    expect(apiMock.updateWorkloadAttesterTrustSource).toHaveBeenCalledWith(
      "source-legacy",
      expect.objectContaining({
        enabled: false,
        issuer: "https://kubernetes.default.svc",
        allowed_owner_ids: [],
        allowed_repository_ids: [],
      }),
    );
  });

  it("reads the effective posture after an uncertain trust revocation", async () => {
    const source = {
      id: "source-1",
      tenant_id: "tenant-1",
      name: "qa-k8s",
      method: "k8s_sat",
      jwks: {},
      root_certs_pem: [],
      enabled: true,
      authority_pending: false,
      rotation_version: 1,
      created_at: "2026-10-14T00:00:00Z",
      updated_at: "2026-10-14T00:00:00Z",
    };
    apiMock.workloadAttesterTrustSources
      .mockResolvedValueOnce({ items: [source] })
      .mockResolvedValue({ items: [{ ...source, enabled: false, authority_pending: true }] });
    apiMock.revokeWorkloadAttesterTrustSource.mockRejectedValue(new Error("projection unavailable"));
    renderWorkloads();
    await screen.findByText("qa-k8s");
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(await screen.findByText("Change pending; old trust denied")).toBeInTheDocument();
    expect(apiMock.workloadAttesterTrustSources).toHaveBeenCalledTimes(2);
    expect(screen.getByRole("button", { name: "Refresh trust sources" })).toBeInTheDocument();
  });

  it("renders scoped AI-agent broker controls as metadata-only", async () => {
    renderWorkloads();

    expect(await screen.findByRole("heading", { level: 1, name: "Workloads & Machines" })).toBeInTheDocument();
    expect(screen.getByText("AI-agent / NHI broker")).toBeInTheDocument();
    expect(await screen.findByText("No certificates match this view")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Request agent identity" }));
    expect(screen.getByLabelText("Agent ID")).toHaveValue("");
    expect(screen.getByRole("combobox", { name: "Broker method" })).toHaveValue("k8s_sat");
    expect(screen.getByLabelText("Broker scopes")).toHaveValue("");
    expect(screen.getByLabelText("Broker proof payload (base64)")).toBeInTheDocument();
    expect(screen.getByLabelText("Broker public key")).toBeInTheDocument();
    expect(screen.queryByText("No broker identity has been issued in this browser session.")).not.toBeInTheDocument();
    expect(screen.queryByText("Broker history isn't in the console yet")).not.toBeInTheDocument();
    expect(screen.queryByText("AI agent broker lifecycle fixture")).not.toBeInTheDocument();
    expect(screen.queryByText("credential lease audit event")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /approve agent|mint token/i })).not.toBeInTheDocument();
  });
});

function kubernetesCSRSupportFixture() {
  return {
    capability: "CAP-K8S-04",
    served: true,
    generated_at: "2026-06-28T12:00:00Z",
    api_group: "certificates.k8s.io",
    api_version: "certificates.k8s.io/v1",
    resource: "certificatesigningrequests",
    signer_names: ["trstctl.com/trstctl"],
    controller_flow: ["controller lists native Kubernetes CSRs"],
    rbac_rules: [
      { api_group: "certificates.k8s.io", resource: "certificatesigningrequests", verbs: ["get", "list", "watch"] },
      { api_group: "certificates.k8s.io", resource: "certificatesigningrequests/status", verbs: ["update", "patch"] },
    ],
    status_fields: ["status.certificate"],
    architecture_controls: ["only approved CertificateSigningRequests are signed"],
    evidence_refs: ["internal/agent/k8s/certificate_signing_request.go"],
    residuals: ["poll-based controller"],
    recommended_next_actions: ["move reconciliation to informer-backed queues"],
    last_sync: "2026-09-30T21:40:15Z",
    summary: { controllers: 1, complete_controllers: 1, stale_controllers: 0, observed: 1, ready: 1, pending: 0, failed: 0 },
    objects: [
      {
        cluster_id: "sha256:cluster",
        controller_id: "controller-1",
        uid: "csr-uid",
        name: "csr-ckd5k",
        state: "ready" as const,
        reason: "already_ready",
        resource_version: "394",
      },
    ],
  };
}

function kubernetesTrustBundleFixture() {
  return {
    capability: "CAP-K8S-07",
    served: true,
    generated_at: "2026-06-30T12:00:00Z",
    api_group: "trstctl.com",
    api_version: "trstctl.com/v1alpha1",
    resource: "trustbundles",
    distribution_targets: ["ConfigMap ca-bundle.pem in each target namespace"],
    controller_flow: ["controller lists TrustBundle resources"],
    rbac_rules: [
      { api_group: "trstctl.com", resource: "trustbundles", verbs: ["get", "list", "watch"] },
      { api_group: "trstctl.com", resource: "trustbundles/status", verbs: ["update", "patch"] },
      { api_group: "", resource: "configmaps", verbs: ["get", "list", "watch", "create", "update", "patch"] },
    ],
    status_fields: ["status.targets", "status.bundleSHA256"],
    architecture_controls: ["only public PEM CERTIFICATE blocks are accepted"],
    evidence_refs: ["internal/agent/k8s/trust_bundle.go"],
    residuals: ["poll-based controller"],
    recommended_next_actions: ["add fleet-level receipts"],
    last_sync: "2026-09-30T21:40:15Z",
    summary: { controllers: 1, complete_controllers: 1, stale_controllers: 0, observed: 1, ready: 1, pending: 0, failed: 0 },
    objects: [
      {
        cluster_id: "sha256:cluster",
        controller_id: "controller-1",
        uid: "bundle-uid",
        name: "qa-j5-agent-ca",
        state: "ready" as const,
        reason: "distributed",
        resource_version: "10090",
        public_hash: "324c0a9b756691181688c2842d83db73676b44bb487a55a36c4d3ab04882608f",
      },
    ],
  };
}
