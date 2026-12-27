import { AppQueryProvider } from "@/lib/query";
import { installWizardWireFixture, wizardFixtureCSR } from "@/test/wizardWireFixture";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { Wizard } from "@/pages/Wizard";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    tenantSetupChecklist: vi.fn(),
    renameTenant: vi.fn(),
    selectSetupIssuer: vi.fn(),
    issuanceRequestIssuers: vi.fn(),
    singleOperator: vi.fn(),
    putSingleOperator: vi.fn(),
    setSetupGuideCompletion: vi.fn(),
    issuers: vi.fn(),
    platformSystem: vi.fn(),
    protocolProfileStatus: vi.fn(),
    activateProtocolProfile: vi.fn(),
    createOwner: vi.fn(),
    attestOwner: vi.fn(),
    transitionIdentity: vi.fn(),
    connectorCatalog: vi.fn(),
    controlPlaneKeygen: vi.fn(),
    agentPage: vi.fn(),
    owners: vi.fn(),
    caAuthorities: vi.fn(),
    profiles: vi.fn(),
    previewEndpointBinding: vi.fn(),
    createEndpointBinding: vi.fn(),
    createConnectorTarget: vi.fn(),
    deployConnectorTarget: vi.fn(),
    externalCAs: vi.fn(),
    issueExternalCA: vi.fn(),
    issueDynamicLease: vi.fn(),
    createEnrollmentToken: vi.fn(),
    agents: vi.fn(),
  },
}));

vi.mock("@/auth/AuthProvider", async (orig) => ({
  ...(await orig<typeof import("@/auth/AuthProvider")>()),
  useAuth: () => ({ user: { tenant_id: "t1", subject: "operator-1" }, preview: false }),
}));
vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: apiMock };
});

describe("first-run served capability journey", () => {
  beforeEach(() => {
    for (const mock of Object.values(apiMock)) mock.mockReset();
    installWizardWireFixture(apiMock, "identity-1");
    apiMock.issuanceRequestIssuers.mockResolvedValue({ items: [] });
    apiMock.issuers.mockResolvedValue([{ id: "issuer-1", name: "Internal CA", internal: true }]);
    apiMock.platformSystem.mockResolvedValue({ signer_mode: "external", dependencies: [{ name: "signer", ready: true }] });
    apiMock.protocolProfileStatus.mockResolvedValue({
      profile: "eval",
      active: false,
      protocols: ["acme", "est", "scep", "cmp", "ssh", "tsa", "spiffe"],
    });
    apiMock.activateProtocolProfile.mockResolvedValue({
      profile: "eval",
      active: true,
      protocols: ["acme", "est", "scep", "cmp", "ssh", "tsa", "spiffe"],
    });
    apiMock.createOwner.mockResolvedValue({ id: "owner-1", ownership_complete: true, ownership_current: false });
    apiMock.attestOwner.mockResolvedValue({ id: "owner-1", ownership_complete: true, ownership_current: true });
    apiMock.transitionIdentity.mockResolvedValue({
      id: "identity-1",
      name: "payments",
      owner_id: "owner-1",
      kind: "x509_certificate",
      status: "issued",
    });
    apiMock.connectorCatalog.mockResolvedValue({
      items: [
        { kind: "file/process", name: "nginx", target_vantage: "host_agent" },
        { kind: "cloud", name: "azure-keyvault" },
        { kind: "cloud", name: "gcp-certificate-manager" },
        { kind: "appliance", name: "f5", appliance_key_generation: true },
      ],
    });
    apiMock.controlPlaneKeygen.mockResolvedValue({ decided: true, enabled: false });
    apiMock.agentPage.mockResolvedValue({ agents: [{ id: "host-1", name: "Edge", status: "online", roles: ["host"] }] });
    apiMock.owners.mockResolvedValue([{ id: "owner-1", name: "Payments", ownership_complete: true, ownership_current: true }]);
    apiMock.caAuthorities.mockResolvedValue({ items: [] });
    apiMock.profiles.mockResolvedValue([]);
    const target = {
      id: "target-1",
      tenant_id: "tenant-1",
      name: "first-nginx",
      connector: "nginx",
      enabled: true,
      config: { verify_server_name: "service.example.com", required_agent_id: "host-1" },
    };
    const issuer = { source: "external", id: "step-ca", name: "Step CA", type: "step", availability: "available" };
    const intents = ["ca.issue", "connector.deploy"];
    apiMock.createConnectorTarget.mockResolvedValue(target);
    apiMock.previewEndpointBinding.mockResolvedValue({
      capability: "F7",
      ready: true,
      effect_free: true,
      request_fingerprint: "sha256:plan",
      owner_id: "owner-1",
      identity_name: "service.example.com",
      issuer,
      target,
      custody: { key_origin: "host_agent", private_key_enters_control_plane: false, detail: "The host creates its key." },
      changes: ["Enroll one certificate."],
      queued_lifecycle_intents: intents,
      recovery_steps: [],
      verification_steps: [],
      preview_writes: [],
      preview_external_effects: [],
    });
    apiMock.createEndpointBinding.mockResolvedValue({
      identity: { id: "new-identity", name: "service.example.com", owner_id: "owner-1", kind: "x509_certificate", status: "issued" },
      target,
      issuer,
      preview_fingerprint: "sha256:plan",
      queued_lifecycle_intents: intents,
      renewal_intent: "ca.renew",
    });
    apiMock.externalCAs.mockResolvedValue([{ id: "step-ca", name: "Step CA", type: "step", status: "available" }]);
    apiMock.issueExternalCA.mockResolvedValue({
      certificate_pem: "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----",
      issuer: "Step CA",
      not_after: "2026-07-13T00:00:00Z",
      serial: "01",
    });
    apiMock.issueDynamicLease.mockResolvedValue({
      id: "lease-1",
      provider: "postgres",
      role: "readonly",
      state: "active",
      issued_at: "2026-07-12T00:00:00Z",
      expires_at: "2026-07-12T00:15:00Z",
      credential: "must-not-be-rendered",
    });
    apiMock.createEnrollmentToken.mockResolvedValue({
      token: "BOOT-TOKEN-XYZ",
      enroll_path: "/enroll/bootstrap",
      agent_server: "localhost:19443",
      agent_server_name: "localhost",
      roles: ["host"],
    });
    apiMock.agents.mockResolvedValue([{ id: "agent-1", name: "edge-01", status: "online", first_heartbeat_at: "2026-12-02T00:00:10Z" }]);
  });

  it("issues, authorizes a new deployment, exercises an upstream CA and lease backend, then enrolls", async () => {
    // Operators paste complete PEM requests. Preserve all newlines and assert the
    // exact transmitted values instead of dispatching a render per character.
    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <AppQueryProvider>
          <Wizard pollMs={50} />
        </AppQueryProvider>
      </MemoryRouter>,
    );

    expect(await screen.findByText("Plan for automatic renewal")).toBeInTheDocument();
    expect(screen.getByText(/FortiGate, BIG-IP pairs/)).toBeInTheDocument();
    expect(await screen.findByText(/renewal is blocked/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Review key generation" })).toHaveAttribute("href", "/admin/system#keygen-heading");
    await user.click(screen.getByRole("button", { name: "Skip for now" }));
    await user.click(screen.getByRole("button", { name: /check signing health/i }));
    await screen.findByText(/separate signer health check passed/i);
    await user.click(await screen.findByRole("button", { name: /decide later.*use the setup issuer/i }));
    await waitFor(() => expect(apiMock.selectSetupIssuer).toHaveBeenCalledWith({ source: "deferred", id: "" }, expect.any(String)));
    await user.click(screen.getByRole("button", { name: /next: enable protocols/i }));
    await user.click(await screen.findByRole("button", { name: /activate eval protocol profile/i }));
    await screen.findByText(/eval protocol profile is active/i);
    await user.click(screen.getByRole("button", { name: /next: issue certificate/i }));
    await user.type(await screen.findByLabelText(/service name/i), "payments");
    await user.type(screen.getByLabelText("Application ID"), "APP-PAYMENTS");
    await user.type(screen.getByLabelText("Environment"), "production");
    await user.type(screen.getByLabelText("Alert contact"), "web-team@example.test");
    await user.click(screen.getByLabelText("I confirm this application owns the certificate"));
    await user.click(screen.getByLabelText("Public certificate request (CSR)"));
    await user.paste(wizardFixtureCSR);
    await user.click(screen.getByRole("button", { name: /^issue certificate$/i }));
    await waitFor(() => expect(apiMock.transitionIdentity).toHaveBeenCalledWith(expect.objectContaining({ to: "issued", subject_csr_pem: wizardFixtureCSR })));
    await screen.findByRole("button", { name: "Download leaf certificate" });
    await screen.findByRole("button", { name: "Download leaf certificate" });
    await user.click(await screen.findByRole("button", { name: /next: prove integrations/i }));

    expect(await screen.findByRole("heading", { name: /verify configured integrations/i })).toBeInTheDocument();
    await waitFor(() => expect(apiMock.connectorCatalog).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(apiMock.externalCAs).toHaveBeenCalledTimes(1));

    const selector = screen.getByRole("combobox", { name: /^connector$/i });
    const config = () => JSON.parse((screen.getByLabelText(/connector target config/i) as HTMLTextAreaElement).value);
    expect(selector).toHaveValue("nginx");
    await user.selectOptions(selector, "azure-keyvault");
    expect(config().endpoint).toBe("");
    expect(await screen.findByText(/renewal is blocked/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Review key generation" })).toHaveAttribute("href", "/admin/system#keygen-heading");
    await user.selectOptions(selector, "gcp-certificate-manager");
    expect(config().project).toBe("");
    expect(config().endpoint).not.toContain("vault.azure.net");
    await user.selectOptions(selector, "nginx");
    expect(screen.queryByText(/renewal is blocked/i)).not.toBeInTheDocument();
    const hostConfig = {
      executor: "agent",
      required_agent_role: "host",
      cert_path: "/etc/nginx/tls/server.crt",
      key_path: "/etc/nginx/tls/server.key",
      verify_address: "",
      verify_server_name: "",
    };
    expect(config()).toEqual(hostConfig);
    // The operator says where the certificate is checked; the form names no example.
    Object.assign(hostConfig, { verify_address: "service.example.com:443", verify_server_name: "service.example.com" });
    fireEvent.change(screen.getByLabelText(/connector target config/i), { target: { value: JSON.stringify(hostConfig) } });
    await user.selectOptions(screen.getByRole("combobox", { name: "Host agent" }), "host-1");
    expect(apiMock.createConnectorTarget).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Save destination for review" }));
    await waitFor(() =>
      expect(apiMock.createConnectorTarget).toHaveBeenCalledWith(
        {
          name: "first-nginx",
          connector: "nginx",
          config: { ...hostConfig, required_agent_id: "host-1" },
        },
        expect.any(String),
      ),
    );
    expect(apiMock.deployConnectorTarget).not.toHaveBeenCalled();
    await user.selectOptions(await screen.findByLabelText("Destination"), "target-1");
    await waitFor(() => expect(screen.getByLabelText("Owner")).toHaveValue("owner-1"));
    await user.click(screen.getByLabelText("Enrollment reason"));
    await user.paste("first-run connector verification");
    await user.click(screen.getByRole("button", { name: "Choose CA" }));
    await user.selectOptions(await screen.findByLabelText("Issuing CA"), "external:step-ca");
    await user.click(screen.getByRole("button", { name: "Build safe preview" }));
    const authorize = await screen.findByRole("button", { name: "Authorize issuance and deployment" });
    const request = {
      target_id: "target-1",
      owner_id: "owner-1",
      identity_name: "service.example.com",
      issuer: { source: "external", id: "step-ca" },
      reason: "first-run connector verification",
    };
    expect(apiMock.previewEndpointBinding).toHaveBeenCalledWith(request);
    expect(apiMock.createEndpointBinding).not.toHaveBeenCalled();
    await user.click(authorize);
    await waitFor(() => expect(apiMock.createEndpointBinding).toHaveBeenCalledWith({ ...request, preview_fingerprint: "sha256:plan" }, expect.any(String)));
    expect(await screen.findByText(/delivery is still unverified/i)).toBeInTheDocument();

    await user.click(screen.getByLabelText(/external ca csr/i));
    await user.paste("-----BEGIN CERTIFICATE REQUEST-----\nrequest\n-----END CERTIFICATE REQUEST-----");
    await user.type(screen.getByLabelText(/external ca dns names/i), "payments.example.com");
    await user.click(screen.getByRole("button", { name: /issue through external ca/i }));
    await waitFor(() =>
      expect(apiMock.issueExternalCA).toHaveBeenCalledWith(
        "step-ca",
        {
          csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\nrequest\n-----END CERTIFICATE REQUEST-----",
          dns_names: ["payments.example.com"],
          ttl_seconds: 900,
        },
        expect.stringMatching(/\S/),
      ),
    );

    await user.click(screen.getByText(/test a dynamic secret provider/i));
    await user.click(screen.getByRole("button", { name: /issue dynamic lease/i }));
    await waitFor(() => expect(apiMock.issueDynamicLease).toHaveBeenCalledTimes(1));
    expect(apiMock.issueDynamicLease).toHaveBeenCalledWith({ provider: "postgres", role: "readonly", ttl_seconds: 900 }, expect.stringMatching(/\S/));
    expect(await screen.findByText(/The service returned lease lease-1/)).toBeVisible();
    expect(screen.queryByText("must-not-be-rendered")).not.toBeInTheDocument();

    await user.click(await screen.findByRole("button", { name: /next: optional agent/i }));
    await user.type(await screen.findByLabelText(/agent identity/i), "edge-01");
    await user.click(screen.getByRole("button", { name: /mint enrollment token/i }));
    await user.click(screen.getByRole("button", { name: /check (for agent|now)/i }));
    await screen.findByText(/agent edge-01 registered/i);
    expect(apiMock.agents).toHaveBeenCalledWith("edge-01");
    expect(apiMock.createEnrollmentToken).toHaveBeenCalledWith({ allowed_identity: "edge-01", require_unused_identity: true });

    expect(apiMock.deployConnectorTarget).not.toHaveBeenCalled();
    expect(apiMock.createEndpointBinding).toHaveBeenCalledTimes(1);
    expect(apiMock.createConnectorTarget).toHaveBeenCalledTimes(1);
    expect(apiMock.issueExternalCA).toHaveBeenCalledTimes(1);
    expect(apiMock.issueDynamicLease).toHaveBeenCalledTimes(1);
  });
});
