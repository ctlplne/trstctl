import { ApiError } from "@/lib/api";
import type { CapabilityView } from "@/lib/api-types.gen";
import { CapabilityFixtureProvider } from "@/lib/capabilities";
import { AppQueryProvider } from "@/lib/query";
import { installWizardWireFixture, wizardFixtureCSR } from "@/test/wizardWireFixture";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { Wizard } from "@/pages/Wizard";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    tenantSetupChecklist: vi.fn(),
    selectSetupIssuer: vi.fn(),
    issuanceRequestIssuers: vi.fn(),
    renameTenant: vi.fn(),
    singleOperator: vi.fn(),
    putSingleOperator: vi.fn(),
    setSetupGuideCompletion: vi.fn(),
    confirmSetupKeyBackup: vi.fn(),
    createIssuer: vi.fn(),
    issuers: vi.fn(),
    platformSystem: vi.fn(),
    editions: vi.fn(),
    createEnrollmentToken: vi.fn(),
    agents: vi.fn(),
    notificationChannels: vi.fn(),
    createOwner: vi.fn(),
    attestOwner: vi.fn(),
    transitionIdentity: vi.fn(),
    getIdentity: vi.fn(),
    protocolProfileStatus: vi.fn(),
    activateProtocolProfile: vi.fn(),
    connectorCatalog: vi.fn(),
    externalCAs: vi.fn(),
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

// The warnings step follows the agent step. "Later" is an answer; Home asks once more.
async function passWarnings(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole("button", { name: /next: warnings/i }));
  await user.click(await screen.findByRole("button", { name: "Later" }));
  await user.click(screen.getByRole("button", { name: /next: review setup/i }));
}

function storeView(state: "off" | "denied" | "enabled"): CapabilityView {
  const off = state === "off";
  return {
    schema_version: 2,
    contract_schema_version: 3,
    enforcement_note: "Checked on execution.",
    license: { tier: "community", state: "community" },
    operations: [],
    items: [
      {
        capability_id: "F63",
        name: "Native store",
        purpose: "Manage stored secrets",
        tool: "secrets",
        classification: "primary",
        console_route: "/secrets",
        maturity: "partial_workflow",
        release_blocking: true,
        edition: "core",
        runtime_state: off ? "unavailable" : "available",
        authorization_state: state === "enabled" ? "full" : "none",
        dependency_state: "none",
        dependencies: [],
        stages: [{ name: "observe", completion: off ? "blocked" : "complete" }],
        actions: {
          allowed: state === "enabled" ? ["listSecrets"] : [],
          scoped: [],
          denied: state === "denied" ? ["listSecrets"] : [],
          unavailable: off ? [{ operation_id: "listSecrets", code: "dependency_not_configured", detail: "Store disabled." }] : [],
        },
      },
    ],
  };
}

function renderWizard() {
  return render(
    <MemoryRouter>
      <AppQueryProvider>
        <Wizard pollMs={50} />
      </AppQueryProvider>
    </MemoryRouter>,
  );
}

async function issueFirstCertificate(user: ReturnType<typeof userEvent.setup>, name = "payments") {
  const serviceName = await screen.findByLabelText(/service name/i);
  await user.clear(serviceName);
  await user.type(serviceName, name);
  await user.type(screen.getByLabelText("Application ID"), "APP-PAYMENTS");
  await user.type(screen.getByLabelText("Environment"), "production");
  await user.type(screen.getByLabelText(/alert contact/i), "web-team@example.test");
  await user.click(screen.getByLabelText("I confirm this application owns the certificate"));
  await user.type(screen.getByLabelText("Public certificate request (CSR)"), wizardFixtureCSR);
  await user.click(screen.getByRole("button", { name: /issue certificate/i }));
}

describe("first-run wizard", () => {
  beforeEach(() => {
    apiMock.tenantSetupChecklist.mockReset();
    apiMock.singleOperator.mockReset();
    apiMock.renameTenant.mockReset();
    apiMock.putSingleOperator.mockReset();
    apiMock.setSetupGuideCompletion.mockReset();
    apiMock.confirmSetupKeyBackup.mockReset();
    installWizardWireFixture(apiMock);
    apiMock.editions.mockReset().mockResolvedValue({ install_id: "install-core-123" });
    apiMock.createIssuer.mockReset();
    apiMock.issuers.mockReset().mockResolvedValue([{ id: "iss-1", name: "Internal CA", internal: true }]);
    apiMock.platformSystem.mockReset().mockResolvedValue({
      signer_mode: "external",
      dependencies: [{ name: "signer", ready: true }],
    });
    apiMock.createEnrollmentToken.mockReset().mockResolvedValue({
      token: "BOOT-TOKEN-XYZ",
      enroll_path: "/enroll/bootstrap",
      agent_server: "localhost:19443",
      agent_server_name: "localhost",
      roles: ["host"],
    });
    apiMock.agents.mockReset().mockResolvedValue([]);
    apiMock.notificationChannels.mockReset().mockResolvedValue({ items: [] });
    apiMock.createOwner.mockReset().mockResolvedValue({
      id: "owner-1",
      kind: "workload",
      name: "payments",
      application_id: "APP-PAYMENTS",
      environment: "production",
      ownership_complete: true,
      ownership_attested: false,
      ownership_current: false,
    });
    apiMock.attestOwner.mockReset().mockResolvedValue({
      id: "owner-1",
      kind: "workload",
      name: "payments",
      application_id: "APP-PAYMENTS",
      environment: "production",
      ownership_complete: true,
      ownership_attested: true,
      ownership_current: true,
    });
    apiMock.transitionIdentity.mockReset().mockResolvedValue({ id: "id-1", name: "payments", status: "issued" });
    apiMock.getIdentity.mockReset().mockRejectedValue(new Error("not found"));
    localStorage.removeItem("trstctl:onboarding-issued-identity");
    apiMock.protocolProfileStatus.mockReset().mockResolvedValue({
      profile: "eval",
      active: false,
      protocols: ["acme", "est", "scep", "cmp", "ssh", "tsa", "spiffe"],
    });
    apiMock.activateProtocolProfile.mockReset().mockResolvedValue({
      profile: "eval",
      active: true,
      protocols: ["acme", "est", "scep", "cmp", "ssh", "tsa", "spiffe"],
    });
    apiMock.connectorCatalog.mockReset().mockResolvedValue({ items: [] });
    apiMock.externalCAs.mockReset().mockResolvedValue([]);
  });

  it.each([
    [false, "Stored secret changes can take effect without approval."],
    [true, "Stored secret changes require approval."],
  ] as const)("keeps the host requirement (%s) independent of the reviewer choice", async (required, text) => {
    const user = userEvent.setup();
    apiMock.singleOperator.mockResolvedValue({ available: true, configured: true, enabled: false, secret_change_approval_required: required });
    renderWizard();
    const choice = await screen.findByRole("combobox", { name: "Who approves requests?" });
    expect(choice).toHaveValue("others");
    expect(screen.getByText(text)).toBeVisible();
    expect(choice).toHaveAccessibleDescription(/stored secrets, managed keys and privileged access.*decides which of them ask for approval/i);
    await user.selectOptions(choice, "self");
    expect(screen.getByText(text)).toBeVisible();
    expect(apiMock.putSingleOperator).not.toHaveBeenCalled();
  });

  it.each([
    ["disabled", storeView("off"), false, false, undefined, "Secret store is off"],
    ["denied", storeView("denied"), false, false, undefined, "The server did not report its secret approval policy."],
    ["older host", storeView("enabled"), false, false, undefined, "The server did not report its secret approval policy."],
    ["unreadable catalog", null, false, false, undefined, "The server did not report its secret approval policy."],
    ["loading catalog", storeView("off"), true, false, undefined, "The server did not report its secret approval policy."],
    ["failed refresh", storeView("off"), false, true, undefined, "The server did not report its secret approval policy."],
    ["explicit policy", storeView("off"), false, false, true, "Stored secret changes require approval."],
    ["explicit immediate changes", storeView("off"), false, false, false, "Stored secret changes can take effect without approval."],
  ] as const)("reports the host store separately from approval settings (%s)", async (scenario, view, loading, error, required, message) => {
    apiMock.singleOperator.mockResolvedValue({ available: true, configured: true, enabled: false, secret_change_approval_required: required });
    render(
      <CapabilityFixtureProvider view={view} loading={loading} error={error}>
        <MemoryRouter>
          <AppQueryProvider>
            <Wizard pollMs={50} />
          </AppQueryProvider>
        </MemoryRouter>
      </CapabilityFixtureProvider>,
    );
    await screen.findByRole("combobox", { name: "Who approves requests?" });
    expect(screen.getByText(message)).toBeVisible();
    if (scenario === "disabled") {
      expect(screen.getByText(/secrets\.enable_api/)).toBeVisible();
      const link = screen.getByRole("link", { name: "Open Secrets in a new tab" });
      expect(link).toHaveAttribute("href", "/secrets");
      expect(link).toHaveAttribute("target", "_blank");
      expect(link).toHaveAttribute("rel", "noopener noreferrer");
      expect(screen.queryByText(/ca\.policy\.require_approval/)).not.toBeInTheDocument();
      expect(screen.queryByText(/did not report its secret approval policy/)).not.toBeInTheDocument();
    } else {
      expect(screen.queryByText("Secret store is off")).not.toBeInTheDocument();
      expect(screen.queryByText(/secrets\.enable_api/)).not.toBeInTheDocument();
    }
    expect(apiMock.putSingleOperator).not.toHaveBeenCalled();
    expect(apiMock.renameTenant).not.toHaveBeenCalled();
  });

  it("saves the tenant name and changes approvals only after an explicit choice", async () => {
    const user = userEvent.setup();
    renderWizard();
    const field = await screen.findByLabelText("Organization name");
    await user.clear(field);
    await user.type(field, "Platform Engineering");
    expect(apiMock.putSingleOperator).not.toHaveBeenCalled();
    // Without an answer the approvals would wait for a second person who may not exist.
    expect(screen.getByRole("button", { name: "Save and continue" })).toBeDisabled();
    await user.selectOptions(screen.getByRole("combobox", { name: "Who approves requests?" }), "self");
    await user.click(screen.getByRole("button", { name: "Save and continue" }));
    expect(await screen.findByRole("heading", { name: "Confirm certificate signing" })).toBeInTheDocument();
    expect(apiMock.renameTenant).toHaveBeenCalledWith("Platform Engineering", expect.any(String), undefined);
    expect(apiMock.putSingleOperator).toHaveBeenCalledWith({ enabled: true }, expect.any(String));
  });

  it("says what is missing while it cannot go on", async () => {
    const user = userEvent.setup();
    apiMock.platformSystem.mockResolvedValue({ signer_mode: "child", deployment_key_loaded: true, dependencies: [{ name: "signer", ready: true }] });
    apiMock.selectSetupIssuer.mockResolvedValue({ setup_issuer_source: "deferred" });
    renderWizard();
    await user.click(screen.getByRole("button", { name: "Skip for now" }));
    const next = () => screen.getByRole("button", { name: "Next: enable protocols" });
    expect(next()).toBeDisabled();
    expect(next()).toHaveAccessibleDescription("First check signing health above.");
    await user.click(screen.getByRole("button", { name: "Check signing health" }));
    await waitFor(() => expect(next()).toHaveAccessibleDescription("First choose a certificate authority above, or decide later."));
    await user.click(screen.getByRole("button", { name: /Decide later/ }));
    await waitFor(() => expect(next()).toBeEnabled());
    expect(next()).not.toHaveAccessibleDescription();
    await user.click(next());
    const following = screen.getByRole("button", { name: "Next: issue certificate" });
    if (following.hasAttribute("disabled")) expect(following).toHaveAccessibleDescription("First finish this step above.");
  });

  it("offers the host-only kit and retries only the administrator's attestation", async () => {
    const user = userEvent.setup();
    apiMock.confirmSetupKeyBackup.mockRejectedValueOnce(new Error("Receipt unavailable")).mockResolvedValue({ key_backup_confirmed: true });
    apiMock.platformSystem.mockResolvedValue({ signer_mode: "child", deployment_key_loaded: true, dependencies: [{ name: "signer", ready: true }] });
    renderWizard();
    await user.click(screen.getByRole("button", { name: "Skip for now" }));
    await user.click(screen.getByRole("button", { name: "Check signing health" }));
    expect(await screen.findByText("Deployment encryption key loaded")).toBeInTheDocument();
    expect(screen.getByText("trstctl admin key-backup create --kit ./trstctl-deployment-key.jwe")).toBeInTheDocument();
    expect(screen.queryByLabelText(/passphrase/i)).not.toBeInTheDocument();
    // A Compose install has two forms, and each names its folder: the installer's stack folder and a source checkout.
    const stack = screen.getByText(/^docker compose exec -T trstctl .* create .* --passphrase-file - < passphrase.txt/);
    expect(stack).toHaveTextContent("docker compose cp trstctl:/data/trstctl-deployment-key.jwe ./trstctl-deployment-key.jwe");
    expect(stack).not.toHaveTextContent("deploy/docker/docker-compose.yml");
    const checkout = screen.getByText(
      /^docker compose -f deploy\/docker\/docker-compose.yml exec -T trstctl .* verify .* --passphrase-file - < passphrase.txt/,
    );
    expect(checkout).toBeInTheDocument();
    expect(screen.getByText(/Started with the installer’s Compose option/)).toBeInTheDocument();
    expect(screen.getByText(/Started from a source checkout/)).toBeInTheDocument();
    // A Helm install has its own form of the same commands, against the control-plane pod.
    expect(screen.getByText("Helm install commands")).toBeInTheDocument();
    expect(
      screen.getByText(
        /kubectl -n trstctl exec -it deploy\/trstctl -c trstctl -- \/usr\/local\/bin\/trstctl admin key-backup create --kit \/run\/trstctl\/backup\/trstctl-deployment-key.jwe/,
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        /exec deploy\/trstctl -c trstctl -- \/usr\/local\/bin\/trstctl admin key-backup print --kit \/run\/trstctl\/backup\/trstctl-deployment-key.jwe > \.\/trstctl-deployment-key.jwe/,
      ),
    ).toBeInTheDocument();
    expect(apiMock.confirmSetupKeyBackup).not.toHaveBeenCalled();
    const confirm = screen.getByRole("button", { name: "I stored and verified the backup" });
    await user.click(confirm);
    expect(await screen.findByRole("alert")).toHaveTextContent("Receipt unavailable");
    await user.click(confirm);
    expect(await screen.findByText("Key backup confirmed")).toBeInTheDocument();
    expect(apiMock.confirmSetupKeyBackup.mock.calls).toEqual([[expect.any(String)], [apiMock.confirmSetupKeyBackup.mock.calls[0][0]]]);
  });

  it("keeps reported, failed and missing health checks distinct when an administrator revisits setup", async () => {
    const user = userEvent.setup();
    apiMock.tenantSetupChecklist.mockResolvedValue({
      guide_complete: true,
      key_backup_confirmed: false,
      agent_seen: true,
      ca_configured: false,
      setup_issuer_source: "external",
      setup_issuer_id: "unplugged",
    });
    apiMock.platformSystem.mockResolvedValueOnce({
      dependencies: [
        { name: "db", ready: true },
        { name: "nats", ready: false, error: "event stream unavailable" },
      ],
    });
    renderWizard();
    expect(await screen.findByText("install-core-123")).toBeInTheDocument();
    const readFact = (label: string) => screen.getByText(label, { selector: "dt" }).nextElementSibling;
    expect(readFact("Database")).toHaveTextContent("Ready");
    expect(readFact("Event log")).toHaveTextContent("event stream unavailable");
    expect(readFact("Signing service")).toHaveTextContent("No status reported");
    expect(readFact("Key backup")).toHaveTextContent("Awaiting administrator confirmation");
    expect(readFact("Agent fleet")).toHaveTextContent("Heartbeat observed");
    expect(readFact("Workload CA configuration")).toHaveTextContent("No workload CA configured");
    expect(readFact("First-run CA choice")).toHaveTextContent("external · unplugged");
    apiMock.editions.mockRejectedValue(new Error("Edition read failed"));
    await user.click(screen.getByRole("button", { name: "Refresh setup health" }));
    expect(await screen.findByText("Edition read failed")).toBeInTheDocument();
    expect(readFact("License install ID")).not.toHaveTextContent("install-core-123");
    expect(readFact("Signing service")).toHaveTextContent("Ready");
  });

  it("hides self-approval under regulated governance and skips without writing", async () => {
    const user = userEvent.setup();
    apiMock.singleOperator.mockResolvedValue({ available: false, configured: false, enabled: false });
    renderWizard();
    expect(await screen.findByRole("combobox", { name: "Who approves requests?" })).toHaveValue("others");
    expect(screen.getByRole("combobox", { name: "Who approves requests?" })).toBeDisabled();
    expect(screen.queryByRole("option", { name: "Just me" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Skip for now" }));
    expect(await screen.findByRole("heading", { name: "Confirm certificate signing" })).toBeInTheDocument();
    expect(apiMock.renameTenant).not.toHaveBeenCalled();
    expect(apiMock.putSingleOperator).not.toHaveBeenCalled();
    expect(apiMock.setSetupGuideCompletion).not.toHaveBeenCalled();
  });

  it("retains a saved name and retries an unconfirmed approval change with the original key", async () => {
    const user = userEvent.setup();
    apiMock.putSingleOperator.mockRejectedValueOnce(new Error("Could not confirm the change"));
    renderWizard();
    const name = await screen.findByLabelText("Organization name");
    await user.clear(name);
    await user.type(name, "Reliability");
    await user.selectOptions(screen.getByRole("combobox", { name: "Who approves requests?" }), "self");
    await user.click(screen.getByRole("button", { name: "Save and continue" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not confirm the change");
    await user.click(screen.getByRole("button", { name: "Save and continue" }));
    expect(await screen.findByRole("heading", { name: "Confirm certificate signing" })).toBeInTheDocument();
    expect(apiMock.renameTenant).toHaveBeenCalledTimes(1);
    expect(apiMock.putSingleOperator).toHaveBeenCalledTimes(2);
    expect(apiMock.putSingleOperator.mock.calls[1]).toEqual(apiMock.putSingleOperator.mock.calls[0]);
  });

  it("opens the live protocol setup guide from a configuration-controlled installation and preserves the first certificate step", async () => {
    const user = userEvent.setup();
    apiMock.protocolProfileStatus.mockRejectedValue(new ApiError(404, "Eval profile unavailable"));
    renderWizard();
    await user.click(await screen.findByRole("button", { name: "Skip for now" }));
    await user.click(await screen.findByRole("button", { name: "Check signing health" }));
    await screen.findByText(/separate signer health check passed/i);
    await user.click(await screen.findByRole("button", { name: /decide later.*use the setup issuer/i }));
    await user.click(screen.getByRole("button", { name: /next: enable protocols/i }));
    await screen.findByText(/uses host settings for enrollment protocols/i);
    expect(screen.queryByText(/activate the tenant-bound evaluation profile/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/the evaluation profile assembles/i)).not.toBeInTheDocument();
    const guide = screen.getByRole("link", { name: /open protocol setup and readiness/i });
    expect(guide).toHaveAttribute("href", "/protocols#protocol-guide-heading");
    expect(guide).toHaveAttribute("target", "_blank");
    expect(screen.getByText("trstctl --check-config")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /activate eval protocol profile/i })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next: issue certificate" }));
    expect(await screen.findByRole("heading", { name: /issue your first certificate/i })).toBeInTheDocument();
    expect(apiMock.activateProtocolProfile).not.toHaveBeenCalled();
  });

  it("saves an available external authority and sends the operator to its pinned request", async () => {
    const user = userEvent.setup();
    apiMock.issuanceRequestIssuers.mockResolvedValue({
      items: [
        { source: "platform", id: "trstctl-issuing-ca", name: "Setup issuer", availability: "available" },
        { source: "external", id: "owned-ca", name: "Engineering CA", availability: "available" },
      ],
    });
    apiMock.protocolProfileStatus.mockResolvedValue({ active: true, profile: "eval", protocols: ["acme"] });
    renderWizard();
    await user.click(screen.getByRole("button", { name: "Skip for now" }));
    await user.click(screen.getByRole("button", { name: "Check signing health" }));
    await screen.findByText(/separate signer health check passed/i);
    const next = screen.getByRole("button", { name: "Next: enable protocols" });
    expect(next).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Connect my existing CA" }));
    await screen.findByRole("option", { name: /Engineering CA/ });
    expect(screen.queryByRole("option", { name: /Setup issuer/ })).not.toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Available certificate authorities"), "external:owned-ca");
    apiMock.selectSetupIssuer.mockRejectedValueOnce(new Error("save interrupted"));
    const save = screen.getByRole("button", { name: "Use selected authority" });
    await user.click(save);
    await screen.findByText("save interrupted");
    expect(next).toBeDisabled();
    await user.click(save);
    await waitFor(() => expect(next).toBeEnabled());
    const requests = apiMock.selectSetupIssuer.mock.calls.slice(-2);
    expect(requests).toEqual([[{ source: "external", id: "owned-ca" }, expect.any(String)], requests[0]]);
    await user.click(next);
    await screen.findByText(/eval protocol profile is active/i);
    await user.click(screen.getByRole("button", { name: "Next: issue certificate" }));
    expect(await screen.findByRole("link", { name: "Request a certificate from this authority" })).toHaveAttribute(
      "href",
      "/request?setup_issuer=external%3Aowned-ca",
    );
    expect(screen.queryByRole("button", { name: "Issue certificate" })).not.toBeInTheDocument();
    expect(apiMock.createOwner).not.toHaveBeenCalled();
    expect(apiMock.transitionIdentity).not.toHaveBeenCalled();
  });

  it("holds certificate issuance when it cannot read the tenant authority selection", async () => {
    apiMock.tenantSetupChecklist.mockRejectedValue(new Error("checklist unavailable"));
    const user = userEvent.setup();
    renderWizard();
    await user.click(screen.getByRole("button", { name: "Skip for now" }));
    await user.click(screen.getByRole("button", { name: "Check signing health" }));
    await screen.findByText(/separate signer health check passed/i);
    expect(screen.getByRole("button", { name: "Next: enable protocols" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Read setup again" })).toBeEnabled();
    expect(apiMock.transitionIdentity).not.toHaveBeenCalled();
  });

  it("can start with an agent and finish without recording a certificate", async () => {
    const user = userEvent.setup();
    apiMock.protocolProfileStatus.mockResolvedValue({ active: true, profile: "eval", protocols: ["acme"] });
    renderWizard();
    await user.click(screen.getByRole("button", { name: "Skip for now" }));
    await user.click(screen.getByRole("button", { name: "Check signing health" }));
    await screen.findByText(/separate signer health check passed/i);
    await user.click(await screen.findByRole("button", { name: /decide later.*use the setup issuer/i }));
    await user.click(screen.getByRole("button", { name: "Next: enable protocols" }));
    await screen.findByText(/eval protocol profile is active/i);
    await user.click(screen.getByRole("button", { name: "Next: issue certificate" }));
    await screen.findByRole("heading", { name: /issue your first certificate/i });
    await user.click(screen.getByRole("button", { name: "Install an agent first" }));
    expect(await screen.findByLabelText(/agent identity/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Previous" }));
    expect(await screen.findByLabelText("Public certificate request (CSR)")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Install an agent first" }));
    await user.click(screen.getByRole("button", { name: "Skip agent for now" }));
    await passWarnings(user);
    expect(screen.getByText("Certificate", { selector: "dt" }).nextElementSibling).toHaveTextContent("Deferred");
    expect(screen.queryByText(/public certificate result is recorded/i)).not.toBeInTheDocument();
    expect(apiMock.createOwner).not.toHaveBeenCalled();
    expect(apiMock.transitionIdentity).not.toHaveBeenCalled();
    expect(apiMock.createEnrollmentToken).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Complete setup" }));
    expect(apiMock.setSetupGuideCompletion).toHaveBeenCalledWith(true, expect.any(String));
  });

  it("walks internal-CA → issue-first-cert → install-agent and completes setup", async () => {
    const user = userEvent.setup();
    renderWizard();
    await user.click(screen.getByRole("button", { name: "Skip for now" }));

    // Step 1 — use the already-provisioned internal signer-backed CA. The wizard
    // must not post a name-only x509_ca issuer, because the served API rejects X.509
    // issuers without a certificate chain.
    expect(screen.getByRole("heading", { name: /confirm certificate signing/i })).toBeInTheDocument();
    expect(screen.getByText(/completed certificate result names the actual issuer/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /check signing health/i }));
    await waitFor(() => expect(apiMock.platformSystem).toHaveBeenCalled());
    await waitFor(() => expect(screen.getByText(/separate signer health check passed/i)).toBeInTheDocument());
    expect(apiMock.platformSystem).toHaveBeenCalledTimes(1);
    expect(apiMock.createIssuer).not.toHaveBeenCalled();
    await user.click(await screen.findByRole("button", { name: /decide later.*use the setup issuer/i }));
    await user.click(screen.getByRole("button", { name: /next: enable protocols/i }));

    // Step 2 — the wizard makes a real authenticated activation call. The
    // server appends durable tenant state before opening the responders.
    expect(await screen.findByRole("heading", { name: /enable enrollment protocols/i })).toBeInTheDocument();
    await waitFor(() => expect(apiMock.protocolProfileStatus).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/the evaluation profile assembles/i)).toBeVisible();
    await user.click(screen.getByRole("button", { name: /activate eval protocol profile/i }));
    await waitFor(() => expect(apiMock.activateProtocolProfile).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/eval protocol profile is active/i)).toBeInTheDocument();
    expect(screen.getByText(/enabled means the tenant may use these responders/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /next: issue certificate/i }));

    // Step 3 — issue the first certificate.
    expect(await screen.findByRole("heading", { name: /issue your first certificate/i })).toBeInTheDocument();
    await issueFirstCertificate(user);
    await waitFor(() =>
      expect(apiMock.createOwner).toHaveBeenCalledWith({
        kind: "workload",
        name: "payments",
        service: "payments",
        application_id: "APP-PAYMENTS",
        environment: "production",
        email: "web-team@example.test",
      }),
    );
    expect(apiMock.attestOwner).toHaveBeenCalledWith("owner-1");
    expect(apiMock.transitionIdentity).toHaveBeenCalledWith(expect.objectContaining({ to: "issued", subject_csr_pem: wizardFixtureCSR }));
    await screen.findByRole("button", { name: "Download leaf certificate" });
    expect(screen.getByRole("link", { name: /open certificate inventory/i })).toHaveAttribute("href", "/certificates");
    await screen.findByRole("button", { name: "Download leaf certificate" });
    await user.click(screen.getByRole("button", { name: /next: prove integrations/i }));

    // Step 4 — configured integration proof is optional on a core-only install.
    expect(await screen.findByRole("heading", { name: /verify configured integrations/i })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /skip integration proof/i }));
    await user.click(screen.getByRole("button", { name: /next: optional agent/i }));

    // Step 5 — install an agent: a one-time token is minted and shown in the
    // install command, then the wizard detects the agent's registration.
    expect(await screen.findByText(/mint a one-time enrollment token to reveal the exact server-verified install command/i)).toBeInTheDocument();
    const guide = screen.getByRole("button", { name: "Set up a local agent channel" });
    await user.click(guide);
    expect((screen.getByLabelText("Check the local agent settings") as HTMLTextAreaElement).value).toContain("127.0.0.1:19444");
    expect(apiMock.createEnrollmentToken).not.toHaveBeenCalled();
    await user.click(guide);
    expect(screen.queryByText(/did not publish its agent endpoint/i)).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Runnable Linux agent command")).not.toBeInTheDocument();
    await user.type(await screen.findByLabelText(/agent identity/i), "edge-01");
    await user.click(screen.getByRole("radio", { name: /No, only list what is on this host/ }));
    await user.click(screen.getByRole("button", { name: /mint enrollment token/i }));
    await waitFor(() => expect(apiMock.createEnrollmentToken).toHaveBeenCalledWith({ allowed_identity: "edge-01", require_unused_identity: true }));
    expect(await screen.findByText(/BOOT-TOKEN-XYZ/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Set up a local agent channel" })).toBeNull();
    const command = screen.getByLabelText("Runnable Linux agent command").textContent ?? "";
    expect(command).toContain("--enroll-url http://localhost");
    expect(command).toContain("--allow-insecure-loopback-enrollment");
    expect(command).toContain("--server localhost:19443");
    expect(command).toContain("--server-name localhost");
    expect(command).toContain("--name edge-01");
    expect(command).toContain("--inventory-cert-roots /etc/ssl,/etc/pki/tls/certs");
    expect(command).not.toContain("/enroll/bootstrap");
    expect(command).not.toContain("<");
    expect(command).not.toContain("\n");
    expect(command).not.toContain("BOOT-TOKEN-XYZ");
    await user.click(screen.getByRole("button", { name: "Copy command" }));
    expect(await navigator.clipboard.readText()).toBe(command);
    expect(command).not.toContain("--relay-claim");
    expect(screen.getByText(/data\/ca\/agent-ca\.crt/)).toHaveTextContent("trstctl-agent-ca.pem");
    expect(screen.queryByText(/trstctl-https-ca\.pem/)).not.toBeInTheDocument();
    apiMock.agents.mockResolvedValue([
      { id: "ag-other", name: "edge-other", status: "active", first_heartbeat_at: "2026-12-01T00:00:00Z" },
      { id: "ag-1", name: "edge-01", status: "active", last_seen_at: "2026-12-02T00:00:00Z" },
    ]);
    await user.click(screen.getByRole("button", { name: /check (for agent|now)/i }));
    await waitFor(() => expect(apiMock.agents).toHaveBeenCalledWith("edge-01"));
    expect(screen.queryByText(/Agent .* registered/i)).not.toBeInTheDocument();
    expect(await screen.findByText(/waiting for edge-01 to send its first heartbeat/i)).toHaveTextContent(/agent\.crt.*19443/i);
    expect(screen.getByRole("button", { name: /next: warnings/i })).toBeDisabled();
    apiMock.agents.mockResolvedValue([{ id: "ag-1", name: "edge-01", status: "active", first_heartbeat_at: "2026-12-02T00:00:10Z" }]);
    await user.click(screen.getByRole("button", { name: /check (for agent|now)/i }));
    expect(await screen.findByText(/Agent edge-01 registered/i)).toBeInTheDocument();
    await passWarnings(user);

    expect(await screen.findByText(/review recorded setup/i)).toBeInTheDocument();
  });

  it("does not promise automatic renewal after setup and links to the track/renew worklist", async () => {
    const user = userEvent.setup();
    renderWizard();
    await user.click(screen.getByRole("button", { name: "Skip for now" }));

    await user.click(screen.getByRole("button", { name: /check signing health/i }));
    await waitFor(() => expect(screen.getByText(/separate signer health check passed/i)).toBeInTheDocument());
    await user.click(await screen.findByRole("button", { name: /decide later.*use the setup issuer/i }));
    await user.click(screen.getByRole("button", { name: /next: enable protocols/i }));
    await screen.findByRole("heading", { name: /enable enrollment protocols/i });
    await user.click(screen.getByRole("button", { name: /activate eval protocol profile/i }));
    await screen.findByText(/eval protocol profile is active/i);
    await user.click(screen.getByRole("button", { name: /next: issue certificate/i }));
    await issueFirstCertificate(user);
    await screen.findByRole("button", { name: "Download leaf certificate" });
    await screen.findByRole("button", { name: "Download leaf certificate" });
    await user.click(await screen.findByRole("button", { name: /next: prove integrations/i }));
    await screen.findByRole("heading", { name: /verify configured integrations/i });
    await user.click(screen.getByRole("button", { name: /skip integration proof/i }));
    await user.click(screen.getByRole("button", { name: /next: optional agent/i }));
    await user.type(await screen.findByLabelText(/agent identity/i), "edge-01");
    await user.click(screen.getByRole("button", { name: /mint enrollment token/i }));
    apiMock.agents.mockResolvedValue([{ id: "ag-1", name: "edge-01", status: "active", first_heartbeat_at: "2026-12-02T00:00:10Z" }]);
    await user.click(await screen.findByRole("button", { name: /check (for agent|now)/i }));
    expect(await screen.findByText(/Agent edge-01 registered/i)).toBeInTheDocument();
    await passWarnings(user);
    await user.click(screen.getByRole("button", { name: /complete setup/i }));

    expect(await screen.findByText(/Deployment, TLS checks and renewal are separate lifecycle operations/)).toBeInTheDocument();
    expect(screen.queryByText(/manual, one-click action/i)).not.toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/rotate.*automatically|renew.*automatically/i);
    expect(screen.getByRole("link", { name: /track and renew certificates/i })).toHaveAttribute("href", "/certificates");
  });

  it("surfaces a failure to issue without creating an issuer", async () => {
    apiMock.transitionIdentity.mockRejectedValueOnce(new Error("boom"));
    const user = userEvent.setup();
    renderWizard();
    await user.click(screen.getByRole("button", { name: "Skip for now" }));

    await user.click(screen.getByRole("button", { name: /check signing health/i }));
    await waitFor(() => expect(screen.getByText(/separate signer health check passed/i)).toBeInTheDocument());
    await user.click(await screen.findByRole("button", { name: /decide later.*use the setup issuer/i }));
    await user.click(screen.getByRole("button", { name: /next: enable protocols/i }));
    await screen.findByRole("heading", { name: /enable enrollment protocols/i });
    await user.click(screen.getByRole("button", { name: /activate eval protocol profile/i }));
    await screen.findByText(/eval protocol profile is active/i);
    await user.click(screen.getByRole("button", { name: /next: issue certificate/i }));
    await issueFirstCertificate(user);

    expect(await screen.findByRole("alert")).toHaveTextContent(/uncertain|interrupted/i);
    expect(apiMock.createIssuer).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: /retry the same issuance attempt/i }));
    await waitFor(() => expect(apiMock.transitionIdentity).toHaveBeenCalledTimes(2));
    expect(apiMock.createOwner).toHaveBeenCalledTimes(1);
    expect(apiMock.attestOwner).toHaveBeenCalledTimes(1);
  });

  it("does not invent an issuer row and explains exactly what an empty catalog proves", async () => {
    apiMock.issuers.mockResolvedValueOnce([]);
    const user = userEvent.setup();
    renderWizard();
    await user.click(screen.getByRole("button", { name: "Skip for now" }));

    await user.click(screen.getByRole("button", { name: /check signing health/i }));

    expect(await screen.findByText(/does not select or verify a certificate authority/i)).toBeInTheDocument();
    expect(apiMock.issuers).not.toHaveBeenCalled();
    expect(screen.queryByText(/internal ca is ready/i)).not.toBeInTheDocument();
  });

  it("fails closed when the separate signer is not healthy", async () => {
    apiMock.platformSystem.mockResolvedValueOnce({
      signer_mode: "external",
      dependencies: [{ name: "signer", ready: false, error: "unreachable" }],
    });
    const user = userEvent.setup();
    renderWizard();
    await user.click(screen.getByRole("button", { name: "Skip for now" }));

    await user.click(screen.getByRole("button", { name: /check signing health/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/signer.*not healthy|could not prove signing/i);
    expect(screen.getByRole("button", { name: /next: enable protocols/i })).toBeDisabled();
  });

  it("lets a blank install defer the optional agent without pretending one registered", async () => {
    const user = userEvent.setup();
    renderWizard();
    await user.click(screen.getByRole("button", { name: "Skip for now" }));

    await user.click(screen.getByRole("button", { name: /check signing health/i }));
    await screen.findByText(/signer health check passed/i);
    await user.click(await screen.findByRole("button", { name: /decide later.*use the setup issuer/i }));
    await user.click(screen.getByRole("button", { name: /next: enable protocols/i }));
    await user.click(await screen.findByRole("button", { name: /activate eval protocol profile/i }));
    await screen.findByText(/eval protocol profile is active/i);
    await user.click(screen.getByRole("button", { name: /next: issue certificate/i }));
    await issueFirstCertificate(user, "first-service");
    await screen.findByRole("button", { name: "Download leaf certificate" });
    await screen.findByRole("button", { name: "Download leaf certificate" });
    await user.click(await screen.findByRole("button", { name: /next: prove integrations/i }));
    await user.click(await screen.findByRole("button", { name: /skip integration proof/i }));
    await user.click(screen.getByRole("button", { name: /next: optional agent/i }));

    await user.click(await screen.findByRole("button", { name: /skip agent for now/i }));
    expect(await screen.findByText(/no agent was enrolled/i)).toBeInTheDocument();
    await passWarnings(user);

    expect(await screen.findByText(/optional step deferred/i)).toBeInTheDocument();
    expect(apiMock.createEnrollmentToken).not.toHaveBeenCalled();
  });

  it("reports a missing public agent endpoint only after the server returns an unusable token response", async () => {
    apiMock.createEnrollmentToken.mockResolvedValueOnce({
      token: "BOOT-TOKEN-NO-ENDPOINT",
      enroll_path: "/enroll/bootstrap",
      agent_server: "",
      agent_server_name: "",
      roles: ["host"],
    });
    const user = userEvent.setup();
    renderWizard();
    await user.click(screen.getByRole("button", { name: "Skip for now" }));

    await user.click(screen.getByRole("button", { name: /check signing health/i }));
    await screen.findByText(/signer health check passed/i);
    await user.click(await screen.findByRole("button", { name: /decide later.*use the setup issuer/i }));
    await user.click(screen.getByRole("button", { name: /next: enable protocols/i }));
    await user.click(await screen.findByRole("button", { name: /activate eval protocol profile/i }));
    await screen.findByText(/eval protocol profile is active/i);
    await user.click(screen.getByRole("button", { name: /next: issue certificate/i }));
    await issueFirstCertificate(user, "agent-endpoint-control");
    await screen.findByRole("button", { name: "Download leaf certificate" });
    await screen.findByRole("button", { name: "Download leaf certificate" });
    await user.click(await screen.findByRole("button", { name: /next: prove integrations/i }));
    await user.click(await screen.findByRole("button", { name: /skip integration proof/i }));
    await user.click(screen.getByRole("button", { name: /next: optional agent/i }));

    expect(await screen.findByText(/mint a one-time enrollment token to reveal the exact server-verified install command/i)).toBeInTheDocument();
    expect(screen.queryByText(/did not publish its agent endpoint/i)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /mint enrollment token/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/did not publish its agent endpoint/i);
    expect(screen.queryByText(/reveal the exact server-verified install command/i)).not.toBeInTheDocument();
  });
});

describe("legacy unbound reload hint", () => {
  beforeEach(() => {
    installWizardWireFixture(apiMock);
  });
  it("does not use an old issued identity ID as exact certificate delivery", async () => {
    localStorage.setItem("trstctl:onboarding-issued-identity", "id-1");
    const user = userEvent.setup();
    apiMock.getIdentity.mockClear().mockResolvedValue({ id: "id-1", name: "payments", status: "issued" });
    renderWizard();
    await user.click(screen.getByRole("button", { name: "Skip for now" }));
    await waitFor(() => expect(localStorage.getItem("trstctl:onboarding-issued-identity")).toBeNull());
    expect(apiMock.getIdentity).not.toHaveBeenCalled();
    expect(screen.queryByText(/payments was issued/)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /next: enable protocols/i })).toBeDisabled();
  });
  it("does not create or issue anything merely because a prior identity hint is stale", async () => {
    localStorage.setItem("trstctl:onboarding-issued-identity", "id-stale");
    apiMock.createOwner.mockClear();
    apiMock.transitionIdentity.mockClear();
    renderWizard();
    await waitFor(() => expect(localStorage.getItem("trstctl:onboarding-issued-identity")).toBeNull());
    expect(apiMock.createOwner).not.toHaveBeenCalled();
    expect(apiMock.transitionIdentity).not.toHaveBeenCalled();
  });
});
