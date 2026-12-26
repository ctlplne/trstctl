import { externalCAUnavailableRuntime } from "./externalCAFixture";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within, fireEvent } from "@testing-library/react";
import { createHash, webcrypto } from "node:crypto";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ApiError } from "@/lib/api";
import type { CapabilityView } from "@/lib/api-types.gen";
import { CapabilityFixtureProvider } from "@/lib/capabilities";
import { CAHierarchy } from "@/pages/CAHierarchy";
import { ToastProvider } from "@/components/ToastProvider";
import { AppQueryProvider } from "@/lib/query";

// Operators paste PEM blocks, ceremony IDs and signatures; typing them one key
// at a time re-renders this page once per character, which on a loaded CI
// runner took a test past its time limit (CI-L30).
async function paste(user: ReturnType<typeof userEvent.setup>, field: HTMLElement, value: string) {
  await user.click(field);
  await user.clear(field);
  await user.paste(value);
}

const session = vi.hoisted(() => ({ tenant_id: "tenant-a", subject: "eval-admin", permissions: ["issuers:read", "issuers:write"] }));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user: session }) }));

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    issuers: vi.fn(),
    profiles: vi.fn(),
    caDiscoveryInventory: vi.fn(),
    externalCAs: vi.fn(),
    issuerCapabilities: vi.fn(),
    previewCACeremony: vi.fn(),
    createCACeremony: vi.fn(),
    caCeremony: vi.fn(),
    caCeremonies: vi.fn(),
    approveCACeremony: vi.fn(),
    cancelCACeremony: vi.fn(),
    importOfflineRootCA: vi.fn(),
    importExistingCA: vi.fn(),
    prepareExistingImportCSR: vi.fn(),
    getExistingImportCSR: vi.fn(),
    createOfflineIntermediateCSR: vi.fn(),
    importOfflineIntermediateCA: vi.fn(),
    previewCAAuthorityRotation: vi.fn(),
    rotateCAAuthority: vi.fn(),
    rekeyCAAuthority: vi.fn(),
    revokeCAAuthority: vi.fn(),
    rekeyOfflineRoot: vi.fn(),
    getOfflineRootRekeyReceipt: vi.fn(),
    managedKeyCustody: vi.fn(),
    listManagedKeys: vi.fn(),
    getManagedKey: vi.fn(),
    getManagedKeyOperation: vi.fn(),
    verifyManagedKeyCustody: vi.fn(),
    previewManagedKeyGeneration: vi.fn(),
    generateManagedKey: vi.fn(),
    rotateManagedKey: vi.fn(),
    revokeManagedKey: vi.fn(),
    zeroizeManagedKey: vi.fn(),
    issueExternalCA: vi.fn(),
    caAuthorities: vi.fn(),
    createRootCA: vi.fn(),
    issueLeafFromCA: vi.fn(),
    evaluateLeafFromCA: vi.fn(),
    signIntermediateCSR: vi.fn(),
    listUpstreamStandingApprovals: vi.fn(),
    grantUpstreamStandingApproval: vi.fn(),
    revokeUpstreamStandingApproval: vi.fn(),
    edgeSegmentPolicies: vi.fn(),
    edgeDelegations: vi.fn(),
    factoryBatches: vi.fn(),
    caRetirementChecklist: vi.fn(),
    connectorTargets: vi.fn(),
    previewCAKeyReprotectionPlan: vi.fn(),
    registerCAKeyReprotectionPlan: vi.fn(),
    caKeyReprotectionPlan: vi.fn(),
    startCAKeyReprotection: vi.fn(),
    getCertificate: vi.fn(),
    releaseCAKeyDependent: vi.fn(),
    retireCAKey: vi.fn(),
    retryCAKeyRetirement: vi.fn(),
  },
}));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: apiMock };
});
vi.mock("@/lib/caHierarchyImportClient", () => ({
  prepareExistingImportCSR: apiMock.prepareExistingImportCSR,
  getExistingImportCSR: apiMock.getExistingImportCSR,
}));

function renderCAHierarchy(initialEntry = "/ca-hierarchy", runtime?: CapabilityView) {
  const page = (
    <MemoryRouter initialEntries={[initialEntry]}>
      <AppQueryProvider>
        <ToastProvider>
          <CAHierarchy />
        </ToastProvider>
      </AppQueryProvider>
    </MemoryRouter>
  );
  return render(runtime ? <CapabilityFixtureProvider view={runtime}>{page}</CapabilityFixtureProvider> : page);
}

// Each case here is a whole multi-step ceremony (generate, review, approve,
// retry). Alone they take 1-4 s; under v8 coverage on a loaded shard runner
// the longest crossed Vitest's 5 s default, so the suite gets a 15 s budget.
// The assertions are unchanged.
describe("CA hierarchy and custody surface", { timeout: 15_000 }, () => {
  it("shows the public-only offline cross-sign import beside signer-backed lifecycle signing", async () => {
    renderCAHierarchy("/ca-hierarchy?tab=lifecycle");
    expect(await screen.findByRole("heading", { name: "Import an offline-root cross-sign" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Cross-sign a CA" })).toBeInTheDocument();
    expect(screen.getByLabelText("Active offline root issuer")).toBeInTheDocument();
  });

  it("offers an offline-root successor ceremony from public cross-certificates", async () => {
    const predecessor = {
      id: "00000000-0000-4000-8000-000000000011",
      tenant_id: "tenant-a",
      common_name: "Disconnected root",
      kind: "root",
      status: "active",
      signer_handle: "",
      certificate_pem: "public predecessor",
      serial: "11",
      max_path_len: 1,
      created_at: "2026-10-18T00:00:00Z",
    };
    const successor = { ...predecessor, id: "00000000-0000-4000-8000-000000000012", common_name: "New disconnected root", replaces_id: predecessor.id };
    const ceremonyID = "00000000-0000-4000-8000-000000000013";
    const purpose = "offline-root-rekey:exact-public-package";
    const fingerprint = createHash("sha256")
      .update(JSON.stringify({ purpose, threshold: 2 }))
      .digest("hex");
    Object.defineProperty(globalThis.crypto, "subtle", { configurable: true, value: webcrypto.subtle });
    apiMock.caAuthorities.mockResolvedValue({ items: [predecessor] });
    apiMock.previewCACeremony.mockResolvedValue({
      ready: true,
      operation: "rekey_offline_root",
      approval_threshold: 2,
      request_fingerprint: fingerprint,
      preview_writes: [],
      preview_external_effects: [],
    });
    apiMock.createCACeremony.mockResolvedValue({ id: ceremonyID, purpose, threshold: 2, approvals: 0, status: "pending" });
    apiMock.caCeremonies.mockReset().mockResolvedValue([]);
    apiMock.caCeremony
      .mockResolvedValueOnce({ id: ceremonyID, purpose, threshold: 2, approvals: 2, status: "pending" })
      .mockResolvedValueOnce({ id: ceremonyID, purpose, threshold: 2, approvals: 2, status: "completed" });
    apiMock.rekeyOfflineRoot.mockResolvedValue({
      ceremony_id: ceremonyID,
      rotation: { predecessor, successor, issue_path: "", active_issue_path: "", overlap_issuers: [] },
      new_signed_by_previous_pem: "public forward certificate",
      previous_signed_by_new_pem: "public reverse certificate",
    });
    const user = userEvent.setup();
    renderCAHierarchy("/ca-hierarchy?tab=imports");
    const region = screen.getByRole("region", { name: "Re-key an offline root" });
    const offlineRekey = within(region);
    await user.selectOptions(await offlineRekey.findByLabelText("Active offline root to replace"), predecessor.id);
    const field = (id: string, label: string) => {
      const element = document.getElementById(id);
      expect(region).toContainElement(element);
      expect(element).toHaveAccessibleName(label);
      return element as HTMLElement;
    };
    const button = (label: string) => {
      const element = offlineRekey.getByText(label).closest("button");
      expect(element).toHaveAccessibleName(label);
      return element as HTMLButtonElement;
    };
    fireEvent.change(field("offline-rekey-name", "Successor common name"), { target: { value: "New disconnected root" } });
    fireEvent.change(field("offline-rekey-dns", "Permitted DNS domains (comma separated)"), { target: { value: "qa.internal" } });
    fireEvent.change(field("offline-rekey-eku", "Extended key usages (comma separated, optional)"), { target: { value: "serverAuth, clientAuth" } });
    const reason = field("offline-rekey-reason", "Succession reason");
    fireEvent.change(reason, { target: { value: "planned replacement" } });
    for (const [id, label, body] of [
      ["offline-rekey-successorPEM", "Self-signed successor certificate PEM", "QUJD"],
      ["offline-rekey-newByPreviousPEM", "Successor signed by predecessor PEM", "REVG"],
      ["offline-rekey-previousByNewPEM", "Predecessor signed by successor PEM", "R0hJ"],
    ])
      fireEvent.change(field(id, label), { target: { value: `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----` } });
    await user.click(button("Review offline root re-key"));
    await waitFor(() =>
      expect(apiMock.previewCACeremony).toHaveBeenCalledWith(
        expect.objectContaining({
          operation: "rekey_offline_root",
          authority_id: predecessor.id,
          threshold: 0,
          reason: "planned replacement",
          spec: expect.objectContaining({
            common_name: "New disconnected root",
            ttl_seconds: 315360000,
            permitted_dns_domains: ["qa.internal"],
            extended_key_usages: ["serverAuth", "clientAuth"],
          }),
          certificate_pem: expect.stringContaining("QUJD"),
          cross_certificate_pem: expect.stringContaining("REVG"),
          reverse_cross_certificate_pem: expect.stringContaining("R0hJ"),
        }),
      ),
    );
    fireEvent.change(reason, { target: { value: "changed after review" } });
    expect(button("Start reviewed succession ceremony")).toBeDisabled();
    fireEvent.change(reason, { target: { value: "planned replacement" } });
    await user.click(button("Start reviewed succession ceremony"));
    await waitFor(() => expect(apiMock.createCACeremony).toHaveBeenCalledWith(apiMock.previewCACeremony.mock.calls.at(-1)?.[0]));
    await user.click(button("Refresh offline-root ceremony"));
    expect(await offlineRekey.findByText(/2\/2 distinct approvals/)).toBeInTheDocument();
    await user.click(button("Activate approved offline successor"));
    await waitFor(() =>
      expect(apiMock.rekeyOfflineRoot).toHaveBeenCalledWith(
        predecessor.id,
        expect.objectContaining({
          ceremony_id: ceremonyID,
          reason: "planned replacement",
          successor_certificate_pem: expect.stringContaining("QUJD"),
          new_signed_by_previous_pem: expect.stringContaining("REVG"),
          previous_signed_by_new_pem: expect.stringContaining("R0hJ"),
        }),
      ),
    );
    expect(await offlineRekey.findByText(/Successor active; predecessor superseded/)).toBeInTheDocument();
  }, 15000);

  it("recovers the exact public offline-root trust paths by ceremony ID after a browser reload", async () => {
    const user = userEvent.setup();
    const ceremonyID = "00000000-0000-4000-8000-000000000033";
    apiMock.caCeremony.mockResolvedValue({ id: ceremonyID, purpose: "offline-root-rekey:completed", threshold: 2, approvals: 2, status: "completed" });
    apiMock.getOfflineRootRekeyReceipt.mockResolvedValue({
      ceremony_id: ceremonyID,
      rotation: { predecessor: { id: "old-root" }, successor: { id: "new-root" } },
      new_signed_by_previous_pem: "public forward chain",
      previous_signed_by_new_pem: "public reverse chain",
    });
    renderCAHierarchy("/ca-hierarchy?tab=imports");
    fireEvent.change(screen.getByLabelText("Succession ceremony ID"), { target: { value: ceremonyID } });
    await user.click(screen.getByRole("button", { name: "Refresh offline-root ceremony" }));
    await waitFor(() => expect(apiMock.getOfflineRootRekeyReceipt).toHaveBeenCalledWith(ceremonyID));
    expect(screen.getByText(/Successor active on server; public receipt recovered/)).toBeInTheDocument();
    expect(screen.getByText(/This browser has not compared the original package/)).toBeInTheDocument();
    expect(screen.queryByText(/No public package reviewed in this browser/)).not.toBeInTheDocument();
    expect(screen.queryByText(/reviewed package does not match this ceremony/)).not.toBeInTheDocument();
    expect(screen.getByText(/old-root → new-root/)).toBeInTheDocument();
    expect(screen.getByLabelText("Recovered successor signed by predecessor PEM")).toHaveValue("public forward chain");
    expect(screen.getByLabelText("Recovered predecessor signed by successor PEM")).toHaveValue("public reverse chain");
  });

  beforeEach(() => {
    session.subject = "eval-admin";
    session.permissions = ["issuers:read", "issuers:write"];
    localStorage.clear();
    vi.restoreAllMocks();
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.listManagedKeys.mockResolvedValue({ items: [], next_cursor: "" });
    apiMock.caAuthorities.mockResolvedValue({ items: [] });
    apiMock.connectorTargets.mockResolvedValue({ items: [] });
    apiMock.edgeSegmentPolicies.mockResolvedValue({ items: [], guidance: "" });
    apiMock.edgeDelegations.mockResolvedValue({ items: [], guidance: "" });
    apiMock.factoryBatches.mockResolvedValue({ items: [] });
    apiMock.caRetirementChecklist.mockResolvedValue({
      key_id: "iss-root",
      blocked: true,
      accounted: 1,
      total: 2,
      outstanding: [{ kind: "credential", ref: "leaf-2", detail: "re-issue under the successor" }],
      guidance: "The isolated signer owns the final decision.",
    });
    apiMock.getCertificate.mockResolvedValue({
      id: "leaf-2",
      tenant_id: "tenant-a",
      status: "active",
      subject: "CN=leaf-2",
      fingerprint: "a".repeat(64),
      not_after: "2026-10-01T00:00:00Z",
      key_origin: "requester",
    });
    apiMock.retireCAKey.mockResolvedValue({
      key_id: "iss-root",
      command_event_id: "vdec-command-1",
      status: "pending",
      ledger_position: 41,
      final_epoch: 7,
    });
    apiMock.issuers.mockReset().mockResolvedValue([
      {
        id: "iss-root",
        name: "Root CA",
        kind: "x509_ca",
        internal: true,
        chain: ["Root CA"],
        public_key: "-----BEGIN PUBLIC KEY-----ROOT-----END PUBLIC KEY-----",
      },
      {
        id: "iss-ssh",
        name: "SSH CA",
        kind: "ssh_ca",
        internal: false,
        chain: ["Root CA", "SSH CA"],
        public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA",
      },
    ]);
    apiMock.profiles.mockReset().mockResolvedValue([]);
    apiMock.externalCAs.mockReset().mockResolvedValue([]);
    apiMock.issuerCapabilities.mockReset().mockResolvedValue({
      issuers: [
        {
          issuer: "letsencrypt",
          discover: false,
          issue: true,
          renew: true,
          revoke: true,
          key_handling: "requester_csr",
          validation: "acme_challenge",
          unattended_dv: true,
        },
        {
          issuer: "digicert",
          discover: false,
          issue: true,
          renew: true,
          revoke: false,
          key_handling: "requester_csr",
          validation: "organizational",
          unattended_dv: false,
          revoke_note: "Revoke from the DigiCert console.",
          unattended_dv_note: "Complete DCV in the DigiCert console.",
        },
      ],
      revoke_capable_count: 1,
      unattended_dv_capable_count: 1,
      guidance: "",
    });
    apiMock.caDiscoveryInventory.mockReset().mockResolvedValue({
      items: [
        {
          id: "external-ca/digicert-prod",
          source_id: "digicert-prod",
          source: "external_ca_registry",
          scope: "public",
          type: "digicert",
          name: "digicert-prod",
          status: "available",
          managed: false,
          inventory_path: "/api/v1/external-cas",
          issuance_path: "/api/v1/external-cas/digicert-prod/issue",
          discovery_methods: ["configured-upstream-ca", "direct-provider-api"],
        },
        {
          id: "external-ca/corp-adcs",
          source_id: "corp-adcs",
          source: "external_ca_registry",
          scope: "private",
          type: "adcs",
          name: "corp-adcs",
          status: "available",
          managed: false,
          inventory_path: "/api/v1/external-cas",
          issuance_path: "/api/v1/external-cas/corp-adcs/issue",
          discovery_methods: ["configured-upstream-ca", "direct-provider-api"],
        },
        {
          id: "ca-authority/ca-existing-imported",
          source_id: "ca-existing-imported",
          source: "ca_hierarchy",
          scope: "private",
          type: "intermediate",
          name: "Imported Existing CA",
          status: "active",
          managed: true,
          serial: "03",
          inventory_path: "/api/v1/ca/authorities",
          issuance_path: "/api/v1/ca/authorities/ca-existing-imported/issue",
          import_path: "/api/v1/ca/authorities/imported",
          discovery_methods: ["public-chain-inspection", "ca-hierarchy-projection", "signer-backed-authority"],
        },
        {
          id: "ca-authority/ca-existing-successor",
          source_id: "ca-existing-successor",
          source: "ca_hierarchy",
          scope: "private",
          type: "intermediate",
          name: "Imported Existing CA v2",
          status: "active",
          managed: true,
          serial: "04",
          inventory_path: "/api/v1/ca/authorities",
          issuance_path: "/api/v1/ca/authorities/ca-existing-successor/issue",
          import_path: "/api/v1/ca/authorities/imported",
          discovery_methods: ["public-chain-inspection", "ca-hierarchy-projection", "signer-backed-authority"],
        },
      ],
      summary: {
        public_count: 1,
        private_count: 3,
        external_registry_count: 2,
        authority_count: 2,
      },
    });
    apiMock.previewCACeremony.mockImplementation(async (input: { operation: string; threshold: number; spec: Record<string, unknown>; reason?: string }) => ({
      capability: "F48",
      operation: input.operation,
      ready: true,
      request_fingerprint: `review-${input.operation}`,
      // Like the server: zero asks for its floor, two in this fixture.
      approval_threshold: input.threshold || 2,
      required_permission: "issuers:write",
      normalized_spec: input.spec,
      changes:
        input.operation === "rekey_ca" ? [`Re-key reason: ${input.reason}`] : ["Prepare the reviewed CA trust change without creating a ceremony or key."],
      risks: ["A completed ceremony can authorize a later trust or signing-authority change."],
      verification_steps: ["Verify distinct approvals and the immutable ceremony event before execution."],
      sensitive_inputs: input.operation === "import_existing_ca" ? ["certificate_pem", "signer_handle"] : [],
      preview_writes: [],
      preview_external_effects: [],
    }));
    apiMock.previewCAAuthorityRotation.mockImplementation(async (predecessorID: string, input: { successor_id: string; reason?: string }) => ({
      capability: "F48",
      operation: "rotate_ca",
      ready: true,
      request_fingerprint: "rotation-review-fingerprint",
      required_permission: "issuers:write",
      reason: input.reason ?? "",
      predecessor: { id: predecessorID, common_name: "Imported Existing CA", kind: "intermediate", status: "active" },
      successor: { id: input.successor_id, common_name: "Imported Existing CA v2", kind: "intermediate", status: "active" },
      changes: ["Route the stable issue URL to the reviewed successor CA."],
      risks: ["Clients must trust the successor chain."],
      verification_steps: ["Issue a test certificate through the stable URL."],
      preview_writes: [],
      preview_external_effects: [],
    }));
    apiMock.createCACeremony.mockImplementation(async (input: { operation: string }) => {
      const base = {
        tenant_id: "tenant-1",
        threshold: 2,
        status: "pending",
        approvals: 1,
        opener: "ra@example.test",
        created_at: "2026-06-26T14:00:00Z",
      };
      if (input.operation === "import_offline_root") {
        return { ...base, id: "ceremony-offline-root", purpose: "offline-root:root-cert-sha" };
      }
      if (input.operation === "create_offline_intermediate") {
        return { ...base, id: "ceremony-offline-intermediate", purpose: "offline-intermediate:ca-offline-root" };
      }
      if (input.operation === "import_existing_ca") {
        return { ...base, id: "ceremony-existing-ca", purpose: "import-existing-ca:customer-existing-ca" };
      }
      if (input.operation === "rekey_ca") {
        return { ...base, id: "ceremony-rekey-ca", purpose: "ca-rekey-v2:reviewed-plan-hash" };
      }
      if (input.operation === "revoke_ca") {
        return { ...base, id: "ceremony-revoke-ca", purpose: "revoke-ca:reviewed-binding" };
      }
      if (input.operation === "import_ca_key") {
        return { ...base, id: "ceremony-key-import", purpose: "import-ca-key:reviewed-chain" };
      }
      return { ...base, id: "ceremony-root-1", purpose: "create_root:Trust Root CA" };
    });
    apiMock.approveCACeremony.mockResolvedValue({
      id: "ceremony-root-1",
      tenant_id: "tenant-1",
      purpose: "create_root:Trust Root CA",
      threshold: 2,
      status: "approved",
      approvals: 2,
      opener: "ra@example.test",
      created_at: "2026-06-26T14:00:00Z",
    });
    apiMock.generateManagedKey.mockResolvedValue({ key_id: "kms/root-1", algorithm: "ECDSA-P256", version: 1, state: "active", public_der: "BASE64PUBLICDER" });
    apiMock.verifyManagedKeyCustody.mockResolvedValue({
      key_id: "kms/root-1",
      algorithm: "ECDSA-P256",
      version: 1,
      state: "active",
      public_der: "BASE64PUBLICDER",
      custody_status: "verified",
      custody_checked_at: "2026-10-07T20:00:00Z",
    });
    apiMock.managedKeyCustody.mockResolvedValue({
      enabled: true,
      lifecycle_attached: true,
      ready: true,
      configured_provider: "gcp-kms",
      configuration_mode: "startup_static",
      secret_delivery: "file_reference_only",
      restart_required: false,
      security_boundary: "Private keys stay in the selected provider. Provider credentials are file references read only by the isolated signer.",
      blockers: [],
      providers: [
        {
          id: "aws",
          label: "AWS KMS",
          custody: "AWS keeps the private key.",
          requirements: [
            {
              key: "region",
              label: "AWS region",
              kind: "value",
              required: true,
              environment_variable: "TRSTCTL_MANAGED_KEYS_AWS_REGION",
              description: "Region containing the key.",
            },
          ],
        },
        {
          id: "azure-key-vault",
          label: "Azure Key Vault / Managed HSM",
          custody: "Azure keeps the private key.",
          requirements: [
            {
              key: "vault_url",
              label: "Vault URL",
              kind: "value",
              required: true,
              environment_variable: "TRSTCTL_MANAGED_KEYS_AZURE_VAULT_URL",
              description: "Approved vault URL.",
            },
          ],
        },
        {
          id: "gcp-kms",
          label: "Google Cloud KMS",
          custody: "Google keeps the private key.",
          requirements: [
            {
              key: "parent",
              label: "Key ring resource",
              kind: "value",
              required: true,
              environment_variable: "TRSTCTL_MANAGED_KEYS_GCP_PARENT",
              description: "Full key ring parent.",
            },
          ],
        },
        {
          id: "pkcs11",
          label: "PKCS#11 HSM",
          custody: "The HSM keeps the private key.",
          requirements: [
            {
              key: "module_path",
              label: "PKCS#11 module",
              kind: "value",
              required: true,
              environment_variable: "TRSTCTL_MANAGED_KEYS_PKCS11_MODULE_PATH",
              description: "Signer-only module path.",
            },
          ],
        },
        {
          id: "tpm2",
          label: "TPM 2.0",
          custody: "The TPM keeps the private key.",
          requirements: [
            {
              key: "path",
              label: "TPM device or socket",
              kind: "value",
              required: true,
              environment_variable: "TRSTCTL_MANAGED_KEYS_TPM2_PATH",
              description: "TPM resource path.",
            },
          ],
        },
        {
          id: "yubihsm2",
          label: "YubiHSM 2",
          custody: "YubiHSM keeps the private key.",
          requirements: [
            {
              key: "user_pin_file",
              label: "Authentication file",
              kind: "secret_file",
              required: true,
              environment_variable: "TRSTCTL_MANAGED_KEYS_YUBIHSM2_USER_PIN_FILE",
              description: "Signer-only mode-0600 file.",
            },
          ],
        },
      ],
    });
    apiMock.previewManagedKeyGeneration.mockResolvedValue({
      ready: true,
      effect_free: true,
      provider: "gcp-kms",
      provider_label: "Google Cloud KMS",
      algorithm: "ECDSA-P256",
      configuration_mode: "startup_static",
      restart_required: false,
      extractable: false,
      private_key_location: "Google Cloud KMS",
      required_permission: "keys:write",
      approval_required: false,
      requirements: [
        {
          key: "parent",
          label: "Key ring resource",
          kind: "value",
          required: true,
          environment_variable: "TRSTCTL_MANAGED_KEYS_GCP_PARENT",
          description: "Full key ring parent.",
        },
      ],
      preview_writes: [],
      preview_external_effects: [],
      execution_writes: ["One tenant-scoped byok.key.generated event and its managed-key projection."],
      execution_external_effects: ["One durable managedkey.command outbox intent to the isolated signer and selected custody provider."],
      proof: ["Provider key handle", "public-key fingerprint", "non-extractable state", "immutable audit event"],
      blockers: [],
    });
    apiMock.rotateManagedKey.mockResolvedValue({ key_id: "kms/root-1", algorithm: "ECDSA-P256", version: 2, state: "active", public_der: "ROTATEDDER" });
    apiMock.revokeManagedKey.mockResolvedValue({ key_id: "kms/root-1", algorithm: "ECDSA-P256", version: 2, state: "revoked", public_der: "ROTATEDDER" });
    apiMock.zeroizeManagedKey.mockResolvedValue({ key_id: "kms/root-1", algorithm: "ECDSA-P256", version: 2, state: "deletion_pending" });
    apiMock.issueExternalCA.mockResolvedValue({
      certificate_pem: "-----BEGIN CERTIFICATE-----\nISSUED\n-----END CERTIFICATE-----",
      issuer: "digicert-prod",
      not_after: "2026-07-03T14:00:00Z",
      serial: "ext-ca-serial-001",
    });
    apiMock.importOfflineRootCA.mockResolvedValue({
      id: "ca-offline-root",
      tenant_id: "tenant-1",
      kind: "root",
      common_name: "Offline Root CA",
      signer_handle: "",
      certificate_pem: "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----",
      serial: "01",
      max_path_len: 1,
      status: "active",
      created_at: "2026-06-26T14:00:00Z",
    });
    apiMock.createOfflineIntermediateCSR.mockResolvedValue({
      parent_id: "ca-offline-root",
      ceremony_id: "ceremony-offline-intermediate",
      signer_handle: "ca/offline-intermediate/ceremony-offline-intermediate",
      csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\nCSR\n-----END CERTIFICATE REQUEST-----",
    });
    apiMock.importOfflineIntermediateCA.mockResolvedValue({
      id: "ca-offline-intermediate",
      tenant_id: "tenant-1",
      parent_id: "ca-offline-root",
      kind: "intermediate",
      common_name: "Offline Issuing Intermediate",
      signer_handle: "ca/offline-intermediate/ceremony-offline-intermediate",
      certificate_pem: "-----BEGIN CERTIFICATE-----\nINTERMEDIATE\n-----END CERTIFICATE-----",
      serial: "02",
      max_path_len: 0,
      status: "active",
      created_at: "2026-06-26T14:00:00Z",
    });
    apiMock.importExistingCA.mockResolvedValue({
      id: "ca-existing-imported",
      tenant_id: "tenant-1",
      parent_id: "ca-registered-root",
      kind: "intermediate",
      common_name: "Imported Existing CA",
      signer_handle: "customer-existing-ca",
      certificate_pem: "-----BEGIN CERTIFICATE-----\nINTERMEDIATE\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----",
      serial: "03",
      max_path_len: 0,
      status: "active",
      created_at: "2026-06-26T14:00:00Z",
    });
    apiMock.prepareExistingImportCSR.mockResolvedValue({
      ceremony_id: "ceremony-existing-ca",
      issuer_sha256: "reviewed-issuer-digest",
      csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\nPUBLIC CSR\n-----END CERTIFICATE REQUEST-----",
      signer_handle: "ca-hierarchy-ceremony-existing-ca",
    });
    apiMock.getExistingImportCSR.mockResolvedValue({
      ceremony_id: "ceremony-existing-ca",
      issuer_sha256: "reviewed-issuer-digest",
      csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\nPUBLIC CSR\n-----END CERTIFICATE REQUEST-----",
      signer_handle: "ca-hierarchy-ceremony-existing-ca",
    });
    apiMock.rotateCAAuthority.mockResolvedValue({
      predecessor: {
        id: "ca-existing-imported",
        tenant_id: "tenant-1",
        kind: "intermediate",
        common_name: "Imported Existing CA",
        signer_handle: "customer-existing-ca",
        certificate_pem: "-----BEGIN CERTIFICATE-----\nINTERMEDIATE\n-----END CERTIFICATE-----",
        serial: "03",
        max_path_len: 0,
        status: "superseded",
        created_at: "2026-06-26T14:00:00Z",
      },
      successor: {
        id: "ca-existing-successor",
        tenant_id: "tenant-1",
        kind: "intermediate",
        common_name: "Imported Existing CA v2",
        signer_handle: "customer-existing-ca-v2",
        certificate_pem: "-----BEGIN CERTIFICATE-----\nINTERMEDIATE2\n-----END CERTIFICATE-----",
        serial: "04",
        max_path_len: 0,
        status: "active",
        replaces_id: "ca-existing-imported",
        created_at: "2026-06-26T14:00:00Z",
      },
      issue_path: "/api/v1/ca/authorities/ca-existing-imported/issue",
      active_issue_path: "/api/v1/ca/authorities/ca-existing-successor/issue",
      overlap_issuers: [
        { authority_id: "ca-existing-imported", role: "predecessor", status: "superseded", issue_path: "/api/v1/ca/authorities/ca-existing-imported/issue" },
        { authority_id: "ca-existing-successor", role: "successor", status: "active", issue_path: "/api/v1/ca/authorities/ca-existing-successor/issue" },
      ],
    });
    apiMock.rekeyCAAuthority.mockResolvedValue({
      predecessor: {
        id: "ca-existing-imported",
        tenant_id: "tenant-1",
        kind: "intermediate",
        common_name: "Imported Existing CA",
        signer_handle: "customer-existing-ca",
        certificate_pem: "-----BEGIN CERTIFICATE-----\nINTERMEDIATE\n-----END CERTIFICATE-----",
        serial: "03",
        max_path_len: 0,
        status: "superseded",
        created_at: "2026-06-26T14:00:00Z",
      },
      successor: {
        id: "ca-existing-rekeyed",
        tenant_id: "tenant-1",
        kind: "intermediate",
        common_name: "Imported Existing CA",
        signer_handle: "ca-hierarchy-ceremony-rekey-ca",
        certificate_pem: "-----BEGIN CERTIFICATE-----\nREKEYED\n-----END CERTIFICATE-----",
        serial: "05",
        max_path_len: 0,
        status: "active",
        replaces_id: "ca-existing-imported",
        created_at: "2026-06-26T14:05:00Z",
      },
      issue_path: "/api/v1/ca/authorities/ca-existing-imported/issue",
      active_issue_path: "/api/v1/ca/authorities/ca-existing-rekeyed/issue",
      overlap_issuers: [
        { authority_id: "ca-existing-imported", role: "predecessor", status: "superseded", issue_path: "/api/v1/ca/authorities/ca-existing-imported/issue" },
        { authority_id: "ca-existing-rekeyed", role: "successor", status: "active", issue_path: "/api/v1/ca/authorities/ca-existing-rekeyed/issue" },
      ],
    });
  });

  it("opens on an overview-first workspace and deep-links every rare workflow", async () => {
    const user = userEvent.setup();
    renderCAHierarchy();

    expect(await screen.findByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
    const overview = screen.getByRole("region", { name: "CA authority overview" });
    expect(within(overview).getByRole("heading", { name: "Managed authorities" })).toBeInTheDocument();
    expect(within(overview).getByText("Lineage")).toBeInTheDocument();
    expect(within(overview).getByText("Key custody")).toBeInTheDocument();
    expect(within(overview).getByText("Pending actions")).toBeInTheDocument();
    expect(within(overview).queryAllByRole("article")).toHaveLength(0);
    expect(document.getElementById("ca-panel-overview")).not.toHaveClass("hidden");
    expect(document.getElementById("ca-panel-imports")).toHaveClass("hidden");

    await user.click(screen.getByRole("tab", { name: "Imports" }));
    expect(screen.getByRole("tab", { name: "Imports" })).toHaveAttribute("aria-selected", "true");
    expect(document.getElementById("ca-panel-overview")).toHaveClass("hidden");
    expect(document.getElementById("ca-panel-imports")).not.toHaveClass("hidden");

    renderCAHierarchy("/ca-hierarchy?tab=custody");
    expect(screen.getAllByRole("tab", { name: "Key custody" })[1]).toHaveAttribute("aria-selected", "true");
  });

  it("warns when active CAs issue without revocation links, and only then", async () => {
    const root = {
      id: "ca-no-links",
      tenant_id: "tenant-1",
      common_name: "Linkless Root CA",
      kind: "root",
      status: "active",
      certificate_pem: "public certificate",
      signer_handle: "ca/root/linkless",
      serial: "7",
      max_path_len: 1,
      created_at: "2026-10-06T17:00:00Z",
      leaf_revocation_links: false,
    };
    apiMock.caAuthorities.mockResolvedValue({ items: [root] });
    const first = renderCAHierarchy();
    expect(await screen.findByText(/ca.hierarchy_revocation_base_url is not set/)).toBeInTheDocument();
    first.unmount();

    apiMock.caAuthorities.mockResolvedValue({ items: [{ ...root, leaf_revocation_links: true }] });
    renderCAHierarchy();
    await waitFor(() => expect(apiMock.caAuthorities).toHaveBeenCalled());
    await screen.findAllByText("Linkless Root CA");
    expect(screen.queryByText(/ca.hierarchy_revocation_base_url is not set/)).not.toBeInTheDocument();
  });

  it("shows a newly created root in the served inventory without an Overview detour", async () => {
    const user = userEvent.setup();
    const root = {
      id: "ca-created-root",
      tenant_id: "tenant-1",
      common_name: "Trust Root CA",
      kind: "root",
      status: "active",
      certificate_pem: "public certificate",
      signer_handle: "ca/root/created",
      serial: "42",
      max_path_len: 1,
      created_at: "2026-10-06T17:00:00Z",
    };
    apiMock.caAuthorities.mockResolvedValueOnce({ items: [] }).mockResolvedValue({ items: [root] });
    apiMock.createRootCA.mockResolvedValue(root);
    renderCAHierarchy("/ca-hierarchy?tab=authorities");

    await user.click(await screen.findByRole("button", { name: "Create root CA" }));
    const dialog = await screen.findByRole("dialog", { name: "Create root CA" });
    await paste(user, within(dialog).getByLabelText(/Ceremony ID/), "ceremony-reviewed-root");
    await user.click(within(dialog).getByRole("button", { name: "Create root CA" }));

    await waitFor(() =>
      expect(apiMock.createRootCA).toHaveBeenCalledWith({
        ceremony_id: "ceremony-reviewed-root",
        spec: { common_name: "Trust Root CA", max_path_len: 1, signature_algorithm: "ECDSA-P256", ttl_seconds: 315_360_000 },
      }),
    );
    await waitFor(() => expect(apiMock.caAuthorities).toHaveBeenCalledTimes(2));
    // The tab follows the URL's search params, and the router applies that
    // navigation as a transition after the create handler returns.
    await waitFor(() => expect(screen.getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true"));
    expect(document.getElementById("ca-panel-overview")).not.toHaveClass("hidden");
    expect(await screen.findByRole("table", { name: "Served CA authorities" })).toHaveTextContent("Trust Root CA");
  });

  it("starts the root ceremony from the dialog and fills in its ID", async () => {
    const user = userEvent.setup();
    apiMock.caAuthorities.mockResolvedValue({ items: [] });
    apiMock.previewCACeremony.mockResolvedValue({
      ready: true,
      operation: "create_root",
      approval_threshold: 0,
      request_fingerprint: "f".repeat(64),
      required_permission: "issuers:write",
      normalized_spec: { common_name: "Trust Root CA" },
      changes: [],
      risks: [],
      verification_steps: [],
      sensitive_inputs: [],
      preview_writes: [],
      preview_external_effects: [],
    });
    apiMock.createCACeremony.mockResolvedValue({ id: "ceremony-from-dialog", threshold: 0, approvals: 0, status: "pending" });
    renderCAHierarchy("/ca-hierarchy?tab=authorities");

    await user.click(await screen.findByRole("button", { name: "Create root CA" }));
    const dialog = await screen.findByRole("dialog", { name: "Create root CA" });
    await user.click(within(dialog).getByRole("button", { name: "Start one now" }));
    await waitFor(() => expect(apiMock.previewCACeremony).toHaveBeenCalledWith(expect.objectContaining({ operation: "create_root" })));
    await user.click(await screen.findByRole("button", { name: "Start reviewed ceremony" }));
    await waitFor(() => expect(apiMock.createCACeremony).toHaveBeenCalledWith(expect.objectContaining({ operation: "create_root" })));

    await user.click(await screen.findByRole("button", { name: "Create root CA" }));
    const reopened = await screen.findByRole("dialog", { name: "Create root CA" });
    expect(within(reopened).getByLabelText(/Ceremony ID/)).toHaveValue("ceremony-from-dialog");
  });

  it("starts the intermediate ceremony from the dialog for the chosen parent and fills in its ID", async () => {
    const user = userEvent.setup();
    const parent = {
      id: "2fd8a523-62a4-4bc3-9a82-c5633827493e",
      tenant_id: "tenant-1",
      common_name: "Trust Root CA",
      kind: "root",
      status: "active",
      certificate_pem: "public certificate",
      signer_handle: "ca/root/parent",
      serial: "42",
      max_path_len: 1,
      created_at: "2026-10-06T17:00:00Z",
    };
    apiMock.caAuthorities.mockResolvedValue({ items: [parent] });
    apiMock.previewCACeremony.mockResolvedValue({
      ready: true,
      operation: "create_intermediate",
      approval_threshold: 0,
      request_fingerprint: "e".repeat(64),
      required_permission: "issuers:write",
      normalized_spec: { common_name: "Trust Issuing CA" },
      changes: [],
      risks: [],
      verification_steps: [],
      sensitive_inputs: [],
      preview_writes: [],
      preview_external_effects: [],
    });
    apiMock.createCACeremony.mockResolvedValue({ id: "ceremony-intermediate", threshold: 0, approvals: 0, status: "pending" });
    renderCAHierarchy("/ca-hierarchy?tab=authorities");
    const table = document.querySelector('[aria-label="Served CA authorities"]');
    await within(table as HTMLElement).findByText("Trust Root CA");

    await user.click(screen.getByRole("button", { name: "Create intermediate CA" }));
    const dialog = await screen.findByRole("dialog", { name: "Create intermediate CA" });
    await user.click(within(dialog).getByRole("button", { name: "Start one now" }));
    expect(await within(dialog).findByText("Choose the parent authority first. The ceremony is made for that parent.")).toBeInTheDocument();
    await user.selectOptions(within(dialog).getByLabelText("Parent authority"), parent.id);
    await user.click(within(dialog).getByRole("button", { name: "Start one now" }));
    await waitFor(() =>
      expect(apiMock.previewCACeremony).toHaveBeenCalledWith(expect.objectContaining({ operation: "create_intermediate", parent_id: parent.id })),
    );
    await user.click(await screen.findByRole("button", { name: "Start reviewed ceremony" }));
    await waitFor(() =>
      expect(apiMock.createCACeremony).toHaveBeenCalledWith(expect.objectContaining({ operation: "create_intermediate", parent_id: parent.id })),
    );

    await user.click(await screen.findByRole("button", { name: "Create intermediate CA" }));
    const reopened = await screen.findByRole("dialog", { name: "Create intermediate CA" });
    await user.selectOptions(within(reopened).getByLabelText("Parent authority"), parent.id);
    expect(within(reopened).getByLabelText(/Ceremony ID/)).toHaveValue("ceremony-intermediate");
  });

  it("requires an explicit active parent choice for intermediate creation", async () => {
    const user = userEvent.setup();
    const parent = {
      id: "2fd8a523-62a4-4bc3-9a82-c5633827493e",
      tenant_id: "tenant-1",
      common_name: "Trust Root CA",
      kind: "root",
      status: "active",
      certificate_pem: "public certificate",
      signer_handle: "ca/root/parent",
      serial: "42",
      max_path_len: 1,
      created_at: "2026-10-06T17:00:00Z",
    };
    apiMock.caAuthorities.mockResolvedValue({ items: [parent] });
    renderCAHierarchy("/ca-hierarchy?tab=authorities");
    const table = document.querySelector('[aria-label="Served CA authorities"]');
    expect(table).not.toBeNull();
    await within(table as HTMLElement).findByText("Trust Root CA");

    await user.click(screen.getByRole("button", { name: "Create intermediate CA" }));
    const dialog = await screen.findByRole("dialog", { name: "Create intermediate CA" });
    const select = within(dialog).getByLabelText("Parent authority");
    expect(select).toHaveValue("");
    expect(within(dialog).getByRole("button", { name: "Create intermediate CA" })).toBeDisabled();
    await user.selectOptions(select, parent.id);
    expect(select).toHaveValue(parent.id);
  });

  it("sends the required lifetime when issuing directly from a served CA", async () => {
    const user = userEvent.setup();
    apiMock.caAuthorities.mockResolvedValue({
      items: [
        {
          id: "ca-issuer-1",
          tenant_id: "tenant-1",
          common_name: "QA Issuing CA",
          kind: "intermediate",
          status: "active",
          certificate_pem: "public certificate",
          signer_handle: "ca/issuer-1",
          serial: "42",
          max_path_len: 0,
          created_at: "2026-10-06T17:00:00Z",
        },
      ],
    });
    apiMock.issueLeafFromCA.mockResolvedValue({
      certificate_pem: "-----BEGIN CERTIFICATE-----\nISSUED\n-----END CERTIFICATE-----",
      serial: "leaf-1",
      not_after: "2026-11-05T17:00:00Z",
    });
    renderCAHierarchy("/ca-hierarchy?tab=authorities");

    await within(await screen.findByRole("table", { name: "Served CA authorities" })).findByText("QA Issuing CA");
    await user.click(screen.getByRole("button", { name: "Details" }));
    await user.click(within(await screen.findByRole("dialog", { name: "QA Issuing CA" })).getByRole("button", { name: /Issue leaf/ }));
    const dialog = await screen.findByRole("dialog", { name: /Issue leaf from QA Issuing CA/ });
    expect(within(dialog).getByLabelText("TTL seconds")).toHaveValue(2592000);
    await paste(user, within(dialog).getByLabelText("CSR PEM"), "-----BEGIN CERTIFICATE REQUEST-----\nMIIBtest\n-----END CERTIFICATE REQUEST-----");
    await user.click(within(dialog).getByRole("button", { name: "Issue leaf certificate" }));

    await waitFor(() =>
      expect(apiMock.issueLeafFromCA).toHaveBeenCalledWith("ca-issuer-1", {
        csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\nMIIBtest\n-----END CERTIFICATE REQUEST-----",
        ttl_seconds: 2592000,
      }),
    );
    expect(await within(dialog).findByText("leaf-1")).toBeInTheDocument();
  });

  it("asks the CA whether it would issue, and shows the refusal with its rule, without making a certificate", async () => {
    const user = userEvent.setup();
    apiMock.caAuthorities.mockResolvedValue({
      items: [
        {
          id: "ca-issuer-1",
          tenant_id: "tenant-1",
          common_name: "QA Issuing CA",
          kind: "intermediate",
          status: "active",
          certificate_pem: "public certificate",
          signer_handle: "ca/issuer-1",
          serial: "42",
          max_path_len: 0,
          created_at: "2026-10-06T17:00:00Z",
        },
      ],
    });
    apiMock.profiles.mockResolvedValue([{ id: "p1", name: "web-server", version: 1 }]);
    apiMock.evaluateLeafFromCA
      .mockResolvedValueOnce({ allowed: true, ca_id: "ca-issuer-1", effective_ttl_seconds: 864000 })
      .mockResolvedValueOnce({ allowed: false, ca_id: "ca-issuer-1", reason: "the name is outside the permitted domains" });
    renderCAHierarchy("/ca-hierarchy?tab=authorities");

    await within(await screen.findByRole("table", { name: "Served CA authorities" })).findByText("QA Issuing CA");
    await user.click(screen.getByRole("button", { name: "Details" }));
    await user.click(within(await screen.findByRole("dialog", { name: "QA Issuing CA" })).getByRole("button", { name: /Issue leaf/ }));
    const dialog = await screen.findByRole("dialog", { name: /Issue leaf from QA Issuing CA/ });
    const csr = "-----BEGIN CERTIFICATE REQUEST-----\nMIIBtest\n-----END CERTIFICATE REQUEST-----";
    await paste(user, within(dialog).getByLabelText("CSR PEM"), csr);
    await user.selectOptions(await within(dialog).findByLabelText("Profile"), "web-server");
    await user.click(within(dialog).getByRole("button", { name: "Check without issuing" }));

    const verdict = await within(dialog).findByTestId("leaf-verdict");
    expect(apiMock.evaluateLeafFromCA).toHaveBeenCalledWith("ca-issuer-1", { csr_pem: csr, ttl_seconds: 2592000, profile_name: "web-server" });
    expect(verdict).toHaveTextContent("QA Issuing CA would issue this certificate.");
    expect(verdict).toHaveTextContent("10 days");
    expect(verdict).toHaveTextContent("web-server");
    expect(verdict).toHaveTextContent("No certificate was made and nothing was recorded.");
    expect(apiMock.issueLeafFromCA).not.toHaveBeenCalled();

    await user.click(within(dialog).getByRole("button", { name: "Check without issuing" }));
    await waitFor(() => expect(within(dialog).getByTestId("leaf-verdict")).toHaveTextContent("QA Issuing CA would refuse this request."));
    expect(within(dialog).getByTestId("leaf-verdict")).toHaveTextContent("the name is outside the permitted domains");
    await user.clear(within(dialog).getByLabelText("TTL seconds"));
    await user.type(within(dialog).getByLabelText("TTL seconds"), "60");
    expect(within(dialog).getByTestId("leaf-verdict")).toHaveTextContent("You changed the request after this check");
  });

  it("shows the re-key ceremony the CA calendar drafted and that nothing changes until a person executes it", async () => {
    const user = userEvent.setup();
    apiMock.caAuthorities.mockResolvedValue({
      items: [
        {
          id: "ca-rollover-1",
          tenant_id: "tenant-1",
          common_name: "Rollover Root CA",
          kind: "root",
          status: "active",
          certificate_pem: "public certificate",
          signer_handle: "ca/rollover-1",
          serial: "7",
          max_path_len: 1,
          created_at: "2026-04-01T00:00:00Z",
          rollover_draft: {
            band_months: 6,
            not_after: "2027-05-16T00:00:00Z",
            ceremony_id: "ceremony-rollover-1",
            ceremony_status: "pending",
            approvals: 0,
            threshold: 1,
            reason: "Scheduled rollover: Rollover Root CA entered the 6-month band of the CA calendar and expires 2027-05-16.",
            ttl_seconds: 17280000,
            drafted_at: "2026-10-28T09:00:00Z",
          },
        },
      ],
    });
    renderCAHierarchy("/ca-hierarchy?tab=authorities");

    await within(await screen.findByRole("table", { name: "Served CA authorities" })).findByText("Rollover Root CA");
    await user.click(screen.getByRole("button", { name: "Details" }));
    const detail = await screen.findByRole("dialog", { name: "Rollover Root CA" });
    const draft = within(detail).getByRole("region", { name: "Scheduled rollover" });
    expect(within(draft).getByText(/re-key ceremony ceremony-rollover-1 is pending \(0 of 1 approvals\)/)).toBeInTheDocument();
    expect(within(draft).getByText(/Nothing changes until custodians approve and a person executes the re-key/)).toBeInTheDocument();
    expect(within(draft).getByText(/Lifetime 200 days/)).toBeInTheDocument();
  });

  it("reviews and opens the exact external intermediate CSR ceremony before signing", async () => {
    const user = userEvent.setup();
    const authority = {
      id: "root-csr-1",
      tenant_id: "tenant-1",
      common_name: "QA CSR Root",
      kind: "root",
      status: "active",
      certificate_pem: "public root",
      signer_handle: "ca/root-csr-1",
      serial: "44",
      max_path_len: 1,
      created_at: "2026-10-18T00:00:00Z",
    };
    const ceremonyID = "00000000-0000-4000-8000-000000000044";
    const csr = "-----BEGIN CERTIFICATE REQUEST-----\nPUBLIC\n-----END CERTIFICATE REQUEST-----";
    const spec = { common_name: "QA External Intermediate", max_path_len: 0, ttl_seconds: 86400 };
    apiMock.caAuthorities.mockResolvedValue({ items: [authority] });
    apiMock.previewCACeremony.mockResolvedValue({ ready: true, request_fingerprint: "csr-review-44", changes: ["Sign public CSR"] });
    apiMock.createCACeremony.mockResolvedValue({ id: ceremonyID, purpose: "intermediate-csr:root-csr-1", threshold: 2, approvals: 0, status: "pending" });
    apiMock.caCeremony.mockResolvedValue({ id: ceremonyID, purpose: "intermediate-csr:root-csr-1", threshold: 2, approvals: 2, status: "pending" });
    apiMock.signIntermediateCSR.mockResolvedValue({
      certificate_pem: "-----BEGIN CERTIFICATE-----\nISSUED\n-----END CERTIFICATE-----",
      serial: "external-44",
      not_after: "2026-10-19T00:00:00Z",
    });
    renderCAHierarchy();

    await within(await screen.findByRole("table", { name: "Served CA authorities" })).findByText("QA CSR Root");
    await user.click(screen.getByRole("button", { name: "Details" }));
    await user.click(within(await screen.findByRole("dialog", { name: "QA CSR Root" })).getByRole("button", { name: /Sign intermediate CSR/ }));
    const dialog = await screen.findByRole("dialog", { name: /Sign intermediate CSR with QA CSR Root/ });
    fireEvent.change(within(dialog).getByLabelText("CSR PEM"), { target: { value: csr } });
    fireEvent.change(within(dialog).getByLabelText(/Spec JSON/), { target: { value: JSON.stringify(spec) } });
    await user.click(within(dialog).getByRole("button", { name: "Review CSR ceremony" }));
    await waitFor(() =>
      expect(apiMock.previewCACeremony).toHaveBeenCalledWith({
        operation: "issue_intermediate_csr",
        parent_id: authority.id,
        csr_pem: csr,
        spec,
        threshold: 0,
      }),
    );
    expect(within(dialog).getByText("csr-review-44")).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText(/Spec JSON/), { target: { value: JSON.stringify({ ...spec, ttl_seconds: 3600 }) } });
    expect(within(dialog).getByRole("button", { name: "Open reviewed CSR ceremony" })).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText(/Spec JSON/), { target: { value: JSON.stringify(spec) } });
    await user.click(within(dialog).getByRole("button", { name: "Open reviewed CSR ceremony" }));
    await waitFor(() => expect(apiMock.createCACeremony).toHaveBeenCalledWith(apiMock.previewCACeremony.mock.calls[0][0]));
    expect(within(dialog).getByRole("button", { name: "Sign intermediate CSR" })).toBeDisabled();
    await user.click(within(dialog).getByRole("button", { name: "Refresh CSR ceremony" }));
    expect(await within(dialog).findByText(/2 of 2 approvals/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Sign intermediate CSR" }));
    await waitFor(() =>
      expect(apiMock.signIntermediateCSR).toHaveBeenCalledWith(authority.id, {
        ceremony_id: ceremonyID,
        csr_pem: csr,
        spec,
      }),
    );
    expect(await within(dialog).findByText("external-44")).toBeInTheDocument();
  });

  it("grants a SPIRE server's standing approval through a two-custodian ceremony and revokes it with a reason (OD-8)", async () => {
    const user = userEvent.setup();
    const authority = {
      id: "root-spire-1",
      tenant_id: "tenant-1",
      common_name: "QA SPIRE Root",
      kind: "root",
      status: "active",
      certificate_pem: "public root",
      signer_handle: "ca/root-spire-1",
      serial: "88",
      max_path_len: 1,
      created_at: "2026-11-13T00:00:00Z",
    };
    const ceremonyID = "00000000-0000-4000-8000-000000000088";
    const spec = { common_name: "SPIRE Server CA", max_path_len: 0, ttl_seconds: 86400, signature_algorithm: "ecdsa-p256" };
    const approval = {
      id: "00000000-0000-4000-8000-0000000000a8",
      ca_id: authority.id,
      principal: "spire-server-a",
      trust_domain: "od8.test",
      spec,
      ceremony_id: ceremonyID,
      granted_by: "eval-admin",
      granted_at: "2026-11-13T00:00:00Z",
      expires_at: "2026-12-13T00:00:00Z",
      status: "active",
      signings: 0,
    };
    let approvals: Array<Record<string, unknown>> = [];
    apiMock.caAuthorities.mockResolvedValue({ items: [authority] });
    apiMock.listUpstreamStandingApprovals.mockImplementation(async () => approvals);
    apiMock.previewCACeremony.mockResolvedValue({ ready: true, request_fingerprint: "standing-review-88", changes: ["Grant a standing approval"] });
    apiMock.createCACeremony.mockResolvedValue({ id: ceremonyID, purpose: "upstream-standing:abc", threshold: 2, approvals: 0, status: "pending" });
    apiMock.caCeremony.mockResolvedValue({ id: ceremonyID, purpose: "upstream-standing:abc", threshold: 2, approvals: 2, status: "pending" });
    apiMock.grantUpstreamStandingApproval.mockImplementation(async () => {
      approvals = [{ ...approval, signings: 3, last_signed_at: "2026-11-13T01:00:00Z" }];
      return approval;
    });
    apiMock.revokeUpstreamStandingApproval.mockImplementation(async () => {
      approvals = [{ ...approval, status: "revoked", revoke_reason: "SPIRE server retired" }];
      return approvals[0];
    });
    renderCAHierarchy();

    await within(await screen.findByRole("table", { name: "Served CA authorities" })).findByText("QA SPIRE Root");
    await user.click(screen.getByRole("button", { name: "Details" }));
    await user.click(within(await screen.findByRole("dialog", { name: "QA SPIRE Root" })).getByRole("button", { name: "Standing approvals" }));
    const dialog = await screen.findByRole("dialog", { name: "Standing approvals at QA SPIRE Root" });
    expect(await within(dialog).findByText("This authority has no standing approval.")).toBeInTheDocument();
    expect(apiMock.listUpstreamStandingApprovals).toHaveBeenCalledWith(authority.id);

    await paste(user, within(dialog).getByLabelText("SPIRE server principal"), "spire-server-a");
    await paste(user, within(dialog).getByLabelText("Trust domain"), "od8.test");
    const grantButton = within(dialog).getByRole("button", { name: "Grant standing approval" });
    expect(grantButton).toBeDisabled();
    await user.click(within(dialog).getByRole("button", { name: "Review approval ceremony" }));
    const request = {
      operation: "grant_upstream_standing_approval",
      authority_id: authority.id,
      principal: "spire-server-a",
      trust_domain: "od8.test",
      valid_for_seconds: 30 * 86400,
      spec,
      threshold: 0,
    };
    await waitFor(() => expect(apiMock.previewCACeremony).toHaveBeenCalledWith(request));
    expect(within(dialog).getByText("standing-review-88")).toBeInTheDocument();
    // A grant edited after its review is a different ceremony.
    fireEvent.change(within(dialog).getByLabelText("Approval lasts (days)"), { target: { value: "91" } });
    expect(within(dialog).getByRole("button", { name: "Open reviewed approval ceremony" })).toBeDisabled();
    await user.click(within(dialog).getByRole("button", { name: "Review approval ceremony" }));
    expect(await within(dialog).findByText("An approval lasts from 1 to 90 days.")).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText("Approval lasts (days)"), { target: { value: "30" } });
    await user.click(within(dialog).getByRole("button", { name: "Open reviewed approval ceremony" }));
    await waitFor(() => expect(apiMock.createCACeremony).toHaveBeenCalledWith(request));
    expect(grantButton).toBeDisabled();
    await user.click(within(dialog).getByRole("button", { name: "Refresh approval ceremony" }));
    expect(await within(dialog).findByText(/2 of 2 approvals/)).toBeInTheDocument();
    await user.click(grantButton);
    await waitFor(() =>
      expect(apiMock.grantUpstreamStandingApproval).toHaveBeenCalledWith(authority.id, {
        ceremony_id: ceremonyID,
        principal: "spire-server-a",
        trust_domain: "od8.test",
        valid_for_seconds: 30 * 86400,
        spec,
      }),
    );
    expect(await within(dialog).findByText("Granted a standing approval for spire-server-a in od8.test.")).toBeInTheDocument();
    const table = await within(dialog).findByRole("table", { name: "Standing approvals" });
    expect(within(table).getByText("24 hours")).toBeInTheDocument();
    expect(within(table).getByText(/^3 \(last /)).toBeInTheDocument();

    await user.click(within(table).getByRole("button", { name: "Revoke the standing approval for spire-server-a in od8.test" }));
    await user.click(within(table).getByRole("button", { name: "Revoke now" }));
    expect(await within(dialog).findByText("Give a reason for revoking the approval.")).toBeInTheDocument();
    expect(apiMock.revokeUpstreamStandingApproval).not.toHaveBeenCalled();
    await paste(user, within(table).getByLabelText("Reason for revoking"), "SPIRE server retired");
    await user.click(within(table).getByRole("button", { name: "Revoke now" }));
    await waitFor(() => expect(apiMock.revokeUpstreamStandingApproval).toHaveBeenCalledWith(authority.id, approval.id, "SPIRE server retired"));
    expect(await within(dialog).findByText("Revoked the standing approval for spire-server-a in od8.test. Its next CA needs a ceremony.")).toBeInTheDocument();
    expect(await within(dialog).findByText("Revoked")).toBeInTheDocument();
  });

  it("routes an imported offline root to a signer-held intermediate without offering signing", async () => {
    const user = userEvent.setup();
    apiMock.caAuthorities.mockResolvedValue({
      items: [
        {
          id: "offline-root-1",
          tenant_id: "tenant-1",
          common_name: "Offline Root",
          kind: "root",
          status: "active",
          signer_handle: "",
          certificate_pem: "public root",
          serial: "01",
          max_path_len: 1,
          created_at: "2026-10-10T00:00:00Z",
        },
      ],
    });
    renderCAHierarchy();
    await within(await screen.findByRole("table", { name: "Served CA authorities" })).findByText("Offline Root");
    await user.click(screen.getByRole("button", { name: "Details" }));
    const dialog = await screen.findByRole("dialog", { name: "Offline Root" });
    expect(within(dialog).queryByRole("button", { name: /Issue leaf/ })).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: /Sign intermediate CSR/ })).not.toBeInTheDocument();
    expect(within(dialog).getByText(/private key is offline/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Create a signer-held intermediate" }));
    expect(await screen.findByRole("tab", { name: "Imports" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByLabelText("Offline-root authority ID")).toHaveValue("offline-root-1");
  });

  it("says where an import's approval is given and refreshes the summaries after the import", async () => {
    const user = userEvent.setup();
    const root = { id: "r1", tenant_id: "tenant-1", kind: "root", common_name: "Offline Root", status: "active", signer_handle: "" };
    const issuing = { id: "i1", tenant_id: "tenant-1", kind: "intermediate", parent_id: "r1", common_name: "Issuing", status: "active", signer_handle: "h" };
    apiMock.caAuthorities.mockResolvedValueOnce({ items: [] }).mockResolvedValue({ items: [root, issuing] });
    apiMock.importOfflineRootCA.mockResolvedValue({ ...root, serial: "01", certificate_pem: "public" });
    renderCAHierarchy("/ca-hierarchy?tab=imports");

    fireEvent.change(await screen.findByLabelText("Offline root certificate PEM"), { target: { value: "public" } });
    fireEvent.change(screen.getByLabelText("Root ceremony ID"), { target: { value: "ceremony-1" } });
    expect(screen.getByRole("link", { name: "Go to the approval" })).toHaveAttribute("href", "/ca-hierarchy?tab=lifecycle");
    await user.click(screen.getByRole("button", { name: "Import offline root" }));

    await waitFor(() => expect(apiMock.caAuthorities).toHaveBeenCalledTimes(2));
    await user.click(screen.getAllByRole("tab", { name: "Overview" })[0]);
    const overview = screen.getByRole("region", { name: "CA authority overview" });
    expect(await within(overview).findByText("2 managed root or intermediate authorities are configured.")).toBeInTheDocument();
    expect(within(overview).getByText("1 authority key is held by the signer.")).toBeInTheDocument();
  });

  it("renders issuers with kind, chain, public key, and certificate links", async () => {
    const user = userEvent.setup();
    renderCAHierarchy();

    await user.click(await screen.findByText("Issuance counts and certificate rules"));
    expect(await screen.findByRole("heading", { name: "Certificate authorities" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Issuer visibility" })).toBeInTheDocument();
    expect((await screen.findAllByText("Root CA")).length).toBeGreaterThan(0);
    expect(screen.getByText("x509_ca")).toBeInTheDocument();
    expect(screen.getByText("ssh_ca")).toBeInTheDocument();
    expect(screen.getByText(/BEGIN PUBLIC KEY/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Certificates for Root CA" })).toHaveAttribute("href", "/certificates?issuer=iss-root");
    expect(screen.queryByRole("dialog", { name: "Chain — SSH CA" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Chain (2)" }));
    expect(screen.getByRole("dialog", { name: "Chain — SSH CA" })).toBeVisible();
    expect(screen.getByText(/Root CA\s+SSH CA/)).toBeVisible();
    await user.click(within(screen.getByRole("dialog", { name: "Chain — SSH CA" })).getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("dialog", { name: "Chain — SSH CA" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Certificates for Root CA" })).toBeVisible();
  });

  it("counts PEM certificates when an issuer stores its chain in one array entry", async () => {
    apiMock.issuers.mockResolvedValue([
      {
        id: "iss-root",
        name: "Root CA",
        kind: "x509_ca",
        internal: true,
        chain: ["-----BEGIN CERTIFICATE-----one-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----two-----END CERTIFICATE-----"],
        public_key: "",
      },
    ]);
    renderCAHierarchy("/ca-hierarchy?tab=authorities");
    expect(await screen.findByText("Chain (2)")).toBeInTheDocument();
  });

  it("renders public and private direct CA discovery inventory", async () => {
    const user = userEvent.setup();
    renderCAHierarchy();

    await user.click(await screen.findByText("Other discovered certificate authorities"));
    expect(await screen.findByRole("heading", { name: "CA discovery inventory" })).toBeInTheDocument();
    expect(apiMock.caDiscoveryInventory).toHaveBeenCalled();
    expect(screen.getAllByText("digicert-prod").length).toBeGreaterThan(0);
    expect(screen.getAllByText("corp-adcs").length).toBeGreaterThan(0);
    expect(screen.getByText("Imported Existing CA")).toBeInTheDocument();
    expect(screen.getAllByText("External CA registry").length).toBeGreaterThan(0);
    expect(screen.getAllByText("CA hierarchy").length).toBeGreaterThan(0);
    expect(screen.getByText("/api/v1/external-cas/digicert-prod/issue")).toBeInTheDocument();
    expect(screen.getByText("/api/v1/ca/authorities/ca-existing-imported/issue")).toBeInTheDocument();
    expect(screen.queryByText(/BEGIN CERTIFICATE/)).not.toBeInTheDocument();
    expect(screen.queryByText(/PRIVATE KEY/)).not.toBeInTheDocument();
  });

  it("issues through the external CA registry and renders outbox-pending plus issued states", async () => {
    const user = userEvent.setup();
    let resolveIssue: (value: { certificate_pem: string; issuer: string; not_after: string; serial: string }) => void = () => undefined;
    apiMock.issueExternalCA.mockReturnValueOnce(
      new Promise((resolve) => {
        resolveIssue = resolve;
      }),
    );
    renderCAHierarchy();

    const issueRegion = await screen.findByRole("region", { name: "Outbound external CA issuance" });
    await user.selectOptions(within(issueRegion).getByLabelText("External CA"), "digicert-prod");
    await user.clear(within(issueRegion).getByLabelText("Certificate common name"));
    await user.type(within(issueRegion).getByLabelText("Certificate common name"), "svc.digicert.example.com");
    await user.clear(within(issueRegion).getByLabelText("DNS names"));
    await user.type(within(issueRegion).getByLabelText("DNS names"), "svc.digicert.example.com, alt.example.com");
    await user.type(within(issueRegion).getByLabelText("Profile name"), "web-server");
    await user.clear(within(issueRegion).getByLabelText("TTL days"));
    await user.type(within(issueRegion).getByLabelText("TTL days"), "7");
    await paste(user, within(issueRegion).getByLabelText("CSR PEM"), "-----BEGIN CERTIFICATE REQUEST-----\nMIIBexampleCSR\n-----END CERTIFICATE REQUEST-----");

    await user.click(within(issueRegion).getByRole("button", { name: "Issue through external CA" }));

    expect(await screen.findByText("outbox-pending")).toBeInTheDocument();
    expect(apiMock.issueExternalCA).toHaveBeenCalledWith(
      "digicert-prod",
      {
        csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\nMIIBexampleCSR\n-----END CERTIFICATE REQUEST-----",
        dns_names: ["svc.digicert.example.com", "alt.example.com"],
        profile_name: "web-server",
        ttl_seconds: 604800,
      },
      expect.stringMatching(/\S/),
    );

    resolveIssue({
      certificate_pem: "-----BEGIN CERTIFICATE-----\nISSUED\n-----END CERTIFICATE-----",
      issuer: "digicert-prod",
      not_after: "2026-07-09T14:00:00Z",
      serial: "ext-ca-serial-001",
    });

    expect(await screen.findByText("external-ca-issued")).toBeInTheDocument();
    expect(screen.getByText("ext-ca-serial-001")).toBeInTheDocument();
    expect(screen.getAllByText("digicert-prod").length).toBeGreaterThan(0);
    expect(screen.queryByText("ISSUED")).not.toBeInTheDocument();
    expect(screen.queryByText(/PRIVATE KEY/)).not.toBeInTheDocument();
  });

  it("activates CA rotation from the discovered signer-backed authorities", async () => {
    const user = userEvent.setup();
    renderCAHierarchy();

    await screen.findByRole("heading", { name: "CA rotation" });
    await user.selectOptions(screen.getByLabelText("Predecessor CA"), "ca-existing-imported");
    await user.selectOptions(screen.getByLabelText("Successor CA"), "ca-existing-successor");
    await user.clear(screen.getByLabelText("Rotation reason"));
    await user.type(screen.getByLabelText("Rotation reason"), "planned overlap");
    await user.click(screen.getByRole("button", { name: "Activate CA rotation" }));

    await waitFor(() =>
      expect(apiMock.previewCAAuthorityRotation).toHaveBeenCalledWith("ca-existing-imported", {
        successor_id: "ca-existing-successor",
        reason: "planned overlap",
      }),
    );
    expect(apiMock.rotateCAAuthority).not.toHaveBeenCalled();
    expect(await screen.findByRole("heading", { name: "Review CA rotation" })).toBeInTheDocument();
    expect(screen.getByText("Imported Existing CA · active")).toBeInTheDocument();
    expect(screen.getByText("Imported Existing CA v2 · active")).toBeInTheDocument();
    expect(screen.getByTitle("rotation-review-fingerprint")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Activate reviewed rotation" }));

    await waitFor(() =>
      expect(apiMock.rotateCAAuthority).toHaveBeenCalledWith("ca-existing-imported", {
        successor_id: "ca-existing-successor",
        reason: "planned overlap",
      }),
    );
    expect(await screen.findByText("Imported Existing CA (superseded)")).toBeInTheDocument();
    expect(screen.getAllByText("Imported Existing CA v2 (active)").length).toBeGreaterThan(0);
    expect(screen.getAllByText("/api/v1/ca/authorities/ca-existing-imported/issue").length).toBeGreaterThan(0);
    expect(screen.getAllByText("/api/v1/ca/authorities/ca-existing-successor/issue").length).toBeGreaterThan(0);
  }, 15_000);

  it("revokes a CA key after a reviewed revoke_ca ceremony and shows the signer's readback", async () => {
    const user = userEvent.setup();
    const authority = {
      id: "ca-revoke-target",
      tenant_id: "tenant-1",
      kind: "intermediate",
      status: "active",
      common_name: "Compromised Issuing CA",
      signer_handle: "ca-hierarchy-ceremony-issuing",
      certificate_pem: "",
      serial: "0a",
      max_path_len: 0,
      permitted_dns_names: ["example.test"],
      extended_key_usages: ["serverAuth"],
      created_at: "2026-06-26T14:00:00Z",
    };
    apiMock.caAuthorities.mockResolvedValue({ items: [authority] });
    apiMock.revokeCAAuthority.mockResolvedValue({
      authority: { ...authority, status: "revoked", revoked_at: "2026-10-26T12:00:00Z", revocation_reason: "ca_compromise" },
      reason: "ca_compromise",
      revoked_at: "2026-10-26T12:00:00Z",
      signer_revoked: true,
      parent_id: "ca-root",
      revoked_on_parent_crl: true,
      ceremony_id: "ceremony-revoke-ca",
      follow_up: ["Reissue the certificates this authority issued from another active authority."],
    });
    renderCAHierarchy("/ca-hierarchy?tab=lifecycle");

    await screen.findByRole("heading", { name: "Revoke a CA key" });
    expect(screen.getByRole("button", { name: "Revoke CA key" })).toBeDisabled();
    await user.selectOptions(screen.getByLabelText("Authority to revoke"), "ca-revoke-target");
    await user.selectOptions(screen.getByLabelText("Revocation reason"), "ca_compromise");
    await user.click(screen.getByRole("button", { name: "Start revoke ceremony" }));
    await user.click(within(await screen.findByRole("dialog", { name: "Review CA ceremony" })).getByRole("button", { name: "Start reviewed ceremony" }));
    await waitFor(() =>
      expect(apiMock.createCACeremony).toHaveBeenCalledWith({
        operation: "revoke_ca",
        authority_id: "ca-revoke-target",
        reason: "ca_compromise",
        threshold: 0,
      }),
    );
    expect(await screen.findByDisplayValue("ceremony-revoke-ca")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Revoke CA key" }));
    await waitFor(() =>
      expect(apiMock.revokeCAAuthority).toHaveBeenCalledWith("ca-revoke-target", { ceremony_id: "ceremony-revoke-ca", reason: "ca_compromise" }),
    );
    expect(await screen.findByText("Compromised Issuing CA (revoked)")).toBeInTheDocument();
    expect(screen.getByText("Signer reports the key revoked")).toBeInTheDocument();
    expect(screen.getByText("Reissue the certificates this authority issued from another active authority.")).toBeInTheDocument();
  }, 30000);

  it("starts a CA re-key ceremony and activates fresh CA material", async () => {
    const user = userEvent.setup();
    apiMock.caAuthorities.mockResolvedValue({
      items: [
        {
          id: "ca-existing-imported",
          tenant_id: "tenant-1",
          kind: "intermediate",
          status: "active",
          common_name: "Imported Existing CA",
          signer_handle: "customer-existing-ca",
          certificate_pem: "",
          serial: "03",
          max_path_len: 0,
          permitted_dns_names: ["example.test"],
          extended_key_usages: ["serverAuth"],
          created_at: "2026-06-26T14:00:00Z",
        },
      ],
    });
    renderCAHierarchy();

    await screen.findByRole("heading", { name: "CA renewal and re-key" });
    await user.selectOptions(screen.getByLabelText("CA authority"), "ca-existing-imported");
    fireEvent.change(screen.getByLabelText("Validity days"), { target: { value: "90" } });
    fireEvent.change(screen.getByLabelText("Re-key reason"), { target: { value: "planned renewal" } });
    await user.click(screen.getByRole("button", { name: "Start re-key ceremony" }));
    expect(within(await screen.findByRole("dialog", { name: "Review CA ceremony" })).getByText(/"ttl_seconds": 7776000/)).toBeInTheDocument();
    expect(within(screen.getByRole("dialog", { name: "Review CA ceremony" })).getByText("Re-key reason: planned renewal")).toBeInTheDocument();
    await user.click(within(await screen.findByRole("dialog", { name: "Review CA ceremony" })).getByRole("button", { name: "Start reviewed ceremony" }));

    await waitFor(() =>
      expect(apiMock.createCACeremony).toHaveBeenCalledWith({
        operation: "rekey_ca",
        authority_id: "ca-existing-imported",
        threshold: 0,
        reason: "planned renewal",
        spec: {
          common_name: "Imported Existing CA",
          permitted_dns_domains: ["example.test"],
          max_path_len: 0,
          extended_key_usages: ["serverAuth"],
          ttl_seconds: 7_776_000,
          signature_algorithm: "ecdsa-p256",
        },
      }),
    );
    expect(await screen.findByDisplayValue("ceremony-rekey-ca")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Re-key CA" }));

    await waitFor(() =>
      expect(apiMock.rekeyCAAuthority).toHaveBeenCalledWith("ca-existing-imported", {
        ceremony_id: "ceremony-rekey-ca",
        ttl_seconds: 7_776_000,
        reason: "planned renewal",
      }),
    );
    expect(await screen.findByText("Fresh successor")).toBeInTheDocument();
    expect(screen.getAllByText("/api/v1/ca/authorities/ca-existing-imported/issue").length).toBeGreaterThan(0);
    expect(screen.getAllByText("/api/v1/ca/authorities/ca-existing-rekeyed/issue").length).toBeGreaterThan(0);
  }, 30000);

  it("starts and approves a CA key ceremony through the API", async () => {
    const user = userEvent.setup();
    renderCAHierarchy();

    await user.click(await screen.findByRole("button", { name: "Start root ceremony" }));

    await waitFor(() =>
      expect(apiMock.previewCACeremony).toHaveBeenCalledWith({
        operation: "create_root",
        threshold: 0,
        spec: expect.objectContaining({ common_name: "Trust Root CA", signature_algorithm: "ECDSA-P256" }),
      }),
    );
    expect(apiMock.createCACeremony).not.toHaveBeenCalled();
    const review = await screen.findByRole("dialog", { name: "Review CA ceremony" });
    expect(within(review).getByText("No ceremony, key, certificate, or external request has been created.")).toBeInTheDocument();
    expect(within(review).getByText("2 distinct approvals")).toBeInTheDocument();
    expect(within(review).getByText("review-create_root")).toBeInTheDocument();

    await user.click(within(review).getByRole("button", { name: "Start reviewed ceremony" }));

    await waitFor(() =>
      expect(apiMock.createCACeremony).toHaveBeenCalledWith({
        operation: "create_root",
        threshold: 0,
        spec: expect.objectContaining({ common_name: "Trust Root CA", signature_algorithm: "ECDSA-P256" }),
      }),
    );
    expect(await screen.findByText("ceremony-root-1")).toBeInTheDocument();
    expect(screen.getByText("1 / 2 approvals")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Approve ceremony ceremony-root-1" }));

    await waitFor(() => expect(apiMock.approveCACeremony).toHaveBeenCalledWith("ceremony-root-1"));
    expect(await screen.findByText("2 / 2 approvals")).toBeInTheDocument();
    expect(screen.getByText("approved")).toBeInTheDocument();
    expect(screen.queryByText("root:<sha256-of-ca-spec>")).not.toBeInTheDocument();
  });

  it("reviews a managed-intermediate ceremony bound to its selected parent and exact spec", async () => {
    const user = userEvent.setup();
    const parent = {
      id: "2fd8a523-62a4-4bc3-9a82-c5633827493e",
      tenant_id: "tenant-1",
      common_name: "Trust Root CA",
      kind: "root",
      status: "active",
      certificate_pem: "public certificate",
      signer_handle: "ca/root/parent",
      serial: "42",
      max_path_len: 1,
      created_at: "2026-10-06T17:00:00Z",
    };
    apiMock.caAuthorities.mockResolvedValue({ items: [parent] });
    apiMock.previewCACeremony.mockImplementationOnce(async (input: { operation: string; threshold: number; spec: Record<string, unknown> }) => ({
      capability: "F48",
      operation: input.operation,
      ready: true,
      request_fingerprint: "review-managed-intermediate",
      // Like the server: zero asks for its floor, two in this fixture.
      approval_threshold: input.threshold || 2,
      required_permission: "issuers:write",
      normalized_spec: input.spec,
      parent,
      changes: ["Prepare a parent-bound intermediate CA ceremony."],
      risks: ["This parent will sign the new intermediate."],
      verification_steps: ["Verify the new intermediate chain against this parent."],
      sensitive_inputs: [],
      preview_writes: [],
      preview_external_effects: [],
    }));
    apiMock.createCACeremony.mockResolvedValueOnce({
      id: "ceremony-intermediate-1",
      tenant_id: "tenant-1",
      purpose: "intermediate:2fd8a523-62a4-4bc3-9a82-c5633827493e:reviewed-spec",
      threshold: 2,
      status: "pending",
      approvals: 0,
      opener: "operator@example.test",
      created_at: "2026-10-06T17:00:00Z",
    });
    renderCAHierarchy("/ca-hierarchy?tab=lifecycle");

    const parentSelect = await screen.findByRole("combobox", { name: "Parent authority for managed intermediate" });
    expect(parentSelect).toHaveValue("");
    await user.selectOptions(parentSelect, parent.id);
    await user.click(screen.getByRole("button", { name: "Review managed intermediate ceremony" }));
    const expectedSpec = { common_name: "Issuing Intermediate CA", max_path_len: 0, signature_algorithm: "ECDSA-P256", ttl_seconds: 71_280_000 };
    const request = { operation: "create_intermediate", parent_id: parent.id, threshold: 0, spec: expectedSpec };
    await waitFor(() => expect(apiMock.previewCACeremony).toHaveBeenCalledWith(request));
    const review = await screen.findByRole("dialog", { name: "Review CA ceremony" });
    expect(within(review).getByText("Trust Root CA · root · active")).toBeInTheDocument();
    expect(within(review).getByText(/"max_path_len": 0/)).toBeInTheDocument();
    await user.click(within(review).getByRole("button", { name: "Start reviewed ceremony" }));
    await waitFor(() => expect(apiMock.createCACeremony).toHaveBeenCalledWith(request));
    expect(await screen.findByText("ceremony-intermediate-1")).toBeInTheDocument();
  });

  it("lets another custodian load a pending ceremony by its exact ID after signing in", async () => {
    session.subject = "second-custodian";
    const user = userEvent.setup();
    const id = "a6e2d916-0d8a-4e3d-8a06-222fe0f60b80";
    apiMock.caCeremony.mockResolvedValue({
      id,
      tenant_id: "11111111-1111-4111-8111-111111111111",
      purpose: "root:reviewed-spec",
      threshold: 2,
      approvals: 0,
      status: "pending",
      opener: "eval-admin",
      created_at: "2026-10-06T16:42:00Z",
    });
    renderCAHierarchy("/ca-hierarchy?tab=lifecycle");

    expect(screen.getByText("No ceremony loaded")).toBeInTheDocument();
    const lifecycle = screen.getByRole("heading", { name: "CA key ceremony" }).closest("section");
    expect(lifecycle).not.toBeNull();
    await paste(user, within(lifecycle!).getByLabelText("Find ceremony by ID"), id);
    await user.click(screen.getByRole("button", { name: "Load ceremony" }));

    await waitFor(() => expect(apiMock.caCeremony).toHaveBeenCalledWith(id));
    expect(await screen.findByRole("button", { name: `Approve ceremony ${id}` })).toBeEnabled();
    expect(screen.getByText("eval-admin")).toBeInTheDocument();
  });

  it("shows a custodian the ceremonies that wait, without anybody sending an ID", async () => {
    session.subject = "second-custodian";
    const user = userEvent.setup();
    const id = "a6e2d916-0d8a-4e3d-8a06-222fe0f60b80";
    const pending = {
      id,
      tenant_id: "11111111-1111-4111-8111-111111111111",
      purpose: "root:reviewed-spec",
      threshold: 2,
      approvals: 1,
      status: "pending",
      opener: "eval-admin",
      created_at: "2026-10-06T16:42:00Z",
    };
    apiMock.caCeremonies.mockResolvedValue([pending]);
    apiMock.caCeremony.mockResolvedValue(pending);
    renderCAHierarchy("/ca-hierarchy?tab=lifecycle");

    expect(await screen.findByText(/opened by eval-admin on .*, 1 of 2 approvals/)).toBeInTheDocument();
    expect(apiMock.caCeremonies).toHaveBeenCalledWith("pending");
    await user.click(screen.getByRole("button", { name: "Open Create a root authority" }));
    await waitFor(() => expect(apiMock.caCeremony).toHaveBeenCalledWith(id));
    expect(await screen.findByRole("button", { name: `Approve ceremony ${id}` })).toBeEnabled();
    expect(screen.queryByRole("heading", { name: "Waiting for approval" })).not.toBeInTheDocument();
  });

  it("lets a custodian cancel a waiting ceremony from the list, and only one who may write", async () => {
    session.subject = "eval-admin";
    const user = userEvent.setup();
    const pending = {
      id: "a6e2d916-0d8a-4e3d-8a06-222fe0f60b80",
      tenant_id: "11111111-1111-4111-8111-111111111111",
      purpose: "root:reviewed-spec",
      threshold: 2,
      approvals: 0,
      status: "pending",
      opener: "eval-admin",
      created_at: "2026-10-06T16:42:00Z",
    };
    apiMock.caCeremonies.mockResolvedValue([pending]);
    const view = renderCAHierarchy("/ca-hierarchy?tab=lifecycle");

    await user.click(await screen.findByRole("button", { name: "Cancel Create a root authority" }));
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    view.unmount();

    session.permissions = ["issuers:read"];
    renderCAHierarchy("/ca-hierarchy?tab=lifecycle");
    expect(await screen.findByRole("button", { name: "Open Create a root authority" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Cancel Create a root authority" })).not.toBeInTheDocument();
  });

  it.each([
    { actor: "eval-admin", permissions: ["issuers:read", "issuers:write"], help: /you opened this ceremony/i, canWrite: true },
    { actor: "observer", permissions: ["issuers:read"], help: /view only/i, canWrite: false },
    { actor: "unknown", permissions: [], help: /view only/i, canWrite: false },
  ])("explains unavailable CA actions for $actor and keeps the ceremony readable", async ({ actor, permissions, help, canWrite }) => {
    session.subject = actor;
    session.permissions = permissions;
    const user = userEvent.setup();
    const id = "a6e2d916-0d8a-4e3d-8a06-222fe0f60b80";
    apiMock.caCeremony.mockResolvedValue({
      id,
      tenant_id: "tenant-a",
      purpose: "root:reviewed-spec",
      threshold: 2,
      approvals: 0,
      status: "pending",
      opener: "eval-admin",
      created_at: "2026-10-06T16:42:00Z",
    });
    renderCAHierarchy("/ca-hierarchy?tab=lifecycle");
    const section = await screen.findByRole("region", { name: "CA key ceremony" });
    await paste(user, within(section).getByLabelText("Find ceremony by ID"), id);
    await user.click(within(section).getByRole("button", { name: "Load ceremony" }));
    const approve = await screen.findByRole("button", { name: `Approve ceremony ${id}` });
    expect(approve).toBeDisabled();
    expect(approve).toHaveAccessibleDescription(help);
    await user.click(approve);
    expect(apiMock.approveCACeremony).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: `View ceremony ${id}` })).toBeEnabled();
    const start = screen.getByRole("button", { name: "Start root ceremony" });
    const cancel = screen.getByRole("button", { name: "Cancel ceremony" });
    if (canWrite) {
      expect(start).toBeEnabled();
      expect(cancel).toBeEnabled();
    } else {
      expect(start).toBeDisabled();
      expect(start).toHaveAccessibleDescription(/issuers:write/i);
      expect(cancel).toBeDisabled();
      expect(cancel).toHaveAccessibleDescription(/issuers:write/i);
      await user.click(start);
      await user.click(cancel);
      expect(apiMock.previewCACeremony).not.toHaveBeenCalled();
      expect(apiMock.cancelCACeremony).not.toHaveBeenCalled();
    }
  });

  it("requires a reason before cancelling an exact pending ceremony and shows terminal readback", async () => {
    const user = userEvent.setup();
    const id = "a6e2d916-0d8a-4e3d-8a06-222fe0f60b80";
    const pending = {
      id,
      tenant_id: "11111111-1111-4111-8111-111111111111",
      purpose: "root:reviewed-spec",
      threshold: 2,
      approvals: 0,
      status: "pending",
      opener: "eval-admin",
      created_at: "2026-10-06T16:42:00Z",
    };
    apiMock.caCeremony.mockResolvedValue(pending);
    apiMock.cancelCACeremony.mockResolvedValue({
      ...pending,
      status: "cancelled",
      closed_by: "eval-admin",
      closed_at: "2026-10-06T19:00:00Z",
      close_reason: "change window closed",
    });
    renderCAHierarchy("/ca-hierarchy?tab=lifecycle");
    const lifecycle = screen.getByRole("heading", { name: "CA key ceremony" }).closest("section");
    expect(lifecycle).not.toBeNull();
    await paste(user, within(lifecycle!).getByLabelText("Find ceremony by ID"), id);
    await user.click(screen.getByRole("button", { name: "Load ceremony" }));
    await user.click(await screen.findByRole("button", { name: "Cancel ceremony" }));
    const dialog = await screen.findByRole("dialog", { name: "Cancel pending ceremony" });
    await user.click(within(dialog).getByRole("button", { name: "Confirm cancellation" }));
    expect(apiMock.cancelCACeremony).not.toHaveBeenCalled();
    await user.type(within(dialog).getByRole("textbox", { name: "Reason" }), "change window closed");
    await user.click(within(dialog).getByRole("button", { name: "Confirm cancellation" }));
    await waitFor(() => expect(apiMock.cancelCACeremony).toHaveBeenCalledWith(id, { reason: "change window closed" }));
    expect(await screen.findByText("cancelled")).toBeInTheDocument();
    expect(screen.getByText("change window closed")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Cancel ceremony" })).not.toBeInTheDocument();
  });

  it("configures, previews, then generates managed-key custody without private key bytes", async () => {
    const user = userEvent.setup();
    renderCAHierarchy("/ca-hierarchy?tab=custody");

    expect(await screen.findByRole("heading", { name: "Managed key custody" })).toBeInTheDocument();
    expect(screen.getByText("Records survive restart. Prove custody before use.")).toBeInTheDocument();
    const provider = await screen.findByRole("combobox", { name: "Custody provider" });
    expect(within(provider).getAllByRole("option")).toHaveLength(6);
    expect(screen.getByText("Configured now: Google Cloud KMS")).toBeInTheDocument();
    expect(screen.getByText("Key ring resource")).toBeInTheDocument();
    expect(screen.getByText("TRSTCTL_MANAGED_KEYS_GCP_PARENT")).toBeInTheDocument();
    expect(apiMock.generateManagedKey).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: "Review generation plan" }));
    await waitFor(() => expect(apiMock.previewManagedKeyGeneration).toHaveBeenCalledWith({ provider: "gcp-kms", algorithm: "ECDSA-P256" }));
    expect(await screen.findByRole("heading", { name: "Nothing changed yet" })).toBeInTheDocument();
    expect(screen.getByText("0 preview writes · 0 outside calls")).toBeInTheDocument();
    expect(screen.getByText("One tenant-scoped byok.key.generated event and its managed-key projection.")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Continue to generation" }));
    await user.click(screen.getByRole("button", { name: "Generate managed key" }));

    await waitFor(() => expect(apiMock.generateManagedKey).toHaveBeenCalledWith({ provider: "gcp-kms", algorithm: "ECDSA-P256" }));
    expect(await screen.findByText("kms/root-1")).toBeInTheDocument();
    expect(screen.getByText("Version 1")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Verify key" }));
    await waitFor(() => expect(apiMock.verifyManagedKeyCustody).toHaveBeenCalledWith("kms/root-1", undefined, "gcp-kms"));
    expect(await screen.findByText(/Verified then/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Rotate key kms/root-1" }));
    await waitFor(() => expect(apiMock.rotateManagedKey).toHaveBeenCalledWith("kms/root-1", expect.any(String), "gcp-kms"));
    expect(await screen.findByText("Version 2")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Revoke key kms/root-1" }));
    await waitFor(() => expect(apiMock.revokeManagedKey).toHaveBeenCalledWith("kms/root-1", expect.any(String), "gcp-kms"));
    expect(await screen.findByText("revoked")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Request deletion kms/root-1" }));
    await waitFor(() => expect(apiMock.zeroizeManagedKey).toHaveBeenCalledWith("kms/root-1", expect.any(String), "gcp-kms"));
    expect((await screen.findAllByText("Deletion pending")).length).toBeGreaterThan(0);
    expect(screen.getByText(/Provider may retain this key/)).toBeInTheDocument();
    expect(screen.queryByText(/BEGIN PRIVATE KEY/)).not.toBeInTheDocument();
    expect(screen.queryByText(/PRIVATE KEY-----/)).not.toBeInTheDocument();
  });

  // A199: several providers run at once; a pinned tenant starts on its pin.
  it("offers every running provider and starts a pinned tenant on its pin", async () => {
    const base = await apiMock.managedKeyCustody();
    apiMock.managedKeyCustody.mockResolvedValue({
      ...base,
      configured_provider: "pkcs11",
      configured_providers: ["pkcs11", "aws"],
      tenant_provider: "aws",
    });
    renderCAHierarchy("/ca-hierarchy?tab=custody");
    expect(await screen.findByText("Running now: PKCS#11 HSM, AWS KMS")).toBeInTheDocument();
    expect(screen.getByText("This tenant's managed keys are pinned to AWS KMS.")).toBeInTheDocument();
    expect(await screen.findByRole("combobox", { name: "Custody provider" })).toHaveValue("aws");
  });

  it("shows an old active lifecycle key as unavailable when the last provider proof failed", async () => {
    const user = userEvent.setup();
    const lost = {
      provider: "gcp-kms",
      key_id: "kms/lost",
      algorithm: "ECDSA-P256",
      version: 1,
      state: "active",
      public_der: "SAVEDPUBLIC",
      extractable: false,
      custody_status: "unavailable",
      custody_checked_at: "2026-10-07T20:00:00Z",
      created_at: "2026-10-01T00:00:00Z",
      updated_at: "2026-10-01T00:00:00Z",
    };
    apiMock.listManagedKeys.mockResolvedValue({ items: [lost], next_cursor: "" });
    apiMock.getManagedKey.mockResolvedValue(lost);
    renderCAHierarchy("/ca-hierarchy?tab=custody");
    await user.click(await screen.findByRole("button", { name: "Inspect key" }));
    expect(screen.getAllByText("kms/lost").length).toBeGreaterThan(1);
    expect(screen.getAllByText(/Could not verify/).length).toBeGreaterThan(0);
    expect(screen.getByText("Lifecycle state")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Verify key" })).toBeEnabled();
  });

  // A168-L3: an inventory row names the provider's own dates for the key —
  // when the cloud KMS created it and, once deletion is scheduled, when it
  // will delete it — and a key without them shows neither.
  it("shows the provider's own creation and deletion dates in the managed-key inventory", async () => {
    const dated = {
      provider: "aws-kms",
      key_id: "kms/dated",
      algorithm: "ECDSA-P256",
      version: 1,
      state: "deletion_pending",
      extractable: false,
      custody_status: "verified",
      created_at: "2026-11-13T09:00:07Z",
      updated_at: "2026-11-13T09:00:07Z",
      provider_created_at: "2026-11-13T09:00:01Z",
      provider_deletion_at: "2026-12-13T09:00:01Z",
    };
    const undated = { ...dated, key_id: "kms/undated", state: "active", provider_created_at: undefined, provider_deletion_at: undefined };
    apiMock.listManagedKeys.mockResolvedValue({ items: [dated, undated], next_cursor: "" });
    renderCAHierarchy("/ca-hierarchy?tab=custody");
    const inventory = await screen.findByRole("list", { name: "Managed keys" });
    const rows = within(inventory).getAllByRole("listitem");
    expect(rows).toHaveLength(2);
    expect(within(rows[0]).getByText(/Created at the provider /)).toBeInTheDocument();
    expect(within(rows[0]).getByText(/Provider deletes it /)).toBeInTheDocument();
    expect(within(rows[1]).queryByText(/Created at the provider|Provider deletes it/)).not.toBeInTheDocument();
  });

  it("refreshes the selected managed-key detail when a queued proof fails", async () => {
    const user = userEvent.setup();
    const pending = {
      provider: "aws-kms",
      key_id: "kms/lost-after-restart",
      algorithm: "RSA-2048",
      version: 1,
      state: "active",
      extractable: false,
      custody_status: "pending",
      created_at: "2026-10-01T00:00:00Z",
      updated_at: "2026-10-01T00:00:00Z",
    };
    const unavailable = { ...pending, custody_status: "unavailable", custody_checked_at: "2026-10-07T20:00:00Z" };
    apiMock.listManagedKeys.mockResolvedValueOnce({ items: [pending], next_cursor: "" }).mockResolvedValue({ items: [unavailable], next_cursor: "" });
    apiMock.getManagedKey.mockResolvedValueOnce(pending).mockResolvedValue(unavailable);
    renderCAHierarchy("/ca-hierarchy?tab=custody");
    await user.click(await screen.findByRole("button", { name: "Inspect key" }));
    const detail = screen.getByRole("heading", { name: /^Managed key$/ }).closest("section");
    expect(detail).not.toBeNull();
    expect(within(detail!).getByText("Checking provider")).toBeInTheDocument();

    const custody = screen.getByRole("heading", { name: "Managed key custody" }).closest("section");
    expect(custody).not.toBeNull();
    await user.click(within(custody!).getByRole("button", { name: "Refresh status" }));
    await waitFor(() => expect(within(detail!).getByText(/Could not verify/)).toBeInTheDocument());
    expect(apiMock.getManagedKey).toHaveBeenCalledTimes(2);
  });

  it("keeps the selected key visible while an accepted provider proof later fails", async () => {
    const user = userEvent.setup();
    const id = "managedkey:" + "a".repeat(64);
    const receipt = { operation_id: id, status: "queued", status_url: `/api/v1/managed-keys/operations/${id}` };
    apiMock.verifyManagedKeyCustody.mockResolvedValueOnce(receipt);
    const key = { key_id: "kms/root-1", algorithm: "ECDSA-P256", version: 1, state: "active", custody_checked_at: "2026-10-01T00:00:00Z" };
    apiMock.getManagedKey.mockResolvedValueOnce({ ...key, custody_status: "pending" }).mockResolvedValue({ ...key, custody_status: "unavailable" });
    apiMock.getManagedKeyOperation
      .mockResolvedValueOnce(receipt)
      .mockResolvedValue({ ...receipt, status: "failed", provider: "gcp-kms", action: "verify_custody", key_id: "kms/root-1" });
    renderCAHierarchy("/ca-hierarchy?tab=custody");
    await user.click(await screen.findByRole("button", { name: "Review generation plan" }));
    await user.click(await screen.findByRole("button", { name: "Continue to generation" }));
    await user.click(screen.getByRole("button", { name: "Generate managed key" }));
    await user.click(await screen.findByRole("button", { name: "Verify key" }));
    expect(await screen.findByText("Accepted. Checking provider.")).toBeInTheDocument();
    expect(screen.getByText("Version 1")).toBeInTheDocument();
    const detail = screen.getByRole("heading", { name: /^Managed key$/ }).closest<HTMLElement>("section");
    expect(within(detail!).getByText("Checking provider")).toBeInTheDocument();
    expect(screen.queryByText("Managed key action failed")).not.toBeInTheDocument();
    await waitFor(() => expect(apiMock.getManagedKeyOperation).toHaveBeenCalledWith(id));
    const operationPanel = screen.getByText("Accepted. Checking provider.").closest<HTMLElement>('[role="status"]');
    await user.click(within(operationPanel!).getByRole("button", { name: "Refresh status" }));
    expect(await screen.findByText(/Provider failed. Check audit/)).toBeInTheDocument();
    expect(within(detail!).getByText(/Could not verify/)).toBeInTheDocument();
    expect(screen.getByText("Version 1")).toBeInTheDocument();
  });

  it("shows a genuine pending managed-key approval as a waiting state with the exact request", async () => {
    const user = userEvent.setup();
    const requestId = "bea71d61-2826-5abf-917a-2163186ca94b";
    apiMock.rotateManagedKey.mockRejectedValueOnce(
      new ApiError(
        403,
        JSON.stringify({
          status: 403,
          code: "managed_key_approval_pending",
          approval_request_id: requestId,
          intent_digest: "sha256:" + "a".repeat(64),
          detail: "dual control: exact request awaits two distinct approvals",
        }),
      ),
    );
    renderCAHierarchy("/ca-hierarchy?tab=custody");
    await user.click(await screen.findByRole("button", { name: "Review generation plan" }));
    await user.click(await screen.findByRole("button", { name: "Continue to generation" }));
    await user.click(screen.getByRole("button", { name: "Generate managed key" }));
    await user.click(await screen.findByRole("button", { name: "Rotate key kms/root-1" }));

    expect(await screen.findByText("Approval needed")).toBeInTheDocument();
    expect(screen.getByText(requestId)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open approval requests" })).toHaveAttribute("href", "/approvals");
    expect(screen.getByText("Key unchanged.", { exact: false })).toBeInTheDocument();
    expect(screen.queryByText("Managed key action failed")).not.toBeInTheDocument();
    expect(screen.getByText("Version 1")).toBeInTheDocument();
    const firstRequestKey = apiMock.rotateManagedKey.mock.calls[0]?.[1];
    expect(firstRequestKey).toEqual(expect.any(String));
    await user.click(screen.getByRole("button", { name: "Rotate key kms/root-1" }));
    await waitFor(() => expect(apiMock.rotateManagedKey).toHaveBeenCalledTimes(2));
    expect(apiMock.rotateManagedKey.mock.calls[1]?.[1]).toBe(firstRequestKey);
    expect(await screen.findByText("Version 2")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Rotate key kms/root-1" }));
    await waitFor(() => expect(apiMock.rotateManagedKey).toHaveBeenCalledTimes(3));
    expect(apiMock.rotateManagedKey.mock.calls[2]?.[1]).not.toBe(firstRequestKey);
  });

  it("does not present an unrelated managed-key refusal as an approval request", async () => {
    const user = userEvent.setup();
    apiMock.rotateManagedKey.mockRejectedValueOnce(new ApiError(403, JSON.stringify({ status: 403, detail: "permission denied" })));
    renderCAHierarchy("/ca-hierarchy?tab=custody");
    await user.click(await screen.findByRole("button", { name: "Review generation plan" }));
    await user.click(await screen.findByRole("button", { name: "Continue to generation" }));
    await user.click(screen.getByRole("button", { name: "Generate managed key" }));
    await user.click(await screen.findByRole("button", { name: "Rotate key kms/root-1" }));

    expect(await screen.findByText("Managed key action failed")).toBeInTheDocument();
    expect(screen.queryByText("Approval needed")).not.toBeInTheDocument();
  });

  it("keeps generation locked when the server preview names a deployment blocker", async () => {
    const user = userEvent.setup();
    apiMock.managedKeyCustody.mockResolvedValueOnce({
      ...(await apiMock.managedKeyCustody()),
      enabled: false,
      lifecycle_attached: false,
      ready: false,
      configured_provider: "",
      restart_required: true,
      blockers: ["Managed-key custody is disabled. Enable it and restart the control plane and isolated signer."],
    });
    apiMock.previewManagedKeyGeneration.mockResolvedValueOnce({
      ...(await apiMock.previewManagedKeyGeneration()),
      ready: false,
      restart_required: true,
      blockers: ["Managed-key custody is disabled. Apply the startup configuration and restart."],
    });
    renderCAHierarchy("/ca-hierarchy?tab=custody");

    await user.click(await screen.findByRole("button", { name: "Review generation plan" }));
    expect(await screen.findByText("Managed-key custody is disabled. Apply the startup configuration and restart.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Continue to generation" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Generate managed key" })).not.toBeInTheDocument();
  });

  it("sends an offline root's possession signature and shows how possession was established", async () => {
    const user = userEvent.setup();
    apiMock.importOfflineRootCA.mockResolvedValueOnce({
      id: "ca-offline-root",
      tenant_id: "tenant-1",
      kind: "root",
      common_name: "Offline Root CA",
      signer_handle: "",
      certificate_pem: "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----",
      serial: "01",
      max_path_len: 1,
      status: "active",
      created_at: "2026-06-26T14:00:00Z",
      possession_proof: "offline_signature",
    });
    renderCAHierarchy();

    fireEvent.change(await screen.findByLabelText("Offline root certificate PEM"), {
      target: { value: "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----" },
    });
    expect(screen.queryByText(/trstctl offline root proof of possession v1/)).not.toBeInTheDocument();
    const ceremonyID = "3f2a9c1e-7b4d-4e8a-9c0f-5d6e7f809a1b";
    fireEvent.change(screen.getByLabelText("Root ceremony ID"), { target: { value: ceremonyID } });
    expect(screen.getByText(/trstctl offline root proof of possession v1/)).toHaveTextContent(ceremonyID);

    await paste(user, screen.getByLabelText("Possession signature (optional)"), "MEUCIQ==");
    await user.click(screen.getByRole("button", { name: "Import offline root" }));
    await waitFor(() =>
      expect(apiMock.importOfflineRootCA).toHaveBeenCalledWith(expect.objectContaining({ ceremony_id: ceremonyID, possession_signature: "MEUCIQ==" })),
    );
    expect(await screen.findByText("Proven by an offline signature")).toBeInTheDocument();
  });

  it("drives the offline-root import and offline-signed intermediate workflow", async () => {
    const user = userEvent.setup();
    renderCAHierarchy();

    const rootPEM = "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----";
    await paste(user, await screen.findByLabelText("Offline root certificate PEM"), rootPEM);
    await user.click(screen.getByRole("button", { name: "Start offline-root ceremony" }));
    await user.click(within(await screen.findByRole("dialog", { name: "Review CA ceremony" })).getByRole("button", { name: "Start reviewed ceremony" }));

    await waitFor(() =>
      expect(apiMock.createCACeremony).toHaveBeenCalledWith({
        operation: "import_offline_root",
        threshold: 0,
        certificate_pem: rootPEM,
        spec: expect.objectContaining({ common_name: "Offline Root CA", max_path_len: 1, signature_algorithm: "ECDSA-P256" }),
      }),
    );
    expect(await screen.findByDisplayValue("ceremony-offline-root")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Import offline root" }));
    await waitFor(() =>
      expect(apiMock.importOfflineRootCA).toHaveBeenCalledWith(expect.objectContaining({ ceremony_id: "ceremony-offline-root", certificate_pem: rootPEM })),
    );
    expect(await screen.findByText("ca-offline-root")).toBeInTheDocument();
    expect(screen.getByDisplayValue("ca-offline-root")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Start intermediate ceremony" }));
    await user.click(within(await screen.findByRole("dialog", { name: "Review CA ceremony" })).getByRole("button", { name: "Start reviewed ceremony" }));
    await waitFor(() =>
      expect(apiMock.createCACeremony).toHaveBeenCalledWith({
        operation: "create_offline_intermediate",
        threshold: 0,
        parent_id: "ca-offline-root",
        spec: expect.objectContaining({ common_name: "Offline Issuing Intermediate", max_path_len: 0 }),
      }),
    );
    expect(await screen.findByDisplayValue("ceremony-offline-intermediate")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Generate signer CSR" }));
    await waitFor(() =>
      expect(apiMock.createOfflineIntermediateCSR).toHaveBeenCalledWith(
        "ca-offline-root",
        expect.objectContaining({
          ceremony_id: "ceremony-offline-intermediate",
          spec: expect.objectContaining({ common_name: "Offline Issuing Intermediate" }),
        }),
      ),
    );
    const csrTextArea = (await screen.findByLabelText("Signer CSR PEM")) as HTMLTextAreaElement;
    expect(csrTextArea.value).toContain("BEGIN CERTIFICATE REQUEST");

    const intermediatePEM = "-----BEGIN CERTIFICATE-----\nINTERMEDIATE\n-----END CERTIFICATE-----";
    await paste(user, screen.getByLabelText("Offline-signed intermediate PEM"), intermediatePEM);
    await user.click(screen.getByRole("button", { name: "Import offline-signed intermediate" }));
    await waitFor(() =>
      expect(apiMock.importOfflineIntermediateCA).toHaveBeenCalledWith(
        "ca-offline-root",
        expect.objectContaining({ ceremony_id: "ceremony-offline-intermediate", certificate_pem: intermediatePEM }),
      ),
    );
    expect(await screen.findByText("ca-offline-intermediate")).toBeInTheDocument();
    expect(screen.queryByText(/BEGIN PRIVATE KEY/)).not.toBeInTheDocument();
  }, 15_000);

  it("imports an existing signer-backed CA chain without collecting private key bytes", async () => {
    const user = userEvent.setup();
    apiMock.caAuthorities.mockResolvedValue({
      items: [{ id: "ca-registered-root", kind: "root", status: "active", common_name: "Registered root", signer_handle: "" }],
    });
    renderCAHierarchy();

    await user.selectOptions(await screen.findByLabelText("Key preparation path"), "preprovisioned");

    const chainPEM = "-----BEGIN CERTIFICATE-----\nINTERMEDIATE\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----";
    await user.clear(await screen.findByLabelText("Signer handle"));
    await user.type(screen.getByLabelText("Signer handle"), "customer-existing-ca");
    await paste(user, screen.getByLabelText("Existing CA chain PEM"), chainPEM);
    await user.selectOptions(screen.getByLabelText("Registered parent authority"), "ca-registered-root");
    await user.click(screen.getByRole("button", { name: "Review CA import ceremony" }));
    await user.click(within(await screen.findByRole("dialog", { name: "Review CA ceremony" })).getByRole("button", { name: "Start reviewed ceremony" }));

    await waitFor(() =>
      expect(apiMock.createCACeremony).toHaveBeenCalledWith({
        operation: "import_existing_ca",
        threshold: 0,
        certificate_pem: chainPEM,
        signer_handle: "customer-existing-ca",
        parent_id: "ca-registered-root",
        spec: expect.objectContaining({ common_name: "Imported Existing CA", max_path_len: 0, signature_algorithm: "ECDSA-P256" }),
      }),
    );
    expect(await screen.findByDisplayValue("ceremony-existing-ca")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Import existing CA" }));
    await waitFor(() =>
      expect(apiMock.importExistingCA).toHaveBeenCalledWith(
        expect.objectContaining({
          ceremony_id: "ceremony-existing-ca",
          certificate_pem: chainPEM,
          signer_handle: "customer-existing-ca",
          parent_id: "ca-registered-root",
        }),
      ),
    );
    await waitFor(() => expect(screen.getAllByText("ca-existing-imported").length).toBeGreaterThan(0));
    expect(screen.getAllByText("customer-existing-ca").length).toBeGreaterThan(0);
    expect(screen.queryByLabelText(/private key/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/BEGIN PRIVATE KEY/)).not.toBeInTheDocument();
  }, 15_000);

  it("starts a CA key import ceremony and hands the sealing to the operator's machine", async () => {
    const user = userEvent.setup();
    renderCAHierarchy();

    await user.selectOptions(await screen.findByLabelText("Key preparation path"), "keyimport");
    expect(screen.queryByLabelText("Signer handle")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Import existing CA" })).not.toBeInTheDocument();
    const rootPEM = "-----BEGIN CERTIFICATE-----\nEXISTINGROOT\n-----END CERTIFICATE-----";
    await paste(user, screen.getByLabelText("Existing CA chain PEM"), rootPEM);
    await user.click(screen.getByRole("button", { name: "Review CA import ceremony" }));
    await user.click(within(await screen.findByRole("dialog", { name: "Review CA ceremony" })).getByRole("button", { name: "Start reviewed ceremony" }));

    await waitFor(() =>
      expect(apiMock.createCACeremony).toHaveBeenCalledWith({
        operation: "import_ca_key",
        threshold: 0,
        certificate_pem: rootPEM,
        spec: expect.objectContaining({ common_name: "Imported Existing CA" }),
      }),
    );
    expect(await screen.findByDisplayValue("ceremony-key-import")).toBeInTheDocument();
    const steps = await screen.findByRole("region", { name: "Finish on your machine" });
    expect(within(steps).getByText(/ca authorities wrap-key --offer offer.json --key ca-key.pem/)).toBeInTheDocument();
    expect(within(steps).getByText(/--tenant-id "\$tenant_id" --signer-fingerprint "\$signer_fingerprint"/)).toBeInTheDocument();
    expect(within(steps).getByText(/directly from the trusted signer host/)).toBeInTheDocument();
    expect(within(steps).getByRole("button", { name: "Download import request" })).toBeInTheDocument();
    expect(screen.queryByLabelText(/private key/i)).not.toBeInTheDocument();
  }, 15_000);

  it("prepares a tenant-bound public CSR before accepting the externally signed CA chain", async () => {
    const user = userEvent.setup();
    apiMock.createCACeremony.mockResolvedValueOnce({
      id: "ceremony-existing-ca",
      purpose: "prepare-existing-ca:reviewed",
      threshold: 2,
      approvals: 0,
      status: "pending",
    });
    renderCAHierarchy();
    const issuerPEM = "-----BEGIN CERTIFICATE-----\nISSUER\n-----END CERTIFICATE-----";
    const signedChain = "-----BEGIN CERTIFICATE-----\nCHILD\n-----END CERTIFICATE-----\n" + issuerPEM;
    await paste(user, await screen.findByLabelText("External issuer chain PEM"), issuerPEM);
    await user.click(screen.getByRole("button", { name: "Review CA import ceremony" }));
    await user.click(within(await screen.findByRole("dialog", { name: "Review CA ceremony" })).getByRole("button", { name: "Start reviewed ceremony" }));
    await waitFor(() =>
      expect(apiMock.createCACeremony).toHaveBeenCalledWith(
        expect.objectContaining({
          operation: "prepare_existing_ca",
          certificate_pem: issuerPEM,
          threshold: 0,
        }),
      ),
    );
    await user.click(screen.getByRole("button", { name: "Create reviewed public CSR" }));
    await waitFor(() =>
      expect(apiMock.prepareExistingImportCSR).toHaveBeenCalledWith(
        expect.objectContaining({
          ceremony_id: "ceremony-existing-ca",
          certificate_pem: issuerPEM,
        }),
      ),
    );
    expect(((await screen.findByLabelText("Public CSR to sign externally")) as HTMLTextAreaElement).value).toContain("PUBLIC CSR");
    await paste(user, screen.getByLabelText("Signed child CA certificate plus issuer chain PEM"), signedChain);
    await user.click(screen.getByRole("button", { name: "Import existing CA" }));
    await waitFor(() =>
      expect(apiMock.importExistingCA).toHaveBeenCalledWith(
        expect.objectContaining({
          ceremony_id: "ceremony-existing-ca",
          signer_handle: "ca-hierarchy-ceremony-existing-ca",
          certificate_pem: signedChain,
        }),
      ),
    );
    expect(screen.queryByLabelText(/private key/i)).not.toBeInTheDocument();
  }, 15_000);

  it("surfaces issuer permission errors without hiding ceremony and custody actions", async () => {
    const user = userEvent.setup();
    apiMock.issuers.mockRejectedValueOnce(new ApiError(403, JSON.stringify({ detail: "missing issuers:read" })));
    renderCAHierarchy();

    expect(await screen.findByText("Permission denied")).toBeInTheDocument();
    expect(screen.getByText("missing issuers:read")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Start root ceremony" })).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "Key custody" }));
    expect(await screen.findByRole("button", { name: "Review generation plan" })).toBeInTheDocument();
  });

  it("traps focus in the issuer configuration dialog and returns focus to the opener", async () => {
    const user = userEvent.setup();
    renderCAHierarchy();

    const opener = await screen.findByRole("button", { name: "Configure ACME" });
    await user.click(opener);

    const dialog = await screen.findByRole("dialog", { name: "Configure ACME issuer" });
    const close = within(dialog).getByRole("button", { name: "Close issuer form" });
    const cancel = within(dialog).getByRole("button", { name: "Cancel" });

    expect(close).toHaveFocus();

    close.focus();
    await user.tab({ shift: true });
    expect(cancel).toHaveFocus();

    await user.tab();
    expect(close).toHaveFocus();

    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "Configure ACME issuer" })).not.toBeInTheDocument();
    expect(opener).toHaveFocus();
  });
  // The capability columns must resolve the AUTHORITY, not the issuer's
  // key type (epics R2 + B7).
  //
  // This is the test whose absence let a dead column ship. Both capability
  // cells looked their row up with `c.issuer === issuer.kind`, but Issuer.kind
  // is "x509_ca" | "ssh_ca" while the census is keyed by authority kind
  // ("letsencrypt", "digicert"). The two axes never intersect, so every row
  // rendered "Unknown — capability matrix unavailable" — telling the operator
  // the census was broken when the census was fine and the lookup was wrong.
  //
  // The bridge is the external-CA registry, where `type` IS the authority kind.
  it("shows each external issuer's real revocation and domain-validation capability", async () => {
    apiMock.externalCAs.mockResolvedValue([{ id: "iss-ssh", type: "digicert", name: "SSH CA", status: "available" }]);
    renderCAHierarchy();

    // DigiCert: no shipped revocation, no unattended DV — and both notes say
    // where to go instead, which is the whole point of a false row.
    expect(await screen.findByText("Revoke at the authority")).toBeInTheDocument();
    expect(screen.getByText("Revoke from the DigiCert console.")).toBeInTheDocument();
    expect(screen.getByText("Manual step")).toBeInTheDocument();
    expect(screen.getByText("Complete DCV in the DigiCert console.")).toBeInTheDocument();
    // The failure this replaces: the cell used to read "unavailable" for every
    // configured authority.
    expect(screen.queryByText(/capability matrix unavailable/i)).toBeNull();
  });

  it("uses the selected account's revocation capability, including two accounts of the same kind", async () => {
    apiMock.issuers.mockResolvedValue([
      { id: "native-ca", name: "Production", kind: "x509_ca", internal: false, chain: [] },
      { id: "legacy-ca", name: "Gateway", kind: "x509_ca", internal: false, chain: [] },
    ]);
    apiMock.externalCAs.mockResolvedValue([
      { id: "legacy-ca", name: "Production", type: "entrust", status: "available", revokes_managed_certificates: false },
      { id: "native-ca", name: "Production", type: "entrust", status: "available", revokes_managed_certificates: true },
    ]);
    apiMock.issuerCapabilities.mockResolvedValue({
      issuers: [{ issuer: "entrust", revoke: true, issue: true, renew: true, unattended_dv: false }],
      guidance: "",
    });
    renderCAHierarchy();
    // The connected CAs have their own table; these rows are the issuers'.
    const issuers = await screen.findByRole("table", { name: "Issuer list" });
    const native = await within(issuers).findByRole("row", { name: /Production/ });
    const legacy = await within(issuers).findByRole("row", { name: /Gateway/ });
    expect(within(native).getByText("trstctl can revoke here")).toBeInTheDocument();
    expect(within(legacy).getByText("Revoke at the authority")).toBeInTheDocument();
  });

  // An INTERNAL issuer is a third answer, not a missing one. trstctl is the CA,
  // so revocation runs through its own CRL/OCSP and there is no upstream
  // challenge to automate. Rendering "unknown" there would invite an operator
  // to go looking for a vendor console that does not exist.
  it("says internal authorities have no upstream vendor rather than reading unknown", async () => {
    apiMock.issuers.mockResolvedValue([
      {
        id: "iss-root",
        name: "Root CA",
        kind: "x509_ca",
        internal: true,
        chain: ["Root CA"],
        public_key: "-----BEGIN PUBLIC KEY-----ROOT-----END PUBLIC KEY-----",
      },
    ]);
    renderCAHierarchy();

    expect(await screen.findByText("trstctl issues and revokes this")).toBeInTheDocument();
    expect(screen.getByText("No domain validation")).toBeInTheDocument();
  });

  it("explains when the external CA registry is not enabled", async () => {
    apiMock.externalCAs.mockRejectedValue(
      new ApiError(503, JSON.stringify({ title: "Service Unavailable", status: 503, detail: "external CA registry is not enabled" })),
    );

    renderCAHierarchy();

    expect(await screen.findByText(/External CA registry is not connected/)).toBeInTheDocument();
    expect(screen.getByText("external CA registry is not enabled")).toBeInTheDocument();
    expect(screen.queryByText("External CA registry is unavailable")).not.toBeInTheDocument();
  });

  it("keeps a scoped refusal separate from a registry outage on the authorities overview", async () => {
    apiMock.externalCAs.mockRejectedValue(new ApiError(403, JSON.stringify({ status: 403, detail: "Insufficient issuer permissions" })));
    renderCAHierarchy();
    expect(await screen.findByText(/need permission to list external CAs/i)).toBeInTheDocument();
    expect(screen.queryByText("External CA registry is unavailable")).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Set up an external CA" })).not.toBeInTheDocument();
    expect(apiMock.externalCAs).toHaveBeenCalledOnce();
  });

  it("respects the server's issuer permission decision without making a second request", async () => {
    const runtime = externalCAUnavailableRuntime();
    const actions = runtime.items[0].actions;
    actions.unavailable = [];
    actions.denied.push("listExternalCAs");
    renderCAHierarchy("/ca-hierarchy", runtime);
    expect(await screen.findByText(/need permission to list external CAs/i)).toBeInTheDocument();
    expect(apiMock.externalCAs).not.toHaveBeenCalled();
    expect(screen.queryByText("External CA registry is unavailable")).not.toBeInTheDocument();
  });

  it("keeps provider failures visible when the detail mentions a disabled account", async () => {
    apiMock.externalCAs.mockRejectedValue(new ApiError(503, JSON.stringify({ status: 503, detail: "The provider account is disabled" })));
    renderCAHierarchy();
    expect(await screen.findByText("External CA registry is unavailable")).toBeInTheDocument();
    expect(screen.getByText("The provider account is disabled")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Set up an external CA" })).not.toBeInTheDocument();
  });

  it("uses runtime capability truth instead of probing an unavailable external CA service", async () => {
    renderCAHierarchy("/ca-hierarchy", externalCAUnavailableRuntime());

    expect(await screen.findByText("No external CA service is configured in this deployment.")).toBeInTheDocument();
    expect(screen.queryByText("External CA registry is unavailable")).not.toBeInTheDocument();
    expect(screen.getByText(/External CA registry is not connected/)).toBeInTheDocument();
    const guide = screen.getByRole("link", { name: "Set up an external CA" });
    expect(guide).toHaveAttribute("href", "/ca-hierarchy?tab=authorities");

    expect(apiMock.externalCAs).not.toHaveBeenCalled();
    expect(apiMock.issuers).toHaveBeenCalledTimes(1);
    expect(apiMock.caAuthorities).toHaveBeenCalledTimes(1);
  });

  it("withholds retirement controls when dependency evidence is missing and recovers on refresh", async () => {
    const user = userEvent.setup();
    apiMock.caAuthorities.mockResolvedValue({
      items: [
        {
          id: "ca-untracked",
          tenant_id: "tenant-1",
          common_name: "Superseded Root CA",
          kind: "root",
          status: "superseded",
          certificate_pem: "public certificate",
          signer_handle: "signer-handle-untracked",
          serial: "43",
          max_path_len: 1,
          created_at: "2026-08-12T00:00:00Z",
        },
      ],
    });
    apiMock.caRetirementChecklist
      .mockRejectedValueOnce(new ApiError(404, JSON.stringify({ status: 404, detail: "no dependency state is recorded for this key in this tenant" })))
      .mockResolvedValueOnce({
        key_id: "ca-untracked",
        blocked: true,
        accounted: 1,
        total: 2,
        outstanding: [{ kind: "credential", ref: "leaf-2", detail: "re-issue under the successor" }],
        guidance: "The isolated signer owns the final decision.",
      });

    renderCAHierarchy("/ca-hierarchy?tab=lifecycle");
    const panel = await screen.findByRole("region", { name: "Key retirement" });
    expect(await within(panel).findByRole("alert")).toHaveTextContent("Retirement evidence is unavailable. No destruction decision can be made.");
    expect(within(panel).queryByText(/Every dependent is accounted for/)).not.toBeInTheDocument();
    expect(within(panel).queryByRole("button", { name: "Irreversibly retire key" })).not.toBeInTheDocument();
    expect(within(panel).queryByLabelText("Final dependency epoch")).not.toBeInTheDocument();
    expect(apiMock.retireCAKey).not.toHaveBeenCalled();

    await user.click(within(panel).getByRole("button", { name: "Refresh retirement evidence" }));
    expect(await within(within(panel).getByRole("list")).findByText("leaf-2")).toBeInTheDocument();
    expect(within(panel).queryByRole("alert")).not.toBeInTheDocument();
    expect(within(panel).getByRole("button", { name: "Irreversibly retire key" })).toBeDisabled();
    expect(apiMock.caRetirementChecklist).toHaveBeenNthCalledWith(1, "ca-untracked");
    expect(apiMock.caRetirementChecklist).toHaveBeenNthCalledWith(2, "ca-untracked");
    expect(apiMock.retireCAKey).not.toHaveBeenCalled();
  });

  it("requires explicit confirmation, requests signer-gated retirement, and downloads the projected record", async () => {
    const user = userEvent.setup();
    apiMock.caAuthorities.mockResolvedValue({
      items: [
        {
          id: "ca-retired",
          tenant_id: "tenant-1",
          common_name: "Retired Root CA",
          kind: "root",
          status: "superseded",
          certificate_pem: "public certificate",
          signer_handle: "signer-handle-retired",
          serial: "42",
          max_path_len: 1,
          created_at: "2026-08-12T00:00:00Z",
        },
      ],
    });
    const signedRecord = JSON.stringify({
      commitment: { tenant_id: "tenant-1", stable_key_id: "ca-retired", final_epoch: 7 },
      signature: "offline-signature",
    });
    apiMock.caRetirementChecklist
      .mockResolvedValueOnce({
        key_id: "ca-retired",
        blocked: true,
        accounted: 1,
        total: 2,
        outstanding: [{ kind: "credential", ref: "leaf-2" }],
        guidance: "The isolated signer owns the final decision.",
      })
      .mockResolvedValueOnce({
        key_id: "ca-retired",
        blocked: false,
        accounted: 2,
        total: 2,
        outstanding: [],
        retirement_status: "destroyed",
        destruction_record: signedRecord,
        guidance: "The key was destroyed inside the isolated signer.",
      });

    renderCAHierarchy("/ca-hierarchy?tab=lifecycle");
    const panel = await screen.findByRole("region", { name: "Key retirement" });
    const retire = within(panel).getByRole("button", { name: "Irreversibly retire key" });
    expect(retire).toBeDisabled();
    await user.clear(within(panel).getByLabelText("Final dependency epoch"));
    await user.type(within(panel).getByLabelText("Final dependency epoch"), "7");
    await user.click(within(panel).getByLabelText("I understand this permanently destroys the signer-held key"));
    await user.click(retire);

    await waitFor(() =>
      expect(apiMock.retireCAKey).toHaveBeenCalledWith(
        "ca-retired",
        {
          final_epoch: 7,
          confirm_irreversible: true,
        },
        expect.any(String),
        { tenant_id: session.tenant_id, subject: session.subject },
      ),
    );
    const download = await within(panel).findByRole("link", { name: "Download offline-verifiable destruction record" });
    expect(download).toHaveAttribute("download", "trstctl-ca-key-ca-retired-destruction-record.json");
    expect(download.getAttribute("href")).toContain(encodeURIComponent("offline-signature"));
    expect(within(panel).getByText("destroyed")).toBeInTheDocument();
  });

  it.each([
    {
      kind: "expired requester",
      status: "active",
      keyOrigin: "requester",
      reason: "expired-requester-custody-external-use-risk-accepted",
      revocationEvent: "",
    },
    {
      kind: "revoked host",
      status: "revoked",
      keyOrigin: "host_agent",
      reason: "revoked-unserved-host-custody-external-use-risk-accepted",
      revocationEvent: "revoke-42",
    },
  ])(
    "reviews one exact $kind CA leaf, shows the custodian quorum, and releases only after approval",
    async ({ status, keyOrigin, reason, revocationEvent }) => {
      const user = userEvent.setup();
      const keyID = "00000000-0000-4000-8000-000000000041";
      const certID = "00000000-0000-4000-8000-000000000042";
      const ceremonyID = "00000000-0000-4000-8000-000000000043";
      const digest = "b".repeat(64);
      apiMock.caAuthorities.mockResolvedValue({
        items: [
          {
            id: keyID,
            tenant_id: "tenant-a",
            common_name: "Old Root",
            kind: "root",
            status: "superseded",
            signer_handle: "qa-signer",
            certificate_pem: "public",
            serial: "41",
            max_path_len: 1,
            created_at: "2026-01-01T00:00:00Z",
          },
        ],
      });
      apiMock.caRetirementChecklist.mockResolvedValue({
        key_id: keyID,
        blocked: true,
        accounted: 0,
        total: 1,
        outstanding: [{ kind: "credential", ref: certID }],
        guidance: "One leaf remains",
      });
      apiMock.getCertificate.mockResolvedValue({
        id: certID,
        tenant_id: "tenant-a",
        status,
        subject: "CN=old-leaf",
        fingerprint: digest,
        not_after: "2026-09-01T00:00:00Z",
        key_origin: keyOrigin,
      });
      const review = {
        key_id: keyID,
        certificate_id: certID,
        source_event_id: "mint-41",
        source_sequence: 41,
        serial: "41",
        certificate_sha256: digest,
        subject: "CN=old-leaf",
        not_after: "2026-09-01T00:00:00Z",
        reason,
        risk_accepted: true,
        ...(revocationEvent ? { revocation_event_id: revocationEvent, revocation_sequence: 42 } : {}),
      };
      apiMock.previewCACeremony.mockResolvedValue({
        capability: "F48",
        operation: "release_managed_ca_leaf",
        ready: true,
        approval_threshold: 2,
        request_fingerprint: "c".repeat(64),
        required_permission: "issuers:write",
        normalized_spec: { common_name: "", permitted_dns_domains: [], max_path_len: 0, extended_key_usages: [], ttl_seconds: 0, signature_algorithm: "" },
        changes: [],
        risks: [],
        verification_steps: [],
        sensitive_inputs: [],
        preview_writes: [],
        preview_external_effects: [],
        release_review: review,
      });
      apiMock.createCACeremony.mockResolvedValue({
        id: ceremonyID,
        tenant_id: "tenant-a",
        purpose: "exact-release",
        threshold: 2,
        approvals: 0,
        status: "pending",
        created_at: "2026-10-18T00:00:00Z",
        release_review: review,
      });
      apiMock.caCeremony.mockResolvedValue({
        id: ceremonyID,
        tenant_id: "tenant-a",
        purpose: "exact-release",
        threshold: 2,
        approvals: 2,
        status: "pending",
        created_at: "2026-10-18T00:00:00Z",
        release_review: review,
      });
      apiMock.releaseCAKeyDependent.mockResolvedValue({
        key_id: keyID,
        certificate_id: certID,
        ceremony_id: ceremonyID,
        release_event_id: "release-41",
        certificate_sha256: digest,
        status: "released",
      });

      renderCAHierarchy("/ca-hierarchy?tab=lifecycle");
      const release = await screen.findByRole("region", { name: "Release a CA leaf dependency" });
      expect(await within(release).findByText(digest)).toBeInTheDocument();
      await user.click(within(release).getByRole("checkbox"));
      await user.click(within(release).getByRole("button", { name: "Review exact release" }));
      await waitFor(() =>
        expect(apiMock.previewCACeremony).toHaveBeenCalledWith(
          expect.objectContaining({
            authority_id: keyID,
            dependent_id: certID,
            expected_certificate_sha256: digest,
            reason,
            risk_accepted: true,
            threshold: 0,
          }),
        ),
      );
      expect(screen.getByText("mint-41 · 41")).toBeInTheDocument();
      if (revocationEvent) expect(screen.getByText("revoke-42 · 42")).toBeInTheDocument();
      expect(screen.queryByText("Exact CA spec")).not.toBeInTheDocument();
      expect(screen.queryByText(/"common_name": ""/)).not.toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: "Start reviewed ceremony" }));
      await waitFor(() => expect(apiMock.createCACeremony).toHaveBeenCalledTimes(1));
      expect(within(release).getByText(ceremonyID, { exact: false })).toBeInTheDocument();
      expect(within(release).getByRole("button", { name: "Release approved dependency" })).toBeDisabled();
      await user.click(within(release).getByRole("button", { name: "Refresh approvals" }));
      await waitFor(() => expect(within(release).getByRole("button", { name: "Release approved dependency" })).toBeEnabled());
      await user.click(within(release).getByRole("button", { name: "Release approved dependency" }));
      await waitFor(() =>
        expect(apiMock.releaseCAKeyDependent).toHaveBeenCalledWith(keyID, {
          certificate_id: certID,
          expected_certificate_sha256: digest,
          ceremony_id: ceremonyID,
          reason,
          risk_accepted: true,
        }),
      );
      expect(await screen.findByText("release-41")).toBeInTheDocument();
    },
  );

  it("recovers only the exact failed retirement delivery after a reviewed one-attempt grant", async () => {
    const user = userEvent.setup();
    apiMock.caAuthorities.mockResolvedValue({
      items: [
        {
          id: "ca-retry",
          tenant_id: "tenant-1",
          common_name: "Superseded Root CA",
          kind: "root",
          status: "superseded",
          certificate_pem: "public certificate",
          signer_handle: "signer-handle-retry",
          serial: "43",
          max_path_len: 1,
          created_at: "2026-08-12T00:00:00Z",
        },
      ],
    });
    apiMock.caRetirementChecklist
      .mockResolvedValueOnce({
        key_id: "ca-retry",
        blocked: false,
        accounted: 1,
        total: 1,
        outstanding: [],
        command_event_id: "vdec-command-43",
        retirement_status: "pending",
        delivery_status: "failed",
        delivery_attempts: 10,
        recovery_action: "retry_delivery",
        guidance: "Delivery exhausted; review and grant one attempt.",
      })
      .mockResolvedValueOnce({
        key_id: "ca-retry",
        blocked: false,
        accounted: 1,
        total: 1,
        outstanding: [],
        command_event_id: "vdec-command-43",
        retirement_status: "pending",
        delivery_status: "pending",
        delivery_attempts: 10,
        delivery_attempt_limit: 11,
        guidance: "Signer delivery pending.",
      });
    apiMock.retryCAKeyRetirement.mockResolvedValue({
      key_id: "ca-retry",
      command_event_id: "vdec-command-43",
      grant_event_id: "grant-1",
      outbox_id: 2334,
      attempts_before: 10,
      attempt_limit: 11,
      status: "pending",
    });

    renderCAHierarchy("/ca-hierarchy?tab=lifecycle");
    const panel = await screen.findByRole("region", { name: "Key retirement" });
    const grant = await within(panel).findByRole("button", { name: "Grant one delivery attempt" });
    expect(within(panel).getByText("vdec-command-43")).toBeInTheDocument();
    expect(within(panel).getByText("failed (10)")).toBeInTheDocument();
    expect(within(panel).queryByRole("button", { name: "Irreversibly retire key" })).not.toBeInTheDocument();
    await user.click(grant);
    expect(await within(panel).findByText("Enter at least eight characters explaining the recovery decision.")).toBeInTheDocument();
    expect(apiMock.retryCAKeyRetirement).not.toHaveBeenCalled();
    await user.type(within(panel).getByRole("textbox", { name: /Reason for one more attempt/ }), "Local signer response was lost");
    await user.click(within(panel).getByLabelText("I understand this attempt may permanently destroy the signer-held key"));
    await user.click(grant);
    await waitFor(() =>
      expect(apiMock.retryCAKeyRetirement).toHaveBeenCalledWith("ca-retry", {
        command_event_id: "vdec-command-43",
        expected_attempts: 10,
        reason: "Local signer response was lost",
        confirm_irreversible: true,
      }),
    );
    expect(await within(panel).findByText("pending (10)")).toBeInTheDocument();
    expect(within(panel).queryByRole("button", { name: "Grant one delivery attempt" })).not.toBeInTheDocument();
  });

  it("starts a fresh reviewed retirement command when new dependency evidence makes the failed command stale", async () => {
    const user = userEvent.setup();
    apiMock.caAuthorities.mockResolvedValue({
      items: [
        {
          id: "ca-stale",
          tenant_id: "tenant-1",
          common_name: "Superseded Root CA",
          kind: "root",
          status: "superseded",
          certificate_pem: "public certificate",
          signer_handle: "signer-handle-stale",
          serial: "44",
          max_path_len: 1,
          created_at: "2026-08-12T00:00:00Z",
        },
      ],
    });
    apiMock.caRetirementChecklist.mockResolvedValue({
      key_id: "ca-stale",
      blocked: false,
      accounted: 4,
      total: 4,
      outstanding: [],
      command_event_id: "vdec-old-command",
      retirement_status: "pending",
      final_epoch: 7,
      delivery_status: "failed",
      delivery_attempts: 10,
      delivery_attempt_limit: 10,
      recovery_action: "fresh_command",
      guidance: "The old command froze older evidence; start a fresh command.",
    });
    apiMock.retireCAKey.mockResolvedValue({ key_id: "ca-stale", command_event_id: "vdec-new-command", status: "pending", ledger_position: 50, final_epoch: 7 });

    renderCAHierarchy("/ca-hierarchy?tab=lifecycle");
    const panel = await screen.findByRole("region", { name: "Key retirement" });
    expect(within(panel).queryByRole("button", { name: "Grant one delivery attempt" })).not.toBeInTheDocument();
    expect(within(panel).getByLabelText("Final dependency epoch")).toHaveValue(7);
    const fresh = within(panel).getByRole("button", { name: "Start fresh retirement command" });
    expect(fresh).toBeDisabled();
    await user.click(within(panel).getByLabelText("I understand this permanently destroys the signer-held key"));
    await user.click(fresh);
    await waitFor(() =>
      expect(apiMock.retireCAKey).toHaveBeenCalledWith(
        "ca-stale",
        {
          final_epoch: 7,
          confirm_irreversible: true,
        },
        expect.any(String),
        { tenant_id: session.tenant_id, subject: session.subject },
      ),
    );
    expect(apiMock.retryCAKeyRetirement).not.toHaveBeenCalled();
  });
});
