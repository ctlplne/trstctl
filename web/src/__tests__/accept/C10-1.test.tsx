import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ToastProvider } from "@/components/ToastProvider";
import { AppQueryProvider } from "@/lib/query";
import { ApiError, type Issuer } from "@/lib/api";
import { CAHierarchy } from "@/pages/CAHierarchy";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    issuers: vi.fn(),
    createIssuer: vi.fn(),
    externalCAs: vi.fn(),
    checkExternalCA: vi.fn(),
    caDiscoveryInventory: vi.fn(),
    profiles: vi.fn(),
    createCACeremony: vi.fn(),
    approveCACeremony: vi.fn(),
    generateManagedKey: vi.fn(),
    rotateManagedKey: vi.fn(),
    revokeManagedKey: vi.fn(),
    zeroizeManagedKey: vi.fn(),
    managedKeyCustody: vi.fn(),
    caAuthorities: vi.fn(),
    edgeSegmentPolicies: vi.fn(),
    edgeDelegations: vi.fn(),
  },
}));

const auth = vi.hoisted(() => ({ tenant: "22222222-2222-4222-8222-222222222222" }));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user: { tenant_id: auth.tenant, subject: "eval-admin" } }) }));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: apiMock };
});

const caChain = "-----BEGIN CERTIFICATE-----\nMIIBexample\n-----END CERTIFICATE-----";

function issuer(partial: Partial<Issuer>): Issuer {
  return {
    id: "iss-1",
    name: "Issuer",
    kind: "x509_ca",
    internal: false,
    chain: [caChain],
    ...partial,
  };
}

function renderCAHierarchy() {
  return render(
    <MemoryRouter>
      <AppQueryProvider>
        <ToastProvider>
          <CAHierarchy />
        </ToastProvider>
      </AppQueryProvider>
    </MemoryRouter>,
  );
}

describe("C10-1 issuer catalog and connection tests", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.caAuthorities.mockResolvedValue({ items: [] });
    apiMock.edgeSegmentPolicies.mockResolvedValue({ items: [], guidance: "" });
    apiMock.edgeDelegations.mockResolvedValue({ items: [], guidance: "" });
    apiMock.issuers.mockResolvedValue([
      issuer({ id: "acme-prod", name: "Production ACME" }),
      issuer({ id: "missing-upstream", name: "Unregistered External" }),
    ]);
    apiMock.profiles.mockResolvedValue([]);
    apiMock.caDiscoveryInventory.mockResolvedValue({
      items: [],
      summary: {
        public_count: 0,
        private_count: 0,
        external_registry_count: 0,
        authority_count: 0,
      },
    });
    apiMock.externalCAs.mockResolvedValue([{ id: "acme-prod", name: "ACME", type: "ACME", status: "available" }]);
    apiMock.checkExternalCA.mockResolvedValue({ id: "acme-prod", ok: true, checked_at: "2026-10-01T00:00:00Z", steps: [] });
    apiMock.createIssuer.mockResolvedValue(issuer({ id: "created-acme", name: "Created ACME" }));
    apiMock.createCACeremony.mockResolvedValue({
      id: "ceremony-root-1",
      tenant_id: "tenant-1",
      purpose: "create_root:Trust Root CA",
      threshold: 2,
      status: "pending",
      approvals: 1,
      opener: "ra@example.test",
      created_at: "2026-06-26T14:00:00Z",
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
    apiMock.rotateManagedKey.mockResolvedValue({ key_id: "kms/root-1", algorithm: "ECDSA-P256", version: 2, state: "active", public_der: "ROTATEDDER" });
    apiMock.revokeManagedKey.mockResolvedValue({ key_id: "kms/root-1", algorithm: "ECDSA-P256", version: 2, state: "revoked", public_der: "ROTATEDDER" });
    apiMock.zeroizeManagedKey.mockResolvedValue({ key_id: "kms/root-1", algorithm: "ECDSA-P256", version: 2, state: "deletion_pending" });
    apiMock.managedKeyCustody.mockResolvedValue({ enabled: false, lifecycle_attached: false, configured_provider: "", providers: [], blockers: [] });
  });

  it.each(["", "tenant-a", "00000000-0000-0000-0000-000000000000"])("withholds Vault configuration for an invalid workspace ID %s", async (tenant) => {
    const previous = auth.tenant;
    try {
      auth.tenant = tenant;
      const user = userEvent.setup();
      renderCAHierarchy();
      await user.click(await screen.findByRole("button", { name: "Configure Vault PKI" }));
      const panel = within(await screen.findByRole("dialog", { name: "Configure Vault PKI issuer" }));
      expect(panel.getByText(/Could not verify the workspace ID/)).toBeInTheDocument();
      expect(panel.queryByTestId("vault-operator-config")).not.toBeInTheDocument();
      expect(panel.queryByRole("button", { name: "Copy Vault configuration" })).not.toBeInTheDocument();
      expect(apiMock.createIssuer).not.toHaveBeenCalled();
    } finally {
      auth.tenant = previous;
    }
  });

  it("keeps Vault integration setup operator-owned instead of collecting discarded credentials", async () => {
    const user = userEvent.setup();
    apiMock.externalCAs.mockRejectedValue(new ApiError(503, JSON.stringify({ detail: "external CA registry is not enabled" })));
    renderCAHierarchy();
    await user.click(await screen.findByRole("button", { name: "Configure Vault PKI" }));
    const dialog = await screen.findByRole("dialog", { name: "Configure Vault PKI issuer" });
    expect(within(dialog).queryByLabelText("Vault Token")).not.toBeInTheDocument();
    expect(within(dialog).queryByLabelText("Vault Address")).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: "Create issuer" })).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: "Record public CA metadata only" })).not.toBeInTheDocument();
    expect(within(dialog).getByText(/control-plane operator configures/)).toBeInTheDocument();
    expect(within(dialog).getByText(/server JSON configuration selected at startup/)).toBeInTheDocument();
    expect(within(dialog).getByText(/TRSTCTL_CONFIG_FILE=.*trstctl --check-config --expect-external-ca vault-prod/, { selector: "code" })).toBeVisible();
    expect(within(dialog).getByTestId("vault-operator-config")).toHaveTextContent('"not_before_duration": "30s"');
    expect(within(dialog).getByText(/Match not_before_duration to the Vault role/)).toBeVisible();
    expect(within(dialog).getAllByText(/configuration reference/).length).toBeGreaterThan(0);
    const example = within(dialog).getByRole("group", { name: "Vault configuration example" });
    const copy = within(dialog).getByRole("button", { name: "Copy Vault configuration" });
    copy.focus();
    await user.tab({ shift: true });
    expect(example).toHaveFocus();
    await user.tab();
    expect(copy).toHaveFocus();
    const config = JSON.parse(within(dialog).getByTestId("vault-operator-config").textContent ?? "");
    expect(config.external_cas[0]).toMatchObject({ type: "vaultpki", mount: "pki", role: "web-certs", bearer_token_ref: "file:/run/secrets/vault-token" });
    expect(config.external_cas[0].tenant_id).toBe(auth.tenant);
    expect(JSON.stringify(config)).not.toContain("11111111-1111-4111-8111-111111111111");
    await user.click(within(dialog).getByRole("button", { name: "Copy Vault configuration" }));
    expect(JSON.parse(await navigator.clipboard.readText())).toEqual(config);
    const rejected = vi.spyOn(navigator.clipboard, "writeText").mockRejectedValueOnce(new Error("Clipboard blocked"));
    try {
      await user.click(within(dialog).getByRole("button", { name: "Copy Vault configuration" }));
      expect(await within(dialog).findByText(/Could not access the clipboard/)).toBeInTheDocument();
      expect(within(dialog).queryByText(/Configuration copied/)).not.toBeInTheDocument();
      expect(JSON.parse(within(dialog).getByTestId("vault-operator-config").textContent ?? "")).toEqual(config);
    } finally {
      rejected.mockRestore();
    }
    expect(config.external_cas[0].network).toMatchObject({
      root_ca_file: "/etc/trstctl/vault-server-ca.pem",
      allow_private_endpoint: true,
      private_egress_cidrs: ["10.40.0.15/32"],
    });
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(apiMock.createIssuer).not.toHaveBeenCalled();
  });

  it("routes local setup into the existing protected authority workflow", async () => {
    const user = userEvent.setup();
    renderCAHierarchy();
    await user.click(await screen.findByRole("button", { name: "Configure Local CA" }));
    const setup = await screen.findByRole("dialog", { name: "Configure Local CA issuer" });
    expect(within(setup).queryByRole("textbox")).not.toBeInTheDocument();
    expect(within(setup).getByText(/key ceremony and approvals/)).toBeInTheDocument();
    await user.click(within(setup).getByRole("button", { name: "Create root CA" }));
    expect(await screen.findByRole("dialog", { name: "Create root CA" })).toBeInTheDocument();
    expect(apiMock.createIssuer).not.toHaveBeenCalled();
    expect(apiMock.createCACeremony).not.toHaveBeenCalled();
  });

  it("keeps external setup effect-free and retains upstream status probes", async () => {
    const user = userEvent.setup();
    renderCAHierarchy();

    const catalog = await screen.findByRole("region", { name: "Issuer catalog" });
    expect(within(catalog).getByText("ACME")).toBeInTheDocument();
    expect(within(catalog).getByText("Vault PKI")).toBeInTheDocument();
    expect(within(catalog).getByText("DigiCert CertCentral")).toBeInTheDocument();

    await user.click(within(catalog).getByRole("button", { name: "Configure ACME" }));

    const dialog = await screen.findByRole("dialog", { name: "Configure ACME issuer" });
    // The dialog makes a settings example from addresses and names. It takes no secret.
    expect(within(dialog).getByLabelText("ACME directory URL")).toBeInTheDocument();
    expect(dialog.querySelector('input[type="password"]')).toBeNull();
    expect(within(dialog).queryByLabelText("EAB HMAC Key")).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(apiMock.createIssuer).not.toHaveBeenCalled();

    await user.click(await screen.findByRole("button", { name: "Test connection Production ACME" }));
    expect(await screen.findByText("Production ACME: connection passed")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Test connection Unregistered External" }));
    expect(await screen.findByText("Unregistered External: connection failed")).toBeInTheDocument();

    apiMock.externalCAs.mockRejectedValueOnce(new ApiError(503, JSON.stringify({ detail: "external CA registry is not enabled" })));
    await user.click(screen.getByRole("button", { name: "Test connection Production ACME" }));
    expect(await screen.findByText(/external CA registry is not enabled/)).toBeInTheDocument();
  });
});
