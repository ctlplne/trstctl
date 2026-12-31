import { ApiError } from "@/lib/api";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { IntlProvider } from "@/i18n/I18nProvider";
import { Connectors } from "@/pages/Connectors";
import { AppQueryProvider } from "@/lib/query";
import { ToastProvider } from "@/components/ToastProvider";
import { repeatedRegionNames } from "./support/regions";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    agentPage: vi.fn(),
    connectorCatalog: vi.fn(),
    connectorTargets: vi.fn(),
    connectorTarget: vi.fn(),
    identities: vi.fn(),
    identityPage: vi.fn(),
    getIdentity: vi.fn(),
    owners: vi.fn(),
    externalCAs: vi.fn(),
    caAuthorities: vi.fn(),
    profiles: vi.fn(),
    createConnectorTarget: vi.fn(),
    previewEndpointBinding: vi.fn(),
    createEndpointBinding: vi.fn(),
    requestEndpointRecoveryCheck: vi.fn(),
    verificationSuggestions: vi.fn(),
    confirmVerificationAddress: vi.fn(),
    bindIdentityConnectorTarget: vi.fn(),
    testConnectorTarget: vi.fn(),
    deployConnectorTarget: vi.fn(),
    rollbackConnectorTarget: vi.fn(),
    connectorDeliveries: vi.fn(),
    connectorDelivery: vi.fn(),
    outboxCircuits: vi.fn(),
    endpointVerifications: vi.fn(),
    endpointKeyCustody: vi.fn(),
  },
}));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: apiMock };
});

function renderConnectors(timeZone?: string) {
  return render(
    <MemoryRouter>
      <ToastProvider>
        <AppQueryProvider>
          {timeZone ? (
            <IntlProvider initialLocale="en-US" initialTimeZone={timeZone}>
              <Connectors />
            </IntlProvider>
          ) : (
            <Connectors />
          )}
        </AppQueryProvider>
      </ToastProvider>
    </MemoryRouter>,
  );
}

const predecessorFingerprint = "ab01".repeat(16);
function readyHostTarget(identityId: string) {
  return {
    id: "target-1",
    tenant_id: "tenant-1",
    enabled: true,
    revision_id: "target-revision",
    rollback_readiness: { model: "host", identity_id: identityId, ready: true, predecessor_fingerprint: predecessorFingerprint },
    renewal_paused_identities: [],
  };
}

describe("connector deployment disclosure surface", () => {
  beforeEach(() => {
    window.localStorage.clear();
    apiMock.agentPage.mockReset().mockResolvedValue({ agents: [] });
    apiMock.verificationSuggestions.mockReset().mockResolvedValue({ target_id: "target-1", target_revision: "rev-1", suggestions: [], note: "" });
    apiMock.identityPage.mockReset().mockImplementation(async () => ({ items: await apiMock.identities() }));
    apiMock.getIdentity.mockReset().mockImplementation(async (id: string) => (await apiMock.identities()).find((item: { id: string }) => item.id === id));
    apiMock.connectorCatalog.mockReset().mockResolvedValue({
      items: [
        {
          name: "nginx",
          kind: "file/process",
          delivery_mode: "native registry, signed plugin, or receipt",
          rollback: "receipt:rollback-nginx-2026-06-26",
          executes_rollback: true,
        },
        {
          name: "f5",
          kind: "appliance",
          delivery_mode: "native registry, signed plugin, or receipt",
          rollback: "restore previous Client SSL profile binding",
        },
        {
          name: "netscaler",
          kind: "appliance",
          delivery_mode: "native registry, signed plugin, or receipt",
          rollback: "bind previous certKey to the service group",
        },
        {
          name: "a10",
          kind: "appliance",
          delivery_mode: "native registry, signed plugin, or receipt",
          rollback: "restore previous client-SSL template certificate/key binding",
        },
        {
          name: "kemp",
          kind: "appliance",
          delivery_mode: "native registry, signed plugin, or receipt",
          rollback: "rebind virtual service to previous certificate object",
        },
        {
          name: "postgresql",
          kind: "database",
          delivery_mode: "native registry, signed plugin, or receipt",
          rollback: "restore previous server certificate/key files",
        },
        {
          name: "mysql",
          kind: "database",
          delivery_mode: "native registry, signed plugin, or receipt",
          rollback: "restore previous server certificate/key files",
        },
        {
          name: "rabbitmq",
          kind: "messaging",
          delivery_mode: "native registry, signed plugin, or receipt",
          rollback: "restore previous broker certificate/key files",
        },
        {
          name: "elasticsearch",
          kind: "search",
          delivery_mode: "native registry, signed plugin, or receipt",
          rollback: "restore previous watched HTTP TLS files",
        },
        {
          name: "tomcat",
          kind: "application-server",
          delivery_mode: "native registry, signed plugin, or receipt",
          rollback: "restore previous connector certificate/key files",
        },
      ],
      relay_plugins: [
        {
          agent_id: "11111111-1111-1111-1111-111111111111",
          agent_name: "relay-plant-7",
          agent_status: "active",
          reported_at: "2026-08-12T18:30:00Z",
          signer_fingerprint: `sha256:${"b".repeat(64)}`,
          signature_verified: true,
          metadata_only: true,
          plugins: [
            {
              name: "partner-f5",
              digest: `sha256:${"a".repeat(64)}`,
              publisher: `sha256:${"c".repeat(64)}`,
              execution_context: "network_relay_wasm",
              grants: [{ capability: "net.dial", constraints: ["appliance.internal:443"] }],
              module: {
                version: "1.2.0",
                state: "loaded",
                host_api_min: 1,
                host_api_max: 1,
                actions: ["deploy", "readback", "test"],
                idempotency: "create-new",
                revocation: "delete",
                credentials: ["bearer"],
                inputs: [{ name: "partition", type: "string", required: true, secret: false }],
                memory_pages: 1024,
                timeout_ms: 10000,
                pending_permissions: [],
                health: { calls: 4, failures: 1, consecutive_failures: 0, last_failure: "timeout" },
              },
            },
            {
              name: "partner-fw",
              digest: `sha256:${"d".repeat(64)}`,
              publisher: `sha256:${"c".repeat(64)}`,
              execution_context: "network_relay_wasm",
              grants: [],
              module: {
                version: "2.0.0",
                state: "awaiting-approval",
                host_api_min: 1,
                host_api_max: 1,
                actions: ["deploy"],
                idempotency: "replace-by-name",
                revocation: "none",
                credentials: [],
                inputs: [],
                memory_pages: 1024,
                timeout_ms: 30000,
                pending_permissions: ["capability net.http"],
                state_reason: "no approval on this relay",
                health: { calls: 0, failures: 0, consecutive_failures: 0 },
              },
            },
          ],
        },
      ],
    });
    apiMock.connectorTarget.mockReset().mockResolvedValue(readyHostTarget("identity-1"));
    apiMock.connectorTargets.mockReset().mockResolvedValue({
      items: [
        {
          id: "target-1",
          tenant_id: "tenant-1",
          name: "edge/prod/payments",
          connector: "nginx",
          revision_id: "target-revision",
          config: { credential_ref: "secret://connectors/nginx", verify_server_name: "payments.example.test" },
          enabled: true,
          created_at: "2026-06-20T00:00:00Z",
        },
      ],
    });
    apiMock.identities.mockReset().mockResolvedValue([
      {
        id: "identity-1",
        tenant_id: "tenant-1",
        name: "payments.example.test",
        kind: "x509_certificate",
        owner_id: "owner-1",
        status: "issued",
        attributes: {},
        created_at: "2026-06-20T00:00:00Z",
      },
    ]);
    apiMock.owners.mockReset().mockResolvedValue([
      {
        id: "owner-1",
        tenant_id: "tenant-1",
        name: "Payments platform",
        kind: "team",
        escalation_chain: [],
        ownership_attested: true,
        ownership_complete: true,
        ownership_current: true,
      },
    ]);
    apiMock.externalCAs.mockReset().mockResolvedValue([{ id: "corporate-digicert", name: "Corporate DigiCert", type: "digicert", status: "available" }]);
    apiMock.caAuthorities.mockReset().mockResolvedValue({ items: [] });
    apiMock.profiles.mockReset().mockResolvedValue([
      { id: "profile-1", name: "payments-tls", version: 3, active: true },
      { id: "profile-old", name: "payments-tls", version: 2, active: false },
    ]);
    apiMock.createConnectorTarget.mockReset().mockResolvedValue({
      id: "target-created",
      tenant_id: "tenant-1",
      name: "edge/prod/payments",
      connector: "nginx",
      config: {},
      enabled: false,
      created_at: "2026-06-20T00:00:00Z",
    });
    apiMock.previewEndpointBinding.mockReset().mockResolvedValue({
      capability: "F7",
      ready: true,
      effect_free: true,
      request_fingerprint: "sha256:exact-endpoint-plan",
      owner_id: "owner-1",
      identity_name: "payments.example.test",
      issuer: { source: "external", id: "corporate-digicert", name: "Corporate DigiCert", type: "digicert", availability: "available" },
      target: {
        id: "target-1",
        name: "edge/prod/payments",
        connector: "nginx",
        config: { credential_ref: "secret://connectors/nginx" },
        enabled: true,
        revision: "sha256:target-revision",
      },
      custody: {
        key_origin: "host_agent",
        private_key_enters_control_plane: false,
        detail: "The host creates the private key; only its CSR enters the control plane.",
      },
      changes: ["Create one x509 identity owned by Payments platform."],
      queued_lifecycle_intents: ["ca.issue", "connector.deploy"],
      recovery_steps: ["Restore the proven predecessor bundle."],
      verification_steps: ["Read the certificate back from the endpoint."],
      preview_writes: [],
      preview_external_effects: [],
    });
    apiMock.createEndpointBinding.mockReset().mockResolvedValue({
      identity: { id: "identity-bound", name: "payments.example.test", status: "issued" },
      target: { id: "target-1", name: "edge/prod/payments", connector: "nginx" },
      issuer: { source: "external", id: "corporate-digicert", name: "Corporate DigiCert", type: "digicert", availability: "available" },
      preview_fingerprint: "sha256:exact-endpoint-plan",
      queued_lifecycle_intents: ["ca.issue", "connector.deploy"],
      renewal_intent: "ca.renew",
    });
    apiMock.bindIdentityConnectorTarget.mockReset().mockResolvedValue({ id: "identity-1", status: "issued" });
    apiMock.testConnectorTarget.mockReset().mockResolvedValue({
      id: "preview-1",
      destination: "connector.test",
      connector: "nginx",
      target: "edge/prod/payments",
      status: "dry_run_planned",
      detail:
        "target path is ready for a future credential-bearing action. That action would: replace the certificate files; reload nginx. This target preview does not check whether a selected identity can supply fresh key material",
      idempotency_key: "connector-test:target-1:preview-1",
    });
    apiMock.deployConnectorTarget.mockReset().mockResolvedValue({ id: "identity-1", status: "deployed" });
    apiMock.rollbackConnectorTarget.mockReset().mockResolvedValue({
      id: "rollback-1",
      destination: "connector.rollback",
      connector: "nginx",
      target: "edge/prod/payments",
      status: "rollback_queued",
      detail: "the host agent will restore the encrypted predecessor bundle and verify the listener",
    });
    apiMock.connectorDelivery.mockReset().mockImplementation(() => apiMock.rollbackConnectorTarget.getMockImplementation()?.());
    apiMock.connectorDeliveries.mockReset().mockResolvedValue({
      items: [
        {
          id: "receipt-1",
          tenant_id: "tenant-1",
          identity_id: "identity-1",
          destination: "connector.deploy",
          connector: "nginx",
          target: "edge/prod/payments",
          fingerprint: "sha256:served-receipt",
          status: "delivered",
          attempts: 1,
          reason: "",
          detail: "signed plugin accepted the delivery",
          rollback_ref: "receipt:rollback-nginx-2026-06-26",
          idempotency_key: "event-1",
          created_at: "2026-06-20T00:00:00Z",
          updated_at: "2026-06-20T00:00:00Z",
        },
      ],
    });
    apiMock.outboxCircuits.mockReset().mockResolvedValue({ items: [] });
    apiMock.endpointKeyCustody.mockReset().mockResolvedValue({ items: [], summary: { host_generated: 0, targets: 0, migrated_percent: 0 } });
    apiMock.endpointVerifications.mockReset().mockResolvedValue({
      guidance: "",
      summary: { endpoints: 1, verified: 1, diverged: 0, unreachable: 0, not_checked: 0 },
      items: [
        {
          endpoint_id: "target-1",
          address: "edge-1.internal:443",
          vantage: "local",
          status: "verified",
          checked_sans: true,
          checked_chain: true,
          agent_common_name: "host-agent-edge-1",
          detail: "listener serves the deployed certificate",
          last_checked_at: "2026-06-20T00:01:00Z",
        },
      ],
    });
  });

  it("X3-L1 shows each replaced endpoint's wire evidence: waiting, seen or not seen", async () => {
    const row = (endpoint: string, address: string, extra: Record<string, unknown>) => ({
      endpoint_id: endpoint,
      address,
      vantage: "local",
      status: "verified",
      checked_sans: true,
      checked_chain: true,
      last_checked_at: "2026-11-12T10:00:00Z",
      last_good_at: "2026-11-12T10:00:00Z",
      ...extra,
    });
    apiMock.endpointVerifications.mockReset().mockResolvedValue({
      guidance: "",
      summary: { endpoints: 4, verified: 4, diverged: 0, unreachable: 0, not_checked: 0 },
      items: [
        row("t-seen", "seen.internal:443", {
          traffic: "observed",
          replaced_at: "2026-11-12T09:00:00Z",
          replaced_fingerprint: "aa",
          traffic_observed_at: "2026-11-12T09:05:00Z",
          traffic_finding_id: "f-1",
        }),
        row("t-quiet", "quiet.internal:443", { traffic: "unobserved", replaced_at: "2026-11-12T08:00:00Z", traffic_unobserved_since: "2026-11-12T08:15:00Z" }),
        row("t-wait", "wait.internal:443", { traffic: "awaiting", replaced_at: "2026-11-12T09:50:00Z" }),
        row("t-same", "same.internal:443", {}),
      ],
    });
    const user = userEvent.setup();
    renderConnectors();
    expect(await screen.findByRole("heading", { name: "Where credentials are installed" })).toBeInTheDocument();
    await user.click(screen.getByText("Health, retries, and rollback", { exact: true }));
    const table = await screen.findByRole("table", { name: "Observed endpoint identity by vantage" });
    expect(within(table).getByRole("columnheader", { name: "Wire evidence" })).toBeInTheDocument();
    const cells = (address: string) => (within(table).getByText(address).closest("tr") as HTMLTableRowElement).textContent ?? "";
    expect(cells("seen.internal:443")).toMatch(/New connections seen/);
    expect(cells("quiet.internal:443")).toMatch(/No new connections seen since/);
    expect(cells("wait.internal:443")).toMatch(/Waiting for new connections since/);
    expect(cells("same.internal:443")).toMatch(/Not replaced/);
  });

  it("A122 names the appliance as the key generator for a target whose appliance makes its own key", async () => {
    apiMock.endpointKeyCustody.mockReset().mockResolvedValue({
      guidance: "",
      items: [
        {
          target_id: "target-ns",
          name: "edge-vip",
          connector: "netscaler",
          executor: "agent",
          origin: "appliance",
          key_bytes_leave_control_plane: false,
          enabled: true,
          detail: "Keys for this target are generated on the appliance through its management API.",
        },
        {
          target_id: "target-web",
          name: "web-01",
          connector: "nginx",
          executor: "agent",
          origin: "host_agent",
          key_bytes_leave_control_plane: false,
          enabled: true,
          detail: "Keys for this target are generated on the host that serves them.",
        },
        {
          target_id: "target-kemp",
          name: "kemp-vip",
          connector: "kemp",
          executor: "control_plane",
          origin: "control_plane",
          key_bytes_leave_control_plane: true,
          enabled: true,
          detail: "Keys for this target are generated by the control plane.",
        },
      ],
      summary: { targets: 3, host_generated: 1, appliance_generated: 1, control_plane_generated: 1, migrated_percent: 66 },
    });
    const user = userEvent.setup();
    renderConnectors();
    expect(await screen.findByRole("heading", { name: "Where credentials are installed" })).toBeInTheDocument();
    await user.click(screen.getByText("Health, retries, and rollback", { exact: true }));
    const table = await screen.findByRole("table", { name: "Deployment targets and where their private keys are generated" });
    const row = (name: string) => within(table).getByText(name).closest("tr") as HTMLTableRowElement;
    expect(within(row("edge-vip")).getByText("Appliance")).toBeInTheDocument();
    expect(within(row("edge-vip")).queryByText("Host agent")).not.toBeInTheDocument();
    expect(within(row("web-01")).getByText("Host agent")).toBeInTheDocument();
    expect(within(row("kemp-vip")).getByText("Control plane")).toBeInTheDocument();
    expect(screen.getByText("2 of 3 targets generate keys on the host or appliance that uses them (66%).")).toBeInTheDocument();
  });

  it("adds a host only after reviewing the same pool, issuer and separately generated key", async () => {
    const user = userEvent.setup();
    const original = {
      id: "orders-source",
      kind: "x509_certificate",
      name: "payments.example.test",
      owner_id: "owner-1",
      status: "deployed",
      attributes: {
        deployment_target_id: "first-destination",
        target: "first server",
        issuing_authority_source: "external",
        issuing_authority_id: "corporate-digicert",
        profile_name: "payments-tls",
      },
    };
    apiMock.identities.mockResolvedValue([original]);
    const base = await apiMock.previewEndpointBinding.getMockImplementation()?.();
    apiMock.previewEndpointBinding
      .mockResolvedValueOnce({ ...base, pool_identity_id: "another" })
      .mockResolvedValueOnce({ ...base, pool_identity_id: original.id });
    renderConnectors();
    await user.click(await screen.findByText("Destinations and safe actions", { exact: true }));
    await user.selectOptions(await screen.findByLabelText("Certificate action"), "pool");
    await user.selectOptions(screen.getByLabelText("Destination"), "target-1");
    await user.selectOptions(await screen.findByLabelText("First server"), original.id);
    apiMock.getIdentity.mockImplementation(async (id: string) =>
      id === original.id
        ? original
        : {
            ...original,
            id: "identity-bound",
            attributes: { ...original.attributes, deployment_target_id: "target-1", endpoint_pool_identity_id: original.id },
          },
    );
    await user.type(screen.getByLabelText("Enrollment reason"), "add the payment server");
    await user.click(screen.getByRole("button", { name: "Choose CA" }));
    expect(await screen.findByLabelText("Issuing CA")).toHaveValue("external:corporate-digicert");
    expect(screen.getByLabelText("Certificate profile")).toHaveValue("payments-tls");
    await user.click(screen.getByRole("button", { name: "Build safe preview" }));
    await screen.findByText(/preview did not confirm the selected pool/i);
    expect(apiMock.createEndpointBinding).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Build safe preview" }));
    await user.click(await screen.findByRole("button", { name: "Authorize issuance and deployment" }));
    const submitted = apiMock.createEndpointBinding.mock.calls[0][0];
    expect(submitted).toMatchObject({
      pool_identity_id: original.id,
      owner_id: "owner-1",
      profile_name: "payments-tls",
      issuer: { source: "external", id: "corporate-digicert" },
      target_id: "target-1",
      identity_name: original.name,
      preview_fingerprint: base.request_fingerprint,
    });
    expect(submitted).not.toHaveProperty("replace_identity_id");
    expect(apiMock.previewEndpointBinding.mock.calls[1][0]).toEqual({ ...submitted, preview_fingerprint: undefined });
    await user.click(await screen.findByRole("button", { name: "Add another server" }));
    expect(await screen.findByLabelText("Certificate action")).toHaveValue("pool");
    expect(screen.getByLabelText("Destination")).toHaveValue("");
    expect(screen.getByLabelText("Enrollment reason")).toHaveValue("");
    expect(screen.getByLabelText("First server")).toHaveValue("");
    expect(within(screen.getByLabelText("First server")).queryByRole("option", { name: /identity-bound/ })).not.toBeInTheDocument();
    expect(apiMock.createEndpointBinding).toHaveBeenCalledTimes(1);
  });

  it("shows receipt activity timestamps beside each delivery", async () => {
    const user = userEvent.setup();
    renderConnectors();
    expect(await screen.findByRole("heading", { name: "Where credentials are installed" })).toBeInTheDocument();
    await user.click(screen.getByText("Health, retries, and rollback", { exact: true }));
    const table = await screen.findByRole("table", { name: "Loaded connector delivery receipts" });
    expect(within(table).getByRole("columnheader", { name: "Updated" })).toBeInTheDocument();
    const time = table.querySelector("tbody time");
    expect(time).toHaveAttribute("dateTime", "2026-06-20T00:00:00Z");
    expect(time).not.toHaveTextContent(/^$/);
    expect(within(table).getByRole("button", { name: "Details" })).toBeInTheDocument();
  });

  it("keeps listener checks, delivery rows and details on the same local date across UTC midnight", async () => {
    const user = userEvent.setup();
    renderConnectors("America/New_York");
    await user.click(await screen.findByText("Health, retries, and rollback", { exact: true }));
    const table = await screen.findByRole("table", { name: "Loaded connector delivery receipts" });
    expect(await screen.findByText(/^Jun 19, 2026, 8:01 PM \S+$/)).toBeInTheDocument();
    const time = table.querySelector("tbody time");
    expect(time).toHaveAttribute("dateTime", "2026-06-20T00:00:00Z");
    expect(time).toHaveTextContent("Jun 19, 2026, 8:00 PM");
    const details = within(table).getByRole("button", { name: "Details" });
    expect(
      within(table)
        .getAllByRole("cell")
        .slice(0, 3)
        .some((cell) => cell.contains(details)),
    ).toBe(true);
    await user.click(details);
    const dialog = await screen.findByRole("dialog", { name: "Delivery receipt receipt-1" });
    expect(within(dialog).getAllByText(/^Jun 19, 2026, 8:00 PM \S+$/)).toHaveLength(2);
    expect(within(dialog).getByText(/America\/New_York/)).toBeVisible();
  });

  it("opens receipt evidence at its heading and keeps keyboard focus in the dialog", async () => {
    const user = userEvent.setup();
    renderConnectors();
    await user.click(await screen.findByText("Health, retries, and rollback", { exact: true }));
    const table = await screen.findByRole("table", { name: "Loaded connector delivery receipts" });
    const opener = within(table).getByRole("button", { name: "Details" });
    await user.click(opener);
    const dialog = screen.getByRole("dialog", { name: "Delivery receipt receipt-1" });
    expect(within(dialog).getByRole("heading", { name: "Delivery receipt receipt-1" })).toHaveFocus();
    await user.keyboard("{Shift>}{Tab}{/Shift}");
    expect(within(dialog).getByRole("button", { name: "Close" })).toHaveFocus();
    await user.keyboard("{Tab}");
    expect(within(dialog).getByRole("button", { name: "Close" })).toHaveFocus();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(opener).toHaveFocus();
  });

  it("renders connector registry and receipt evidence from served data only", async () => {
    const user = userEvent.setup();
    renderConnectors();

    expect(await screen.findByRole("heading", { name: "Where credentials are installed" })).toBeInTheDocument();
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    expect(await screen.findByRole("heading", { name: "Configured destinations" })).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Target"), "target-1");
    await user.click(screen.getByText("Connector capabilities and plugin evidence", { exact: true }));
    expect(await screen.findByRole("heading", { name: "Connector registry" })).toBeInTheDocument();
    await user.click(screen.getByText("Health, retries, and rollback", { exact: true }));
    expect(await screen.findByRole("heading", { name: "Recent delivery receipts" })).toBeInTheDocument();
    await waitFor(() => expect(apiMock.connectorCatalog).toHaveBeenCalled());
    expect(apiMock.connectorTargets).toHaveBeenCalled();
    expect(apiMock.identities).toHaveBeenCalled();
    expect(apiMock.connectorDeliveries).toHaveBeenCalledWith({ limit: 20 });
    expect(screen.getAllByText("nginx").length).toBeGreaterThan(0);
    expect(screen.getAllByText("a10").length).toBeGreaterThan(0);
    expect(screen.getAllByText("kemp").length).toBeGreaterThan(0);
    expect(screen.getAllByText("postgresql").length).toBeGreaterThan(0);
    expect(screen.getAllByText("rabbitmq").length).toBeGreaterThan(0);
    expect(screen.getAllByText("edge/prod/payments").length).toBeGreaterThan(0);
    expect(screen.getAllByText("native registry, signed plugin, or receipt").length).toBeGreaterThan(0);
    expect(screen.getByRole("heading", { name: "Verified relay plugins" })).toBeInTheDocument();
    expect(repeatedRegionNames(document.body)).toEqual([]);
    expect(screen.getByText("partner-f5")).toBeInTheDocument();
    expect(screen.getAllByText("relay-plant-7").length).toBe(2);
    expect(screen.getAllByText("network_relay_wasm").length).toBe(2);
    expect(screen.getByText("net.dial")).toBeInTheDocument();
    expect(screen.getByText("appliance.internal:443")).toBeInTheDocument();
    expect(screen.getAllByText("Signed by the relay certificate").length).toBe(2);
    expect(screen.getAllByText("Metadata only").length).toBe(2);
    // A242: each module's version, state, behavior and health; a waiting one
    // says what an approval would add and how to give it.
    expect(screen.getByText("1.2.0")).toBeInTheDocument();
    expect(screen.getByText("Loaded")).toBeInTheDocument();
    expect(screen.getByText("4 calls · 1 failed")).toBeInTheDocument();
    expect(screen.getByText("last failure: timeout")).toBeInTheDocument();
    expect(screen.getByText("Setup inputs: partition*")).toBeInTheDocument();
    expect(screen.getByText("Awaiting approval")).toBeInTheDocument();
    expect(screen.getByText("Approval would add: capability net.http")).toBeInTheDocument();
    expect(screen.getByText(/--approve-connector-module partner-fw/)).toBeInTheDocument();
    expect(screen.getAllByText("delivered").length).toBeGreaterThan(0);
    // The shared fingerprint chip keeps the complete value in its tooltip.
    expect(screen.getByTitle("sha256:served-receipt")).toBeInTheDocument();
    expect(screen.getAllByText(/connector\.deploy/).length).toBeGreaterThan(0);
    expect(screen.getAllByText("receipt:rollback-nginx-2026-06-26").length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: "Deploy" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Review restore" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Choose CA" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Credential activity timeline" })).toBeInTheDocument();
    expect(screen.getByTestId("selected-target-timeline")).toHaveTextContent("connector.deploy");
    expect(screen.getByTestId("selected-target-timeline")).toHaveTextContent("endpoint.verify");
    expect(screen.getByTestId("selected-target-timeline")).toHaveTextContent("host-agent-edge-1");
    expect(document.body.textContent).not.toMatch(/BEGIN .* PRIVATE KEY|raw token hidden/i);
    expect(screen.queryByText(/BEGIN .* PRIVATE KEY/)).not.toBeInTheDocument();
  });

  it("suggests a verification address from a scan's evidence and sets it only after confirmation", async () => {
    apiMock.verificationSuggestions.mockReset().mockResolvedValue({
      target_id: "target-1",
      target_revision: "rev-7",
      suggestions: [
        {
          address: "192.0.2.14:8443",
          last_seen: "2026-10-28T07:00:00Z",
          evidence: [
            {
              finding_id: "finding-1",
              run_id: "run-42",
              source_id: "source-1",
              fingerprint: "e4".repeat(32),
              discovered_at: "2026-10-28T07:00:00Z",
            },
          ],
        },
      ],
      note: "Addresses where a discovery scan saw a certificate trstctl delivered to this target.",
    });
    apiMock.confirmVerificationAddress.mockReset().mockResolvedValue({ id: "target-1" });
    const user = userEvent.setup();
    renderConnectors();
    await user.click(await screen.findByText("Destinations and safe actions", { exact: true }));
    await user.selectOptions(screen.getByLabelText("Target"), "target-1");
    const panel = await screen.findByRole("region", { name: "Verification address" });
    expect(within(panel).getByText(/No verification address is set/)).toBeInTheDocument();
    expect(within(panel).getByText("192.0.2.14:8443")).toBeInTheDocument();
    expect(within(panel).getByText(/Scan run run-42 saw leaf e4e4e4e4e4e4e4e4…/)).toBeInTheDocument();
    await user.click(within(panel).getByRole("button", { name: "Use this address" }));
    expect(apiMock.confirmVerificationAddress).not.toHaveBeenCalled();
    expect(within(panel).getByText("Verify deployments at 192.0.2.14:8443?")).toBeInTheDocument();
    await user.type(within(panel).getByLabelText("TLS server name (optional)"), "payments.example.test");
    await user.click(within(panel).getByRole("button", { name: "Confirm address" }));
    await waitFor(() =>
      expect(apiMock.confirmVerificationAddress).toHaveBeenCalledWith(
        "target-1",
        { address: "192.0.2.14:8443", server_name: "payments.example.test", target_revision: "rev-7" },
        expect.any(String),
      ),
    );
    expect(await within(panel).findByText("192.0.2.14:8443 is now this target's verification address.")).toBeInTheDocument();
  });

  it("keeps destination identifiers readable inside the mobile scroll region", async () => {
    const user = userEvent.setup();
    renderConnectors();

    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    const table = await screen.findByRole("table", { name: "Configured deployment destinations" });
    const identifierCell = within(table).getByText("target-1");

    expect(identifierCell).toHaveClass("whitespace-nowrap");
    expect(identifierCell).not.toHaveClass("break-all");
  });

  it("keeps the connector route usable when an older API returns null plugin arrays", async () => {
    apiMock.connectorCatalog.mockResolvedValueOnce({
      items: [],
      relay_plugins: [
        {
          agent_id: "22222222-2222-2222-2222-222222222222",
          agent_name: "relay-with-empty-census",
          agent_status: "active",
          reported_at: "2026-08-12T18:30:00Z",
          signer_fingerprint: `sha256:${"d".repeat(64)}`,
          signature_verified: true,
          metadata_only: true,
          plugins: null,
        },
        {
          agent_id: "33333333-3333-3333-3333-333333333333",
          agent_name: "relay-with-unrestricted-plugin",
          agent_status: "active",
          reported_at: "2026-08-12T18:31:00Z",
          signer_fingerprint: `sha256:${"e".repeat(64)}`,
          signature_verified: true,
          metadata_only: true,
          plugins: [
            {
              name: "partner-nginx",
              digest: `sha256:${"f".repeat(64)}`,
              publisher: `sha256:${"a".repeat(64)}`,
              execution_context: "network_relay_wasm",
              grants: [{ capability: "fs.write", constraints: null }],
            },
          ],
        },
      ],
    });

    const user = userEvent.setup();
    renderConnectors();

    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Connector capabilities and plugin evidence", { exact: true }));
    expect(await screen.findByText("relay-with-empty-census")).toBeInTheDocument();
    expect(screen.getByText("No loaded plugins")).toBeInTheDocument();
    expect(screen.getByText("relay-with-unrestricted-plugin")).toBeInTheDocument();
    expect(screen.getByText("partner-nginx")).toBeInTheDocument();
    expect(screen.getByText("Unrestricted")).toBeInTheDocument();
  });

  it("renders all three E1 dispositions instead of hiding the unimplemented denominator", async () => {
    apiMock.connectorCatalog.mockResolvedValueOnce({
      items: [
        {
          name: "a10",
          kind: "appliance",
          delivery_mode: "native",
          rollback: "re-bind",
          relay_parity: {
            disposition: "migrated",
            met: [],
            missing: [],
            outstanding: [],
            relay_migrated: true,
            detail: "all gates proven",
          },
        },
        {
          name: "cisco",
          kind: "appliance",
          delivery_mode: "native",
          rollback: "unsupported",
          relay_parity: {
            disposition: "architecture_exception",
            met: [],
            missing: ["rollback", "readback"],
            outstanding: [],
            relay_migrated: false,
            cp_retained: true,
            scope_note: "device API has no addressable installed object; E1 remains open",
            detail: "open exception",
          },
        },
        {
          name: "aws-acm",
          kind: "cloud",
          delivery_mode: "native",
          rollback: "unsupported",
          relay_parity: {
            disposition: "unimplemented",
            met: ["support_matrix"],
            missing: ["relay_execution_proof", "cp_path_refusal"],
            outstanding: [],
            relay_migrated: false,
            scope_note: "execution remains in the control plane",
            detail: "not migrated",
          },
        },
      ],
    });

    const user = userEvent.setup();
    renderConnectors();

    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Connector capabilities and plugin evidence", { exact: true }));
    expect(await screen.findByText("Relay-executed")).toBeInTheDocument();
    expect(screen.getByText("Open architecture exception")).toBeInTheDocument();
    expect(screen.getByText("Network-relay migration unimplemented")).toBeInTheDocument();
    expect(screen.getByText("device API has no addressable installed object; E1 remains open")).toBeInTheDocument();
    expect(screen.getByText("execution remains in the control plane")).toBeInTheDocument();
  });

  it("says whether each family runs in the WASM connector sandbox or in process", async () => {
    apiMock.connectorCatalog.mockResolvedValueOnce({
      items: [
        {
          name: "f5",
          kind: "appliance",
          delivery_mode: "native",
          rollback: "re-bind",
          executor: "control_plane",
          isolation: "wasm_sandbox",
          capabilities: ["net.dial"],
          grant_source: "registry",
        },
        { name: "nginx", kind: "host", delivery_mode: "native", rollback: "file", executor: "host_agent", isolation: "in_process" },
      ],
    });
    const user = userEvent.setup();
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Connector capabilities and plugin evidence", { exact: true }));
    expect(await screen.findByText("Runs in the WASM connector sandbox: only the sandbox grant beside it")).toBeInTheDocument();
    expect(screen.getByText("Runs as trusted code in the executing process")).toBeInTheDocument();
  });

  it("guides a stale endpoint review without inventing a pending approval", async () => {
    const user = userEvent.setup();
    const binding = await apiMock.createEndpointBinding.getMockImplementation()?.();
    apiMock.getIdentity.mockResolvedValue(binding.identity);
    apiMock.createEndpointBinding.mockRejectedValueOnce(new ApiError(409, JSON.stringify({ detail: "endpoint issuer changed after review; preview again" })));
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    await screen.findByRole("heading", { name: "Name the endpoint" });
    await user.selectOptions(screen.getByLabelText("Destination"), "target-1");
    await user.selectOptions(screen.getByLabelText("Owner"), "owner-1");
    await user.type(screen.getByLabelText("Enrollment reason"), "review the current endpoint issuer");
    await user.click(screen.getByRole("button", { name: "Choose CA" }));
    await user.selectOptions(await screen.findByLabelText("Issuing CA"), "external:corporate-digicert");
    await user.click(screen.getByRole("button", { name: "Build safe preview" }));
    await user.click(await screen.findByRole("button", { name: "Authorize issuance and deployment" }));
    expect(await screen.findByText(/endpoint issuer changed after review; preview again/)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Request awaiting completion" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Authorize issuance and deployment" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Open approvals in another tab" })).not.toBeInTheDocument();
    expect(screen.queryByText(/Keep this review open while reviewers approve/)).not.toBeInTheDocument();
    const originalKey = apiMock.createEndpointBinding.mock.calls[0]?.[1];
    await user.click(await screen.findByRole("button", { name: "Build safe preview" }));
    await user.click(await screen.findByRole("button", { name: "Authorize issuance and deployment" }));
    await waitFor(() => expect(apiMock.createEndpointBinding).toHaveBeenCalledTimes(2));
    expect(apiMock.createEndpointBinding.mock.calls[1]?.[1]).not.toEqual(originalKey);
  });

  it("keeps the exact endpoint request across pending approval retries and shows its validity", async () => {
    const user = userEvent.setup();
    const base = await apiMock.previewEndpointBinding.getMockImplementation()?.();
    const binding = await apiMock.createEndpointBinding.getMockImplementation()?.();
    apiMock.getIdentity.mockResolvedValue(binding.identity);
    apiMock.previewEndpointBinding.mockResolvedValue({
      ...base,
      subject_key_algorithm: "ML-DSA-65",
      approval_required: true,
      issuance: { profile_name: "mail-short-life", profile_version: 3, requested_ttl_seconds: 2592000, effective_ttl_seconds: 720 },
    });
    apiMock.createEndpointBinding.mockRejectedValueOnce(
      new ApiError(
        403,
        JSON.stringify({
          detail: "two distinct reviewers must approve",
          code: "identity_approval_required",
          approval_status: "pending",
        }),
      ),
    );
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    await screen.findByRole("heading", { name: "Name the endpoint" });
    await user.selectOptions(screen.getByLabelText("Destination"), "target-1");
    await user.selectOptions(screen.getByLabelText("Owner"), "owner-1");
    await user.type(screen.getByLabelText("Enrollment reason"), "approve exact mail enrollment");
    await user.click(screen.getByRole("button", { name: "Choose CA" }));
    await user.selectOptions(await screen.findByLabelText("Issuing CA"), "external:corporate-digicert");
    await user.selectOptions(screen.getByLabelText("Certificate key algorithm"), "ML-DSA-65");
    await user.click(screen.getByRole("button", { name: "Build safe preview" }));
    expect(await screen.findByText("mail-short-life · version 3")).toBeInTheDocument();
    expect(screen.getByText("Requested certificate lifetime (CA may issue shorter)")).toBeInTheDocument();
    expect(screen.getByText("12 minutes")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Authorize issuance and deployment" }));
    const retry = await screen.findByRole("button", { name: "Check again" });
    expect(await screen.findAllByText("Waiting for approval")).not.toHaveLength(0);
    expect(screen.queryByRole("heading", { name: "Ready to authorize — nothing changed" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open approvals in another tab" })).toHaveAttribute("target", "_blank");
    expect(apiMock.previewEndpointBinding).toHaveBeenCalledWith(expect.objectContaining({ subject_key_algorithm: "ML-DSA-65" }));
    const first = apiMock.createEndpointBinding.mock.calls[0];
    expect(first?.[0]).toEqual(expect.objectContaining({ subject_key_algorithm: "ML-DSA-65" }));
    expect(first?.[1]).toEqual(expect.any(String));
    expect(first?.[1].length).toBeGreaterThan(10);
    await user.click(retry);
    await waitFor(() => expect(apiMock.createEndpointBinding).toHaveBeenCalledTimes(2));
    expect(apiMock.createEndpointBinding.mock.calls[1]).toEqual(first);
    expect(await screen.findByRole("heading", { name: "Work authorized" })).toBeInTheDocument();
  });

  it("clears the waiting banner when the exact approved endpoint request finishes automatically", async () => {
    const user = userEvent.setup();
    const base = await apiMock.previewEndpointBinding.getMockImplementation()?.();
    const binding = await apiMock.createEndpointBinding.getMockImplementation()?.();
    apiMock.getIdentity.mockResolvedValue(binding.identity);
    apiMock.previewEndpointBinding.mockResolvedValue({
      ...base,
      subject_key_algorithm: "ML-DSA-65",
      approval_required: true,
      issuance: { profile_name: "mail-short-life", profile_version: 3, requested_ttl_seconds: 2592000, effective_ttl_seconds: 720 },
    });
    let observeAutomaticAttempt!: () => void;
    const automaticAttempt = new Promise<void>((resolve) => {
      observeAutomaticAttempt = resolve;
    });
    const waitingDetail =
      "Waiting for approval. Another person with the right to decide it can do so on the Approvals page (request 11111111-1111-4111-8111-111111111111).";
    apiMock.createEndpointBinding.mockRejectedValueOnce(
      new ApiError(
        403,
        JSON.stringify({
          detail: waitingDetail,
          approval_request_id: "11111111-1111-4111-8111-111111111111",
          code: "identity_approval_required",
          approval_status: "pending",
        }),
      ),
    );
    apiMock.createEndpointBinding.mockImplementationOnce(async () => {
      observeAutomaticAttempt();
      return binding;
    });
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    await screen.findByRole("heading", { name: "Name the endpoint" });
    await user.selectOptions(screen.getByLabelText("Destination"), "target-1");
    await user.selectOptions(screen.getByLabelText("Owner"), "owner-1");
    await user.type(screen.getByLabelText("Enrollment reason"), "approve exact mail enrollment");
    await user.click(screen.getByRole("button", { name: "Choose CA" }));
    await user.selectOptions(await screen.findByLabelText("Issuing CA"), "external:corporate-digicert");
    await user.selectOptions(screen.getByLabelText("Certificate key algorithm"), "ML-DSA-65");
    await user.click(screen.getByRole("button", { name: "Build safe preview" }));
    expect(await screen.findByText("mail-short-life · version 3")).toBeInTheDocument();
    expect(screen.getByText("Requested certificate lifetime (CA may issue shorter)")).toBeInTheDocument();
    expect(screen.getByText("12 minutes")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Authorize issuance and deployment" }));
    await screen.findByRole("button", { name: "Check again" });
    expect(await screen.findAllByText("Waiting for approval")).not.toHaveLength(0);
    expect(screen.queryByRole("heading", { name: "Ready to authorize — nothing changed" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open approvals in another tab" })).toHaveAttribute("target", "_blank");
    expect(apiMock.previewEndpointBinding).toHaveBeenCalledWith(expect.objectContaining({ subject_key_algorithm: "ML-DSA-65" }));
    const first = apiMock.createEndpointBinding.mock.calls[0];
    expect(first?.[0]).toEqual(expect.objectContaining({ subject_key_algorithm: "ML-DSA-65" }));
    expect(first?.[1]).toEqual(expect.any(String));
    expect(first?.[1].length).toBeGreaterThan(10);
    await act(async () => {
      await automaticAttempt;
    });
    await waitFor(() => expect(apiMock.createEndpointBinding).toHaveBeenCalledTimes(2));
    expect(apiMock.createEndpointBinding.mock.calls[1]).toEqual(first);
    expect(await screen.findByRole("heading", { name: "Work authorized" })).toBeInTheDocument();
    expect(screen.queryAllByText("Waiting for approval")).toHaveLength(0);
    expect(screen.queryByText(waitingDetail, { exact: false })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Open the request" })).not.toBeInTheDocument();
  });

  it("finishes an approved request after the page was closed and opened again", async () => {
    const user = userEvent.setup();
    const base = await apiMock.previewEndpointBinding.getMockImplementation()?.();
    const binding = await apiMock.createEndpointBinding.getMockImplementation()?.();
    apiMock.getIdentity.mockResolvedValue(binding.identity);
    apiMock.previewEndpointBinding.mockResolvedValue({ ...base, approval_required: true, request_fingerprint: "first-review" });
    apiMock.createEndpointBinding.mockRejectedValueOnce(
      new ApiError(
        403,
        JSON.stringify({
          detail: "two distinct reviewers must approve",
          code: "identity_approval_required",
          approval_request_id: "5f1d2c34-1111-4222-8333-944455556666",
          approval_status: "pending",
        }),
      ),
    );
    const fill = async () => {
      await screen.findByRole("heading", { name: "Where credentials are installed" });
      await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
      await screen.findByRole("heading", { name: "Name the endpoint" });
      await user.selectOptions(screen.getByLabelText("Destination"), "target-1");
      await user.selectOptions(screen.getByLabelText("Owner"), "owner-1");
      await user.type(screen.getByLabelText("Enrollment reason"), "approve exact mail enrollment");
      await user.click(screen.getByRole("button", { name: "Choose CA" }));
      await user.selectOptions(await screen.findByLabelText("Issuing CA"), "external:corporate-digicert");
      await user.click(screen.getByRole("button", { name: "Build safe preview" }));
    };
    const first = renderConnectors();
    await fill();
    await user.click(await screen.findByRole("button", { name: "Authorize issuance and deployment" }));
    await screen.findByRole("button", { name: "Check again" });
    const firstCall = apiMock.createEndpointBinding.mock.calls[0];
    first.unmount();

    // Opened again after the approval: the preview of a site that has its request differs, the request must not.
    apiMock.previewEndpointBinding.mockResolvedValue({ ...base, approval_required: true, request_fingerprint: "second-review" });
    renderConnectors();
    const waiting = await screen.findByRole("region", { name: "Requests that wait for a decision" });
    expect(waiting).toHaveTextContent("payments.example.test");
    await fill();
    expect(await screen.findByText("This is your open request from earlier. If it was approved, it finishes now.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Check again" }));
    await waitFor(() => expect(apiMock.createEndpointBinding).toHaveBeenCalledTimes(2));
    const second = apiMock.createEndpointBinding.mock.calls[1];
    expect(second?.[1]).toBe(firstCall?.[1]);
    expect(second?.[0]).toEqual(firstCall?.[0]);
    expect(second?.[0].preview_fingerprint).toBe("first-review");
    expect(await screen.findByRole("heading", { name: "Work authorized" })).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Requests that wait for a decision" })).not.toBeInTheDocument();
  });

  it("finishes an approved request from the list without the form", async () => {
    const user = userEvent.setup();
    const binding = await apiMock.createEndpointBinding.getMockImplementation()?.();
    apiMock.getIdentity.mockResolvedValue(binding.identity);
    const request = {
      identity_name: "payments.example.test",
      issuer: { source: "platform", id: "ca" },
      owner_id: "owner-1",
      preview_fingerprint: "first-review",
    };
    window.localStorage.setItem(
      "trstctl.pending-endpoint-requests.f90c4a3b",
      JSON.stringify([{ key: "kept-key", request, siteName: "payments.example.test", destinationName: "Mail", savedAt: "2026-12-20T10:00:00Z" }]),
    );
    renderConnectors();
    await user.click(await screen.findByRole("button", { name: "Finish payments.example.test" }));
    await waitFor(() => expect(apiMock.createEndpointBinding).toHaveBeenCalledWith(request, "kept-key"));
    expect(await screen.findByText("payments.example.test is approved and queued for issuance.")).toBeInTheDocument();
    expect(window.localStorage.length).toBe(0);
  });

  it("explains an in-flight renewal without allowing concurrent replacement or mixing destinations", async () => {
    const user = userEvent.setup();
    const original = { ...(await apiMock.identities())[0], id: "renewing-original", status: "renewing", attributes: { deployment_target_id: "target-1" } };
    const ready = { ...original, id: "ready-original", status: "deployed" };
    apiMock.identities.mockResolvedValue([
      original,
      ready,
      { ...original, id: "another-destination", attributes: { deployment_target_id: "target-elsewhere" } },
      { ...original, id: "another-dns-name", name: "unrelated.example.test" },
      { ...original, id: "another-kind", kind: "ssh_certificate" },
    ]);
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    await screen.findByRole("heading", { name: "Name the endpoint" });
    await user.selectOptions(screen.getByLabelText("Certificate action"), "replace");
    await user.selectOptions(screen.getByLabelText("Destination"), "target-1");
    const explanation = await screen.findByRole("region", { name: "Identities currently renewing" });
    expect(explanation).toHaveTextContent("cannot be replaced while renewal is in progress");
    expect(within(explanation).getByRole("link", { name: /Review renewal for payments.example.test — renewing-original/ })).toHaveAttribute(
      "href",
      "/identities?identity=renewing-original",
    );
    expect(within(explanation).getAllByRole("link")).toHaveLength(1);
    const originals = within(screen.getByLabelText("Original identity"));
    expect(originals.queryByRole("option", { name: /renewing-original/ })).not.toBeInTheDocument();
    expect(originals.getByRole("option", { name: /ready-original/ })).toBeInTheDocument();
    expect(apiMock.previewEndpointBinding).not.toHaveBeenCalled();
    expect(apiMock.createEndpointBinding).not.toHaveBeenCalled();
    await user.selectOptions(screen.getByLabelText("Certificate action"), "enroll");
    expect(screen.queryByRole("region", { name: "Identities currently renewing" })).not.toBeInTheDocument();
  });

  it("replaces an exact managed identity while retaining its owner and explicit CA choice", async () => {
    const user = userEvent.setup();
    const original = {
      id: "identity-original",
      tenant_id: "tenant-1",
      name: "payments.example.test",
      kind: "x509_certificate",
      owner_id: "owner-1",
      status: "deployed",
      attributes: { deployment_target_id: "target-1" },
      created_at: "2026-06-20T00:00:00Z",
    };
    apiMock.identities.mockResolvedValue([original]);
    const defaultPreview = await apiMock.previewEndpointBinding.getMockImplementation()?.();
    apiMock.previewEndpointBinding.mockResolvedValue({ ...defaultPreview, replaced_identity: original, replaced_identity_version: 10 });
    const defaultBinding = await apiMock.createEndpointBinding.getMockImplementation()?.();
    apiMock.getIdentity.mockResolvedValue(defaultBinding.identity);
    apiMock.createEndpointBinding.mockResolvedValue({ ...defaultBinding, replaced_identity_id: original.id });
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    await screen.findByRole("heading", { name: "Name the endpoint" });
    await user.selectOptions(screen.getByLabelText("Certificate action"), "replace");
    await user.selectOptions(screen.getByLabelText("Destination"), "target-1");
    await user.selectOptions(screen.getByLabelText("Original identity"), original.id);
    expect(screen.getByLabelText("Owner")).toHaveValue("owner-1");
    expect(screen.getByLabelText("DNS name")).toHaveValue(original.name);
    await user.type(screen.getByLabelText("Enrollment reason"), "replace before revocation");
    await user.click(screen.getByRole("button", { name: "Choose CA" }));
    await user.selectOptions(await screen.findByLabelText("Issuing CA"), "external:corporate-digicert");
    await user.click(screen.getByRole("button", { name: "Build safe preview" }));
    await screen.findByRole("heading", { name: "Ready to authorize — nothing changed" });
    const expected = {
      owner_id: "owner-1",
      identity_name: original.name,
      target_id: "target-1",
      replace_identity_id: original.id,
      reason: "replace before revocation",
      issuer: { source: "external", id: "corporate-digicert" },
    };
    expect(apiMock.previewEndpointBinding).toHaveBeenCalledWith(expected);
    await user.click(screen.getByRole("button", { name: "Authorize issuance and deployment" }));
    await waitFor(() =>
      expect(apiMock.createEndpointBinding).toHaveBeenCalledWith({ ...expected, preview_fingerprint: "sha256:exact-endpoint-plan" }, expect.any(String)),
    );
    expect(await screen.findByText(/then revoke and retire original identity identity-original/)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Ready to authorize — nothing changed" })).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Work authorized" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Review new identity" })).toHaveAttribute("href", "/identities?identity=identity-bound");
    expect(screen.getByRole("link", { name: "Review original identity" })).toHaveAttribute("href", "/identities?identity=identity-original");
    expect(screen.queryByText(/endpoint-binding:/)).not.toBeInTheDocument();
  });

  it("A210 waits for the host's recovery check before a contained listener's replacement reads ready", async () => {
    const user = userEvent.setup();
    const original = {
      id: "identity-original",
      tenant_id: "tenant-1",
      name: "payments.example.test",
      kind: "x509_certificate",
      owner_id: "owner-1",
      status: "revoked",
      attributes: { deployment_target_id: "target-1" },
      created_at: "2026-06-20T00:00:00Z",
    };
    apiMock.identities.mockResolvedValue([original]);
    const defaultPreview = await apiMock.previewEndpointBinding.getMockImplementation()?.();
    const answered = {
      check_id: "check-1",
      target_id: "target-1",
      target_revision: "sha256:target-revision",
      agent_id: "agent-1",
      requested_at: "2026-10-28T03:00:00Z",
      status: "checked",
      recovery: "no_recovery_action",
      listener: "stopped",
    };
    const notReady = {
      ...defaultPreview,
      ready: false,
      replaced_identity: original,
      replaced_identity_version: 10,
      recovery_readiness: {
        state: "not_ready",
        reasons: ["the host profile pins no recovery action for this listener; set containments[].recovery_action in the host profile"],
        contained_at: "2026-10-28T02:00:00Z",
        contained_fingerprint: "a".repeat(64),
        deploy_actions: ["nginx"],
        check: answered,
      },
    };
    const ready = {
      ...notReady,
      ready: true,
      recovery_readiness: {
        ...notReady.recovery_readiness,
        state: "ready",
        reasons: [],
        check: { ...answered, recovery: "pinned", recovery_action: "nginx", executable_sha256: "b".repeat(64), argv_sha256: "c".repeat(64) },
      },
    };
    apiMock.previewEndpointBinding.mockResolvedValueOnce(notReady).mockResolvedValueOnce(ready);
    apiMock.requestEndpointRecoveryCheck.mockResolvedValue({ ...answered, status: "queued", recovery: undefined, listener: undefined });
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    await screen.findByRole("heading", { name: "Name the endpoint" });
    await user.selectOptions(screen.getByLabelText("Certificate action"), "replace");
    await user.selectOptions(screen.getByLabelText("Destination"), "target-1");
    await user.selectOptions(screen.getByLabelText("Original identity"), original.id);
    await user.type(screen.getByLabelText("Enrollment reason"), "replace the contained certificate");
    await user.click(screen.getByRole("button", { name: "Choose CA" }));
    await user.selectOptions(await screen.findByLabelText("Issuing CA"), "external:corporate-digicert");
    await user.click(screen.getByRole("button", { name: "Build safe preview" }));
    const panel = within(await screen.findByRole("region", { name: "Host recovery after containment" }));
    expect(panel.getByText(/Not ready/)).toBeInTheDocument();
    expect(panel.getByText(/pins no recovery action/)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Ready to authorize — nothing changed" })).not.toBeInTheDocument();
    expect(screen.queryByText("The server did not prove a zero-write preview. Nothing was authorized.")).not.toBeInTheDocument();
    await user.click(panel.getByRole("button", { name: "Check host recovery readiness" }));
    await waitFor(() => expect(apiMock.requestEndpointRecoveryCheck).toHaveBeenCalledWith("target-1", { identity_id: original.id }, expect.any(String)));
    expect(await panel.findByRole("status")).toHaveTextContent("Recovery check queued for the enrolled host.");
    await user.click(screen.getByRole("button", { name: "Build safe preview" }));
    await screen.findByRole("heading", { name: "Ready to authorize — nothing changed" });
    const confirmed = within(screen.getByRole("region", { name: "Host recovery after containment" }));
    expect(confirmed.getByText(/^Ready:/)).toBeInTheDocument();
    expect(confirmed.getByText("nginx")).toBeInTheDocument();
    expect(confirmed.queryByRole("button", { name: "Check host recovery readiness" })).not.toBeInTheDocument();
  });

  it("opens the destination form with an application's reusable owner, profile and CA (A244)", async () => {
    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={["/connectors?bind_owner=owner-1&bind_profile=payments-tls&bind_issuer=external%3Acorporate-digicert"]}>
        <ToastProvider>
          <AppQueryProvider>
            <Connectors />
          </AppQueryProvider>
        </ToastProvider>
      </MemoryRouter>,
    );
    await waitFor(() => expect(screen.getByLabelText("Owner")).toHaveValue("owner-1"));
    await user.selectOptions(screen.getByLabelText("Destination"), "target-1");
    await user.type(screen.getByLabelText("Enrollment reason"), "a second certificate for the same application");
    await user.click(screen.getByRole("button", { name: "Choose CA" }));
    expect(await screen.findByLabelText("Issuing CA")).toHaveValue("external:corporate-digicert");
    expect(screen.getByLabelText("Certificate profile")).toHaveValue("payments-tls");
    await user.click(screen.getByRole("button", { name: "Build safe preview" }));
    await screen.findByRole("heading", { name: "Ready to authorize — nothing changed" });
    expect(apiMock.previewEndpointBinding).toHaveBeenCalledWith(
      expect.objectContaining({ owner_id: "owner-1", profile_name: "payments-tls", issuer: { source: "external", id: "corporate-digicert" } }),
    );
  });

  it("leaves a reused CA unselected when it is no longer offered (A244)", async () => {
    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={["/connectors?bind_owner=owner-gone&bind_issuer=external%3Aretired-ca"]}>
        <ToastProvider>
          <AppQueryProvider>
            <Connectors />
          </AppQueryProvider>
        </ToastProvider>
      </MemoryRouter>,
    );
    await user.selectOptions(await screen.findByLabelText("Destination"), "target-1");
    expect(screen.getByLabelText("Owner")).toHaveValue("");
    await user.selectOptions(screen.getByLabelText("Owner"), "owner-1");
    await user.type(screen.getByLabelText("Enrollment reason"), "the old CA is gone");
    await user.click(screen.getByRole("button", { name: "Choose CA" }));
    expect(await screen.findByLabelText("Issuing CA")).toHaveValue("");
  });

  it("recovers unavailable profile choices without discarding the endpoint or CA", async () => {
    apiMock.profiles.mockRejectedValueOnce(new Error("profile roster unavailable"));
    const user = userEvent.setup();
    renderConnectors();
    await user.click(await screen.findByText("Destinations and safe actions", { exact: true }));
    await user.selectOptions(await screen.findByLabelText("Destination"), "target-1");
    await user.selectOptions(screen.getByLabelText("Owner"), "owner-1");
    await user.type(screen.getByLabelText("Enrollment reason"), "retain reviewed endpoint choices");
    await user.click(screen.getByRole("button", { name: "Choose CA" }));
    await user.selectOptions(await screen.findByLabelText("Issuing CA"), "external:corporate-digicert");
    expect(await screen.findByText("Certificate profiles could not be loaded")).toBeInTheDocument();
    expect(screen.getByLabelText("Certificate profile")).toBeDisabled();
    expect(screen.getByRole("link", { name: "Review or create profiles in another tab" })).toHaveAttribute("href", "/profiles");
    let resolveProfiles!: (value: unknown[]) => void;
    apiMock.profiles.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveProfiles = resolve;
        }),
    );
    await user.click(screen.getByRole("button", { name: "Refresh profile choices" }));
    await waitFor(() => expect(apiMock.profiles).toHaveBeenCalledTimes(2));
    expect(screen.getByRole("button", { name: "Refresh profile choices" })).toBeDisabled();
    resolveProfiles([{ id: "new-profile", name: "new-endpoint-policy", version: 1, active: true }]);
    await screen.findByRole("option", { name: "new-endpoint-policy · version 1" });
    await user.selectOptions(screen.getByLabelText("Certificate profile"), "new-endpoint-policy");
    expect(screen.getByLabelText("Issuing CA")).toHaveValue("external:corporate-digicert");
    await user.click(screen.getByRole("button", { name: "Build safe preview" }));
    await screen.findByRole("heading", { name: "Ready to authorize — nothing changed" });
    expect(apiMock.previewEndpointBinding).toHaveBeenCalledWith(
      expect.objectContaining({
        target_id: "target-1",
        owner_id: "owner-1",
        reason: "retain reviewed endpoint choices",
        profile_name: "new-endpoint-policy",
        issuer: { source: "external", id: "corporate-digicert" },
      }),
    );
  });

  it("offers appliance key generation only where the catalog says the appliance can make the key", async () => {
    const base = (await apiMock.connectorCatalog()).items as Array<Record<string, unknown>>;
    apiMock.connectorCatalog.mockResolvedValue({
      items: base.map((item) => (item.name === "netscaler" ? { ...item, target_vantage: "network_relay", appliance_key_generation: true } : item)),
    });
    const user = userEvent.setup();
    renderConnectors();

    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByRole("button", { name: "Add destination" }));
    const dialog = screen.getByRole("dialog", { name: "Add destination" });
    await within(dialog).findByRole("option", { name: "netscaler" });
    await user.selectOptions(within(dialog).getByLabelText("Connector type"), "kemp");
    expect(within(dialog).queryByRole("combobox", { name: "Key generation" })).not.toBeInTheDocument();
    await user.selectOptions(within(dialog).getByLabelText("Connector type"), "netscaler");
    await user.selectOptions(within(dialog).getByRole("combobox", { name: "Key generation" }), "appliance");
    expect(within(dialog).getByRole("combobox", { name: "Network relay" })).toBeInTheDocument();
    expect(JSON.parse((within(dialog).getByLabelText("Configuration (JSON)") as HTMLTextAreaElement).value)).toMatchObject({ key_generation: "appliance" });
  });

  it("creates and operates a served connector target", async () => {
    const binding = await apiMock.createEndpointBinding.getMockImplementation()?.();
    apiMock.getIdentity.mockResolvedValue(binding.identity);
    apiMock.identities.mockResolvedValue([{ ...(await apiMock.identities())[0], status: "requested" }]);
    const user = userEvent.setup();
    renderConnectors();

    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByRole("button", { name: "Add destination" }));
    const dialog = screen.getByRole("dialog", { name: "Add destination" });
    await user.type(within(dialog).getByRole("textbox", { name: /name/i }), "edge/prod/payments");
    const json = within(dialog).getByLabelText("Configuration (JSON)") as HTMLTextAreaElement;
    fireEvent.change(json, {
      target: { value: JSON.stringify({ ...JSON.parse(json.value), verify_address: "service.example.com:443", verify_server_name: "service.example.com" }) },
    });
    await user.click(within(dialog).getByRole("button", { name: "Add destination" }));
    await waitFor(() =>
      expect(apiMock.createConnectorTarget).toHaveBeenCalledWith({
        name: "edge/prod/payments",
        connector: "nginx",
        config: {
          executor: "agent",
          required_agent_role: "host",
          cert_path: "/etc/nginx/tls/server.crt",
          key_path: "/etc/nginx/tls/server.key",
          verify_address: "service.example.com:443",
          verify_server_name: "service.example.com",
        },
        enabled: false,
      }),
    );

    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    await screen.findByRole("heading", { name: "Configured destinations" });
    await screen.findByRole("heading", { name: "Name the endpoint" });
    await user.selectOptions(screen.getByLabelText("Destination"), "target-1");
    expect(screen.getByLabelText("DNS name")).toHaveValue("payments.example.test");
    expect(screen.getByLabelText("DNS name")).toHaveAttribute("readonly");
    expect(screen.getByText(/This destination verifies payments.example.test/)).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Owner"), "owner-1");
    await user.type(screen.getByLabelText("Enrollment reason"), "verified design-partner endpoint");
    await user.click(screen.getByRole("button", { name: "Choose CA" }));
    expect(await screen.findByRole("heading", { name: "Choose the CA" })).toBeInTheDocument();
    expect(screen.getByText(/Nothing is preselected/)).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Issuing CA"), "external:corporate-digicert");
    await user.selectOptions(await screen.findByLabelText("Certificate profile"), "payments-tls");
    expect(screen.queryByRole("option", { name: "payments-tls · version 2" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Build safe preview" }));
    expect(await screen.findByRole("heading", { name: "Ready to authorize — nothing changed" })).toBeInTheDocument();
    expect(screen.getByText("External CA: Corporate DigiCert")).toBeInTheDocument();
    expect(screen.getByText("host_agent")).toBeInTheDocument();
    expect(screen.getByText("The host creates the private key; only its CSR enters the control plane.")).toBeInTheDocument();
    expect(apiMock.previewEndpointBinding).toHaveBeenCalledWith({
      owner_id: "owner-1",
      identity_name: "payments.example.test",
      reason: "verified design-partner endpoint",
      target_id: "target-1",
      issuer: { source: "external", id: "corporate-digicert" },
      profile_name: "payments-tls",
    });
    await user.click(screen.getByRole("button", { name: "Authorize issuance and deployment" }));
    await waitFor(() =>
      expect(apiMock.createEndpointBinding).toHaveBeenCalledWith(
        {
          owner_id: "owner-1",
          identity_name: "payments.example.test",
          reason: "verified design-partner endpoint",
          target_id: "target-1",
          issuer: { source: "external", id: "corporate-digicert" },
          profile_name: "payments-tls",
          preview_fingerprint: "sha256:exact-endpoint-plan",
        },
        expect.any(String),
      ),
    );

    // Refreshes deliberately clear selections whose IDs are not present in the
    // served collection. Reconfirm the destination and identity before the next
    // lifecycle action; the product must never guess these safety-critical inputs.
    await user.selectOptions(screen.getByLabelText("Target"), "target-1");
    await user.selectOptions(screen.getByLabelText("Identity"), "identity-1");
    await user.clear(screen.getByLabelText("Reason"));
    await user.type(screen.getByLabelText("Reason"), "verified design-partner endpoint");

    await user.click(screen.getByRole("button", { name: "Bind" }));
    await waitFor(() => expect(apiMock.bindIdentityConnectorTarget).toHaveBeenCalledWith("identity-1", { target_id: "target-1" }));

    await user.click(screen.getByRole("button", { name: "Preview changes (no writes)" }));
    await waitFor(() => expect(apiMock.testConnectorTarget).toHaveBeenCalledWith("target-1"));
    expect(await screen.findByRole("heading", { name: "Target path ready — no changes made" })).toBeInTheDocument();
    expect(screen.getByText(/target path is ready for a future credential-bearing action/)).toBeInTheDocument();
    expect(screen.getByText("Preview never installs a certificate, writes a target file, runs a reload, or changes a binding.")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Deploy" }));
    await waitFor(() =>
      expect(apiMock.deployConnectorTarget).toHaveBeenCalledWith(
        "target-1",
        {
          identity_id: "identity-1",
          reason: "verified design-partner endpoint",
        },
        expect.any(String),
      ),
    );
    expect(
      screen.getByText("Issuance and delivery requested. Check the exact delivery receipt and live listener before treating this as deployed."),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Review restore" }));
    expect(apiMock.rollbackConnectorTarget).not.toHaveBeenCalled();
    const restoreDialog = screen.getByRole("dialog", { name: "Review restore of the previous version" });
    expect(restoreDialog).toHaveTextContent("edge/prod/payments");
    expect(restoreDialog).toHaveTextContent("payments.example.test");
    expect(restoreDialog).toHaveTextContent("verified design-partner endpoint");
    await user.click(within(restoreDialog).getByRole("button", { name: "Queue restore" }));
    await waitFor(() => expect(apiMock.rollbackConnectorTarget).toHaveBeenCalledWith("target-1", expect.objectContaining({ identity_id: "identity-1" })));
    expect(await screen.findByRole("heading", { name: "Restore queued — waiting for agent proof" })).toBeInTheDocument();
    expect(screen.getByText("the host agent will restore the encrypted predecessor bundle and verify the listener")).toBeInTheDocument();
  });

  it("loads later identity pages, retries a failed page, and retains the selected identity after restore", async () => {
    const first = (await apiMock.identities())[0];
    const late = { ...first, id: "late-page-identity", status: "deployed", attributes: { deployment_target_id: "target-1" } };
    apiMock.identityPage
      .mockResolvedValueOnce({ items: [first], next_cursor: "later-page" })
      .mockRejectedValueOnce(new Error("next page temporarily unavailable"))
      .mockResolvedValueOnce({ items: [first, late], next_cursor: "" })
      .mockResolvedValue({ items: [first], next_cursor: "later-page" });
    apiMock.getIdentity.mockResolvedValue(late);
    apiMock.connectorTarget.mockResolvedValue(readyHostTarget(late.id));
    const user = userEvent.setup();
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { selector: "summary" }));
    await user.click(await screen.findByRole("button", { name: "Load more identities" }));
    expect(await screen.findByText("next page temporarily unavailable")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Load more identities" }));
    const select = screen.getByLabelText("Identity");
    await waitFor(() => expect(within(select).getAllByRole("option")).toHaveLength(3));
    expect(apiMock.identityPage).toHaveBeenNthCalledWith(3, { limit: 20, cursor: "later-page" });
    expect(screen.queryByRole("button", { name: "Load more identities" })).not.toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Certificate action"), "replace");
    await user.selectOptions(screen.getByLabelText("Destination"), "target-1");
    expect(within(await screen.findByLabelText("Original identity")).getByRole("option", { name: new RegExp(late.id) })).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Target"), "target-1");
    await user.selectOptions(select, late.id);
    await user.type(screen.getByLabelText("Reason"), "restore the identity on a later page");
    await user.click(screen.getByRole("button", { name: "Review restore" }));
    const dialog = screen.getByRole("dialog", { name: "Review restore of the previous version" });
    expect(dialog).toHaveTextContent(late.id);
    await user.click(within(dialog).getByRole("button", { name: "Queue restore" }));
    await waitFor(() => expect(apiMock.rollbackConnectorTarget).toHaveBeenCalledWith("target-1", expect.objectContaining({ identity_id: late.id })));
    await waitFor(() => expect(apiMock.getIdentity).toHaveBeenCalledWith(late.id));
    expect(screen.getByLabelText("Identity")).toHaveValue(late.id);
    expect(within(screen.getByLabelText("Identity")).getAllByRole("option")).toHaveLength(3);
  });

  it("distinguishes same-name replacement identities before restoring the exact selection", async () => {
    const original = apiMock.identities.getMockImplementation()!;
    const [identity] = await original();
    const retired = { ...identity, id: "954f89b3-7a8c-516e-8502-000000000001", status: "retired" };
    const active = { ...identity, id: "954f89b3-7a8c-516e-8502-000000000002", status: "deployed" };
    apiMock.identities.mockResolvedValue([retired, active]);
    apiMock.connectorTarget.mockResolvedValue(readyHostTarget(active.id));
    const user = userEvent.setup();
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    await screen.findByRole("heading", { name: "Configured destinations" });
    await user.selectOptions(screen.getByLabelText("Target"), "target-1");
    const select = screen.getByLabelText("Identity");
    expect(select).toHaveValue("");
    const retiredOption = within(select).getByRole("option", { name: `${identity.name} — retired — ${retired.id}` });
    const activeOption = within(select).getByRole("option", { name: `${identity.name} — deployed — ${active.id}` });
    expect(retiredOption).toHaveValue(retired.id);
    await user.selectOptions(select, activeOption);
    await user.type(screen.getByLabelText("Reason"), "Restore the active replacement");
    await user.click(screen.getByRole("button", { name: "Review restore" }));
    const dialog = screen.getByRole("dialog", { name: "Review restore of the previous version" });
    expect(dialog).toHaveTextContent(active.id);
    expect(dialog).toHaveTextContent("deployed");
    expect(dialog).not.toHaveTextContent(retired.id);
    expect(apiMock.rollbackConnectorTarget).not.toHaveBeenCalled();
    await user.click(within(dialog).getByRole("button", { name: "Queue restore" }));
    await waitFor(() =>
      expect(apiMock.rollbackConnectorTarget).toHaveBeenCalledWith("target-1", {
        identity_id: active.id,
        reason: "Restore the active replacement",
      }),
    );
  });

  it.each([
    ["a different identity", readyHostTarget("other-identity")],
    ["a different tenant", { ...readyHostTarget("identity-1"), tenant_id: "tenant-2" }],
    ["a different destination", { ...readyHostTarget("identity-1"), id: "target-2" }],
    ["a disabled destination", { ...readyHostTarget("identity-1"), enabled: false }],
    ["a different revision", { ...readyHostTarget("identity-1"), revision_id: "new-revision" }],
    [
      "an unbound identity",
      { ...readyHostTarget("identity-1"), rollback_readiness: { ready: true, model: "host", predecessor_fingerprint: predecessorFingerprint } },
    ],
    ["missing readiness", { ...readyHostTarget("identity-1"), rollback_readiness: undefined }],
    ["missing fingerprint", { ...readyHostTarget("identity-1"), rollback_readiness: { ready: true, model: "host", identity_id: "identity-1" } }],
  ])("refuses a restore review with %s and lets the operator recheck without writing", async (_, changed) => {
    // The target was ready at selection time. Review must read it again.
    apiMock.connectorTarget.mockResolvedValueOnce(readyHostTarget("identity-1")).mockResolvedValueOnce(changed);
    const user = userEvent.setup();
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    await screen.findByRole("heading", { name: "Configured destinations" });
    await user.selectOptions(screen.getByLabelText("Target"), "target-1");
    await user.selectOptions(screen.getByLabelText("Identity"), "identity-1");
    await user.type(screen.getByLabelText("Reason"), "Verify the earlier certificate");
    await user.click(screen.getByRole("button", { name: "Review restore" }));
    const dialog = within(screen.getByRole("dialog"));
    const submit = dialog.getByRole("button", { name: "Queue restore" });
    expect(submit).toBeDisabled();
    expect(dialog.queryByText(new RegExp(predecessorFingerprint))).not.toBeInTheDocument();
    await user.click(submit);
    expect(apiMock.rollbackConnectorTarget).not.toHaveBeenCalled();
    await user.click(await dialog.findByRole("button", { name: "Recheck destination" }));
    await waitFor(() => expect(submit).toBeEnabled());
    expect(dialog.getByRole("status")).toHaveTextContent(predecessorFingerprint);
    expect(apiMock.rollbackConnectorTarget).not.toHaveBeenCalled();
  });

  it("reads the exact completed restore without submitting another mutation", async () => {
    const target = readyHostTarget("identity-1");
    apiMock.connectorTarget
      .mockResolvedValueOnce(target)
      .mockResolvedValueOnce(target)
      .mockResolvedValueOnce({ ...target, renewal_paused_identities: ["identity-1"] });
    const queued = {
      id: "rollback-exact",
      tenant_id: "tenant-1",
      outbox_id: 255,
      identity_id: "identity-1",
      destination: "connector.rollback",
      connector: "nginx",
      target: "edge/prod/payments",
      status: "rollback_queued",
      detail: "Waiting for the enrolled host",
      idempotency_key: "operator-command",
    };
    apiMock.rollbackConnectorTarget.mockResolvedValue(queued);
    apiMock.connectorDelivery.mockResolvedValue({
      ...queued,
      status: "rolled_back",
      fingerprint: "proven-predecessor",
      detail: "The exact host restored and verified the predecessor",
      idempotency_key: "durable-job:rollback-result",
    });
    const user = userEvent.setup();
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    await screen.findByRole("heading", { name: "Configured destinations" });
    await user.selectOptions(screen.getByLabelText("Target"), "target-1");
    await user.selectOptions(screen.getByLabelText("Identity"), "identity-1");
    await user.type(screen.getByLabelText("Reason"), "Restore the proven predecessor");
    await user.click(screen.getByRole("button", { name: "Review restore" }));
    const dialog = within(screen.getByRole("dialog"));
    await waitFor(() => expect(dialog.getByRole("status")).toHaveTextContent(predecessorFingerprint));
    await user.click(dialog.getByRole("button", { name: "Queue restore" }));
    expect(await screen.findByRole("heading", { name: "Previous version restored" })).toBeInTheDocument();
    expect(apiMock.connectorDelivery).toHaveBeenCalledWith("rollback-exact");
    expect(apiMock.rollbackConnectorTarget).toHaveBeenCalledTimes(1);
    expect(screen.getByText("The exact host restored and verified the predecessor")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: "Review renewal for payments.example.test — identity-1" })).toHaveAttribute(
      "href",
      "/identities?identity=identity-1",
    );
    // A new identity selection must not retain the prior identity's success.
    await user.selectOptions(screen.getByLabelText("Identity"), "");
    expect(screen.queryByRole("heading", { name: "Previous version restored" })).not.toBeInTheDocument();
  });

  it("does not turn a local schema check into target-readiness proof", async () => {
    apiMock.testConnectorTarget.mockResolvedValue({
      id: "preview-local-only",
      destination: "connector.test",
      connector: "nginx",
      target: "edge/prod/payments",
      status: "config_validated",
      detail: "connector target metadata and credential references validated locally; the target was not contacted",
    });
    const user = userEvent.setup();
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    await screen.findByRole("heading", { name: "Configured destinations" });
    await user.selectOptions(screen.getByLabelText("Target"), "target-1");
    await user.click(screen.getByRole("button", { name: "Preview changes (no writes)" }));

    expect(await screen.findByRole("heading", { name: "Configuration valid — target not contacted" })).toBeInTheDocument();
    expect(screen.getByText(/Do not treat this as permission to deploy/i)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: /Ready to deploy/i })).not.toBeInTheDocument();
  });

  it("refreshes an asynchronous preview by its exact receipt chain", async () => {
    apiMock.testConnectorTarget.mockResolvedValue({
      id: "preview-queued",
      destination: "connector.test",
      connector: "nginx",
      target: "edge/prod/payments",
      status: "dry_run_queued",
      detail: "a dry-run was queued for the host agent",
      idempotency_key: "connector-test:target-1:preview-queued",
    });
    apiMock.connectorDeliveries.mockImplementation(async (options) => ({
      items:
        options?.idempotencyKey === "connector-test:target-1:preview-queued:result"
          ? [
              {
                id: "preview-result",
                destination: "connector.test",
                connector: "nginx",
                target: "edge/prod/payments",
                status: "dry_run_blocked",
                detail: "endpoint: connection refused",
                idempotency_key: "connector-test:target-1:preview-queued:result",
              },
            ]
          : [],
      next_cursor: options?.idempotencyKey ? "" : "later-tenant-page",
    }));
    const user = userEvent.setup();
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    await screen.findByRole("heading", { name: "Configured destinations" });
    await user.selectOptions(screen.getByLabelText("Target"), "target-1");
    await user.click(screen.getByRole("button", { name: "Preview changes (no writes)" }));

    expect(await screen.findByRole("heading", { name: "Preview queued — no result yet" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Check preview result" }));
    expect(await screen.findByRole("heading", { name: "Deploy blocked — no changes made" })).toBeInTheDocument();
    expect(apiMock.connectorDeliveries).toHaveBeenLastCalledWith({ limit: 2, idempotencyKey: "connector-test:target-1:preview-queued:result" });
    expect(screen.getAllByText("endpoint: connection refused").length).toBeGreaterThan(0);
  });

  it("refuses to guess an asynchronous result when the preview has no receipt key", async () => {
    apiMock.testConnectorTarget.mockResolvedValue({
      id: "preview-queued-without-key",
      destination: "connector.test",
      connector: "nginx",
      target: "edge/prod/payments",
      status: "dry_run_queued",
      detail: "a dry-run was queued for the host agent",
    });
    apiMock.connectorDeliveries.mockResolvedValueOnce({
      items: [
        {
          id: "stale-result",
          destination: "connector.test",
          connector: "nginx",
          target: "edge/prod/payments",
          status: "dry_run_planned",
          detail: "an older preview was ready",
          idempotency_key: "connector-test:target-1:older:result",
        },
      ],
    });
    const user = userEvent.setup();
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    await screen.findByRole("heading", { name: "Configured destinations" });
    await user.selectOptions(screen.getByLabelText("Target"), "target-1");
    await user.click(screen.getByRole("button", { name: "Preview changes (no writes)" }));

    expect(await screen.findByRole("heading", { name: "Preview queued — no result yet" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Check preview result" })).not.toBeInTheDocument();
    expect(screen.getByText(/console will not guess which result belongs to it/i)).toBeInTheDocument();
    expect(apiMock.connectorDeliveries).not.toHaveBeenCalled();
  });

  it("does not present an old deployed state or target preview as a new deployment", async () => {
    const identity = (await apiMock.identities())[0];
    apiMock.identities.mockResolvedValue([{ ...identity, status: "deployed", attributes: { deployment_target_id: "target-1" } }]);
    const user = userEvent.setup();
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    await user.selectOptions(screen.getByLabelText("Target"), "target-1");
    await user.selectOptions(screen.getByLabelText("Identity"), "identity-1");
    await user.type(screen.getByLabelText("Reason"), "recover a listener after restart");
    expect(screen.getByText(/This identity was deployed earlier, but that does not prove what the listener serves now/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Deploy" })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Preview changes (no writes)" }));
    expect(await screen.findByText("Target path ready (nothing changed)")).toBeInTheDocument();
    expect(apiMock.deployConnectorTarget).not.toHaveBeenCalled();
  });

  it("keeps prepared destinations inert until an operator explicitly enables them", async () => {
    apiMock.connectorTargets.mockResolvedValue({
      items: [
        {
          id: "target-prepared",
          tenant_id: "tenant-1",
          name: "Apache payments web tier (prepared, not contacted)",
          connector: "apache",
          config: { proof_state: "prepared_not_contacted" },
          enabled: false,
          created_at: "2026-06-20T00:00:00Z",
        },
      ],
    });
    apiMock.identities.mockResolvedValue([
      {
        id: "identity-iis",
        tenant_id: "tenant-1",
        name: "iis-portal.demo.trstctl.local",
        kind: "x509_certificate",
        owner_id: "owner-1",
        status: "issued",
        attributes: { intended_connector: "iis" },
        created_at: "2026-06-20T00:00:00Z",
      },
    ]);

    const user = userEvent.setup();
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    await screen.findByRole("heading", { name: "Configured destinations" });

    expect(screen.getByText("Disabled — prepared only")).toBeInTheDocument();
    expect(screen.getByLabelText("Target")).toHaveValue("");
    expect(screen.getByLabelText("Identity")).toHaveValue("");

    await user.selectOptions(screen.getByLabelText("Target"), "target-prepared");
    await user.selectOptions(screen.getByLabelText("Identity"), "identity-iis");
    expect(
      screen.getByText("This destination is disabled. Enable it only after its agent or relay and endpoint have been verified. Nothing will be queued."),
    ).toBeInTheDocument();
    for (const name of ["Bind", "Preview changes (no writes)", "Deploy", "Review restore"]) {
      expect(screen.getByRole("button", { name })).toBeDisabled();
    }
    expect(apiMock.bindIdentityConnectorTarget).not.toHaveBeenCalled();
    expect(apiMock.testConnectorTarget).not.toHaveBeenCalled();
    expect(apiMock.deployConnectorTarget).not.toHaveBeenCalled();
    expect(apiMock.rollbackConnectorTarget).not.toHaveBeenCalled();
  });

  it("refuses a connector-mismatched identity while still allowing a safe target test", async () => {
    apiMock.connectorTargets.mockResolvedValue({
      items: [
        {
          id: "target-apache",
          tenant_id: "tenant-1",
          name: "Verified Apache destination",
          connector: "apache",
          config: {},
          enabled: true,
          created_at: "2026-06-20T00:00:00Z",
        },
      ],
    });
    apiMock.identities.mockResolvedValue([
      {
        id: "identity-iis",
        tenant_id: "tenant-1",
        name: "iis-portal.demo.trstctl.local",
        kind: "x509_certificate",
        owner_id: "owner-1",
        status: "issued",
        attributes: { intended_connector: "iis" },
        created_at: "2026-06-20T00:00:00Z",
      },
    ]);

    const user = userEvent.setup();
    renderConnectors();
    await screen.findByRole("heading", { name: "Where credentials are installed" });
    await user.click(screen.getByText("Destinations and safe actions", { exact: true }));
    await screen.findByRole("heading", { name: "Configured destinations" });
    await user.selectOptions(screen.getByLabelText("Target"), "target-apache");
    await user.selectOptions(screen.getByLabelText("Identity"), "identity-iis");
    await user.type(screen.getByLabelText("Reason"), "verified endpoint change");

    expect(screen.getByText("This identity is intended for iis, but the selected destination uses apache. Choose a matching identity.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Bind" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Deploy" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Review restore" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Preview changes (no writes)" })).toBeEnabled();
  });
  it.each([undefined, "ECDSA-P256"])("refuses a preview that substitutes the requested ML-DSA algorithm with %s", async (reportedAlgorithm) => {
    const user = userEvent.setup();
    const base = await apiMock.previewEndpointBinding.getMockImplementation()?.();
    apiMock.previewEndpointBinding.mockResolvedValue({ ...base, subject_key_algorithm: reportedAlgorithm });
    renderConnectors();
    await user.click(await screen.findByText("Destinations and safe actions", { exact: true }));
    await screen.findByRole("heading", { name: "Name the endpoint" });
    await user.selectOptions(screen.getByLabelText("Destination"), "target-1");
    await user.selectOptions(screen.getByLabelText("Owner"), "owner-1");
    await user.type(screen.getByLabelText("Enrollment reason"), "review the exact ML-DSA subject key");
    await user.click(screen.getByRole("button", { name: "Choose CA" }));
    await user.selectOptions(await screen.findByLabelText("Issuing CA"), "external:corporate-digicert");
    await user.selectOptions(screen.getByLabelText("Certificate key algorithm"), "ML-DSA-65");
    await user.click(screen.getByRole("button", { name: "Build safe preview" }));
    expect(await screen.findByText(/The server did not confirm the selected algorithm/)).toBeInTheDocument();
    expect(apiMock.previewEndpointBinding).toHaveBeenCalledWith(expect.objectContaining({ subject_key_algorithm: "ML-DSA-65" }));
    expect(screen.queryByRole("button", { name: "Authorize issuance and deployment" })).not.toBeInTheDocument();
    expect(apiMock.createEndpointBinding).not.toHaveBeenCalled();
  });
});
