import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, useLocation } from "react-router-dom";
import { ApiError, type DiscoveryCapability } from "@/lib/api";
import { AppQueryProvider } from "@/lib/query";
import { Discovery } from "@/pages/Discovery";
import { sourceWizardFieldPaths, type PrimaryKind } from "@/pages/discovery/SourceSetup";

const { apiMock, discoveryUser } = vi.hoisted(() => ({
  discoveryUser: { subject: "buyer", tenant_id: "tenant-a", permissions: ["*"] },
  apiMock: {
    discoverySources: vi.fn(),
    discoverySchedules: vi.fn(),
    discoveryRuns: vi.fn(),
    discoveryMonitoring: vi.fn(),
    discoveryCoverage: vi.fn(),
    coverageCandidates: vi.fn(),
    createDiscoverySegment: vi.fn(),
    nhiShadowPosture: vi.fn(),
    discoveryFindings: vi.fn(),
    discoveryCapabilities: vi.fn(),
    previewDiscoveryPlan: vi.fn(),
    preflightDiscoverySource: vi.fn(),
    identities: vi.fn(),
    getIdentity: vi.fn(),
    owners: vi.fn(),
    createIdentity: vi.fn(),
    claimDiscoveryFinding: vi.fn(),
    dismissDiscoveryFinding: vi.fn(),
    removeDistrustedRoot: vi.fn(),
    transitionIdentity: vi.fn(),
    createDiscoverySource: vi.fn(),
    dynamicSecretProviders: vi.fn(),
    agents: vi.fn(),
    createDiscoverySchedule: vi.fn(),
    startDiscoveryRun: vi.fn(),
    retryDiscoveryRun: vi.fn(),
    runWeakKeyAudit: vi.fn(),
    ctMonitoring: vi.fn(),
    updateCTMonitoring: vi.fn(),
    getDiscoveryRun: vi.fn(),
  },
}));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: apiMock };
});

vi.mock("@/auth/AuthProvider", async (orig) => ({
  ...(await orig<typeof import("@/auth/AuthProvider")>()),
  useAuth: () => ({ user: discoveryUser }),
}));

function LocationProbe() {
  const location = useLocation();
  return <div aria-label="location search">{location.search}</div>;
}

function renderDiscovery(initialEntries = ["/discovery"]) {
  return render(
    <AppQueryProvider>
      <MemoryRouter initialEntries={initialEntries}>
        <Discovery />
        <LocationProbe />
      </MemoryRouter>
    </AppQueryProvider>,
  );
}

function wizardCapability(kind: PrimaryKind, providers?: DiscoveryCapability["providers"]): DiscoveryCapability {
  return {
    kind,
    label: kind,
    purpose: `Purpose for ${kind}.`,
    data_handling: `Data handling for ${kind}.`,
    tool: "Discover",
    route: `/discovery?tab=sources&kind=${kind}`,
    setup_surface: "source_wizard",
    permission: "discovery:write",
    edition: "core",
    execution: kind === "network" || kind === "ssh" || kind === "adcs" ? "network-role relay" : "control plane",
    configuration: sourceWizardFieldPaths[kind].map((path) => ({
      path,
      label: path,
      type: path.endsWith("_ref") ? "credential_ref" : "string",
      required: path === "segment" || path === "providers[].provider",
      description: `Configuration for ${path}.`,
    })),
    providers,
    lifecycle: ["available", "queued", "running", "succeeded", "failed", "blocked"],
    console_stages: ["configure", "preview", "execute", "observe", "recover", "prove"],
    documentation_ref: "docs/features/discovery-and-inventory.md",
  };
}

function seedDiscoveryMocks() {
  apiMock.agents.mockResolvedValue([]);
  apiMock.identities.mockResolvedValue([
    {
      id: "identity-1",
      tenant_id: "tenant-1",
      kind: "x509_certificate",
      name: "payments-api certificate",
      owner_id: "owner-platform",
      status: "issued",
    },
  ]);
  apiMock.owners.mockResolvedValue([
    {
      id: "owner-platform",
      tenant_id: "tenant-1",
      kind: "team",
      name: "platform",
      escalation_chain: [],
      ownership_attested: true,
      ownership_complete: true,
      ownership_current: true,
    },
  ]);
  apiMock.createIdentity.mockResolvedValue({
    id: "identity-created",
    tenant_id: "tenant-1",
    kind: "x509_certificate",
    name: "10.0.0.10:443",
    owner_id: "owner-platform",
    status: "draft",
  });
  apiMock.discoveryCapabilities.mockResolvedValue({
    schema_version: 1,
    items: [
      wizardCapability("network"),
      wizardCapability("cloud_machine_entitlement"),
      wizardCapability("gcp_machine_identity"),
      wizardCapability("azure_machine_identity"),
      wizardCapability("tls_inspection"),
      wizardCapability("ssh"),
      wizardCapability("ssh_trust"),
      wizardCapability("adcs"),
      wizardCapability("cloud_certificate", [
        {
          id: "aws-acm",
          label: "AWS Certificate Manager",
          least_privilege: "List certificates",
          preferred_credential: "env: references",
          fields: [],
        },
      ]),
      wizardCapability("cloud_secret", [
        {
          id: "aws-secrets-manager",
          label: "AWS Secrets Manager",
          least_privilege: "List secret metadata",
          preferred_credential: "env: references",
          fields: [],
        },
      ]),
      wizardCapability("secret_store", [
        {
          id: "hashicorp-vault",
          label: "HashiCorp Vault",
          least_privilege: "List metadata",
          preferred_credential: "token_ref",
          fields: [],
        },
      ]),
    ],
  });
  apiMock.previewDiscoveryPlan.mockResolvedValue({
    kind: "network",
    ready: true,
    execution: "network-role relay",
    protocol: "tls",
    connection_origin: "selected network-role relay",
    segment: "production-dmz",
    normalized_targets: ["10.0.0.11:443", "10.0.0.12:8443"],
    normalized_target_count: 2,
    preview_truncated: false,
    excluded_target_count: 0,
    child_job_count: 1,
    concurrency: 16,
    queue_depth: 256,
    estimated_upper_seconds: 10,
    permission: "discovery:write",
    data_handling: "Public metadata only.",
    side_effects: false,
    blocked_reasons: [],
  });
  apiMock.discoverySources.mockResolvedValue({
    items: [
      {
        id: "source-1",
        tenant_id: "tenant-1",
        kind: "network",
        name: "edge",
        config: { targets: ["10.0.0.10:443"], segment: "production-dmz", relay_agent_id: "relay-agent-1" },
        created_at: "2026-06-20T10:00:00Z",
        updated_at: "2026-06-20T10:00:00Z",
      },
      {
        id: "source-cloud-secrets",
        tenant_id: "tenant-1",
        kind: "cloud_secret",
        name: "cloud-secret-managers",
        config: {
          providers: [
            { provider: "aws-secrets-manager", region: "us-east-1", access_key_id_ref: "secret://aws/access-key" },
            { provider: "gcp-secret-manager", project: "payments-prod", token_ref: "secret://gcp/token" },
            { provider: "hashicorp-vault", vault_url: "https://vault.example", token_ref: "secret://vault/token", mount: "secret", path_prefix: "tls" },
          ],
        },
        created_at: "2026-06-20T10:00:30Z",
        updated_at: "2026-06-20T10:00:30Z",
      },
    ],
  });
  apiMock.discoverySchedules.mockResolvedValue({
    items: [
      {
        id: "schedule-1",
        tenant_id: "tenant-1",
        source_id: "source-1",
        name: "edge-hourly",
        interval_seconds: 3600,
        enabled: true,
        created_at: "2026-06-20T10:01:00Z",
        updated_at: "2026-06-20T10:01:00Z",
      },
    ],
  });
  apiMock.discoveryRuns.mockResolvedValue({
    items: [
      {
        id: "run-1",
        tenant_id: "tenant-1",
        source_id: "source-1",
        status: "succeeded",
        dry_run: false,
        requested_by: "operator",
        execution: "relay",
        segment: "production-dmz",
        required_agent_role: "network",
        required_agent_id: "relay-agent-1",
        executed_by_agent_id: "relay-agent-1",
        targets: 1,
        discovered: 1,
        failed: 0,
        rejected: 0,
        blocked: 0,
        created_at: "2026-06-20T10:02:00Z",
        completed_at: "2026-06-20T10:02:05Z",
      },
      {
        id: "run-cloud-secrets",
        tenant_id: "tenant-1",
        source_id: "source-cloud-secrets",
        status: "succeeded",
        dry_run: false,
        requested_by: "operator",
        execution: "control_plane",
        targets: 3,
        discovered: 3,
        failed: 0,
        rejected: 0,
        blocked: 0,
        created_at: "2026-06-20T10:03:00Z",
        completed_at: "2026-06-20T10:03:05Z",
      },
    ],
  });
  apiMock.ctMonitoring.mockResolvedValue({
    capability: "ct_log",
    findings_path: "/api/v1/discovery/findings",
    runs_path: "/api/v1/discovery/runs",
    sources_path: "/api/v1/discovery/sources",
    watchlist_path: "/api/v1/discovery/ct-monitoring",
    notification_destination: "notification.ct",
    outbox_backed_alerts: true,
    watched_domains: [],
    logs: [],
    retired_logs: [],
    findings: [],
    summary: {},
  });
  apiMock.updateCTMonitoring.mockResolvedValue({});
  apiMock.getDiscoveryRun.mockResolvedValue({ id: "run-ct", status: "succeeded" });
  apiMock.discoveryCoverage.mockResolvedValue({
    generated_at: "2026-06-20T10:05:00Z",
    observed: 1,
    unobserved: 1,
    structurally_unobservable: 1,
    segment_coverage_percent: 0,
    provenance: { total: 0, observed: 0, stale: 0, never_observed: 0, stale_after_hours: 168 },
    unknowns: [],
    segments: [{ name: "production-dmz", ranges: ["10.0.0.0/24"], status: "never", staleness_hours: 168 }],
    classes: [
      { class: "tls-endpoint", status: "OBSERVED", source_kinds: ["network"], observed_by: ["edge-net"], last_observed_at: "2026-06-20T10:03:05Z" },
      {
        class: "ct-exposed-certificate",
        status: "OBSERVABLE-UNOBSERVED",
        source_kinds: ["ct_log"],
        reason: "no configured source observes this class",
        action: "configure a discovery source of kind ct_log (needs: monitored-domains-configured)",
      },
      { class: "firmware-embedded-crypto", status: "STRUCTURALLY-UNOBSERVABLE", reason: "no source inspects device firmware" },
    ],
  });
  apiMock.discoveryMonitoring.mockResolvedValue({
    repository_path: "/api/v1/certificates",
    findings_path: "/api/v1/discovery/findings",
    sources_path: "/api/v1/discovery/sources",
    schedules_path: "/api/v1/discovery/schedules",
    runs_path: "/api/v1/discovery/runs",
    summary: {
      source_count: 2,
      scheduled_source_count: 1,
      active_monitoring_count: 1,
      run_count: 2,
      completed_run_count: 2,
      failed_run_count: 0,
      finding_count: 3,
      open_finding_count: 3,
      certificate_inventory_count: 4,
    },
    sources: [
      {
        source_id: "source-1",
        kind: "network",
        name: "edge",
        execution_ready: true,
        connection_origin: "Network relay relay-agent-1",
        blocked_reasons: [],
        scheduled: true,
        schedule_id: "schedule-1",
        monitoring_interval_seconds: 3600,
        last_run_id: "run-1",
        last_run_status: "succeeded",
        last_run_error: "",
        last_run_completed_at: "2026-06-20T10:02:05Z",
        last_discovery_at: "2026-06-20T10:02:04Z",
        run_count: 1,
        completed_run_count: 1,
        failed_run_count: 0,
        finding_count: 2,
        open_finding_count: 2,
        certificate_inventory_count: 1,
        repository_path: "/api/v1/certificates",
        findings_path: "/api/v1/discovery/findings?run_id=run-1",
        updated_at: "2026-06-20T10:00:00Z",
      },
      {
        source_id: "source-cloud-secrets",
        kind: "cloud_secret",
        name: "cloud-secret-managers",
        execution_ready: true,
        connection_origin: "control plane",
        blocked_reasons: [],
        scheduled: false,
        schedule_id: "",
        monitoring_interval_seconds: 0,
        last_run_id: "run-cloud-secrets",
        last_run_status: "succeeded",
        last_run_error: "",
        last_run_completed_at: "2026-06-20T10:03:05Z",
        last_discovery_at: "2026-06-20T10:03:04Z",
        run_count: 1,
        completed_run_count: 1,
        failed_run_count: 0,
        finding_count: 3,
        open_finding_count: 3,
        certificate_inventory_count: 3,
        repository_path: "/api/v1/certificates",
        findings_path: "/api/v1/discovery/findings?run_id=run-cloud-secrets",
        updated_at: "2026-06-20T10:00:30Z",
      },
    ],
  });
  apiMock.nhiShadowPosture.mockResolvedValue({
    capability: "CAP-NHI-05",
    generated_at: "2026-06-20T10:04:00Z",
    coverage: ["discovery_findings", "unmanaged_triage", "unregistered_detection", "ownerless_detection"],
    summary: {
      total_analyzed: 3,
      findings: 2,
      unmanaged: 2,
      investigating: 0,
      unregistered: 2,
      ownerless: 1,
      critical: 0,
      high: 1,
      medium: 1,
      low: 0,
      kind_counts: { api_key: 1, certificate: 1 },
      surface_counts: { ci: 1, cloud: 1 },
    },
    findings: [
      {
        finding_id: "finding-2",
        source_id: "source-1",
        run_id: "run-1",
        kind: "api_key",
        ref: "github:user/payments-ci/pat",
        display_name: "payments-ci",
        surface: "ci",
        system: "github",
        provenance: "github:audit/pat-1",
        fingerprint: "1234567890abcdef1234567890abcdef",
        triage_status: "unmanaged",
        owner_status: "ownerless",
        severity: "high",
        risk_score: 80,
        recommendation: "Claim the finding to an existing identity or create one before allowing continued use.",
        evidence_refs: ["discovery.finding:finding-2", "metadata:surface"],
        discovered_at: "2026-06-20T10:02:06Z",
      },
    ],
    recommended_actions: ["Claim legitimate findings to managed identities."],
    evidence_refs: ["projection:discovery_findings"],
  });
  apiMock.discoveryFindings.mockResolvedValue({
    items: [
      {
        id: "finding-1",
        tenant_id: "tenant-1",
        run_id: "run-1",
        source_id: "source-1",
        kind: "x509_certificate",
        ref: "10.0.0.10:443",
        provenance: "network:10.0.0.10:443",
        fingerprint: "abcdef1234567890abcdef1234567890",
        risk_score: 10,
        metadata: { owner: "platform", team: "certops", tags: ["internet", "tls"], secret_value: "RAW-TOKEN-VALUE" },
        discovered_at: "2026-06-20T10:02:04Z",
        triage_status: "unmanaged",
      },
      {
        id: "finding-2",
        tenant_id: "tenant-1",
        run_id: "run-1",
        source_id: "source-1",
        kind: "api_key",
        ref: "github:user/payments-ci/pat",
        provenance: "github:audit/pat-1",
        fingerprint: "1234567890abcdef1234567890abcdef",
        risk_score: 80,
        metadata: { owner: "payments", team: "payments", tags: ["orphaned"] },
        discovered_at: "2026-06-20T10:02:06Z",
        triage_status: "unmanaged",
      },
      {
        id: "finding-cloud-secret-vault",
        tenant_id: "tenant-1",
        run_id: "run-cloud-secrets",
        source_id: "source-cloud-secrets",
        kind: "x509_certificate",
        ref: "vault://vault.example/secret/tls/web",
        provenance: "vault://vault.example/secret/tls/web",
        fingerprint: "fedcba9876543210fedcba9876543210",
        risk_score: 20,
        metadata: { provider: "hashicorp-vault", secret_name: "tls/web", secret_value: "VAULT-RAW-SECRET", owner: "platform", tags: ["cloud-secret"] },
        discovered_at: "2026-06-20T10:03:04Z",
        triage_status: "unmanaged",
      },
    ],
  });
  apiMock.createDiscoverySource.mockResolvedValue({
    id: "source-2",
    tenant_id: "tenant-1",
    kind: "network",
    name: "edge-2",
    config: { targets: ["10.0.0.11:443"], segment: "production-dmz" },
    created_at: "2026-06-20T11:00:00Z",
    updated_at: "2026-06-20T11:00:00Z",
  });
  apiMock.createDiscoverySchedule.mockResolvedValue({
    id: "schedule-2",
    tenant_id: "tenant-1",
    source_id: "source-1",
    name: "daily",
    interval_seconds: 86400,
    enabled: true,
  });
  apiMock.startDiscoveryRun.mockResolvedValue({
    id: "run-2",
    tenant_id: "tenant-1",
    source_id: "source-1",
    status: "queued",
    dry_run: false,
    execution: "relay",
    segment: "production-dmz",
    targets: 0,
    discovered: 0,
    failed: 0,
    rejected: 0,
    blocked: 0,
    created_at: "2026-06-20T11:05:00Z",
  });
  apiMock.retryDiscoveryRun.mockResolvedValue({
    id: "run-retry",
    tenant_id: "tenant-1",
    source_id: "source-1",
    status: "queued",
    dry_run: false,
    execution: "relay",
    retry_of_run_id: "run-failed",
    targets: 0,
    discovered: 0,
    failed: 0,
    rejected: 0,
    blocked: 0,
    created_at: "2026-06-20T11:06:00Z",
  });
  apiMock.preflightDiscoverySource.mockResolvedValue({
    kind: "network",
    ready: true,
    execution: "network-role relay",
    connection_origin: "Enrolled network-role relay selected when the run is claimed",
    normalized_target_count: 2,
    preview_truncated: false,
    excluded_target_count: 0,
    child_job_count: 1,
    concurrency: 16,
    queue_depth: 256,
    estimated_upper_seconds: 10,
    permission: "discovery:write",
    data_handling: "Public metadata only.",
    side_effects: false,
    blocked_reasons: [],
  });
}

// The page asks for its totals separately, so a test about the pages it
// read leaves those calls out.
function findingsPages() {
  const pages = vi.fn();
  for (const [options] of apiMock.discoveryFindings.mock.calls) if (!options?.totals) pages(options);
  return pages;
}

describe("discovery control-plane surface", () => {
  beforeEach(() => {
    discoveryUser.permissions = ["*"];
    localStorage.clear();
    sessionStorage.clear();
    vi.restoreAllMocks();
    for (const fn of Object.values(apiMock)) fn.mockReset();
    seedDiscoveryMocks();
  });

  it("implements the quiet Discover contract while retaining exact evidence", async () => {
    const user = userEvent.setup();
    renderDiscovery();

    expect(await screen.findByRole("heading", { level: 1, name: "Discover" })).toBeInTheDocument();
    expect(screen.getByText("What was found, why it matters, and the next valid action.")).toBeInTheDocument();
    expect(screen.getByText("What needs attention")).toBeInTheDocument();

    const runScan = screen.getByRole("button", { name: "Run scan" });
    expect(runScan).toBeInTheDocument();
    const exactMonitoring = screen.getByText("Monitoring and exact scan evidence").closest("details");
    expect(exactMonitoring).toBeTruthy();
    expect(exactMonitoring).not.toHaveAttribute("open");

    const findingsSection = screen.getByRole("heading", { name: "Credentials to review" }).closest("section");
    expect(findingsSection).toBeTruthy();
    expect(Boolean((findingsSection as HTMLElement).compareDocumentPosition(exactMonitoring as HTMLElement) & Node.DOCUMENT_POSITION_FOLLOWING)).toBe(true);
    const findingsTable = within(findingsSection as HTMLElement).getByRole("table", { name: "Discovery findings" });
    expect(within(findingsTable).getAllByRole("columnheader")).toHaveLength(5);
    expect(within(findingsTable).queryByRole("columnheader", { name: "Status" })).not.toBeInTheDocument();
    expect(within(findingsTable).queryByRole("columnheader", { name: "Credential type" })).not.toBeInTheDocument();
    expect(within(findingsTable).queryByRole("columnheader", { name: "Discovered" })).not.toBeInTheDocument();

    const certRow = screen.getByText("10.0.0.10:443").closest("tr");
    expect(certRow).toBeTruthy();
    expect(within(certRow as HTMLTableRowElement).getByText("TLS certificate")).toBeInTheDocument();
    expect(within(certRow as HTMLTableRowElement).queryByText("x509_certificate")).not.toBeInTheDocument();
    expect(within(certRow as HTMLTableRowElement).getByRole("button", { name: "Review finding" })).toBeInTheDocument();
    expect(within(certRow as HTMLTableRowElement).queryByRole("button", { name: "Claim" })).not.toBeInTheDocument();

    await user.click(within(certRow as HTMLTableRowElement).getByRole("button", { name: "Review finding" }));
    const detail = screen.getByRole("heading", { name: "Finding detail" }).closest("aside");
    expect(detail).toBeTruthy();
    expect(within(detail as HTMLElement).getByRole("button", { name: "Claim" })).toBeInTheDocument();
    // A long unbroken value, such as a serial number, wraps inside its own column and not over the next one.
    const fact = within(detail as HTMLElement)
      .getByText("Reference")
      .closest("div");
    expect(fact).toHaveClass("min-w-0");
    expect(fact?.querySelector("dd")).toHaveClass("wrap-anywhere");
    const exactFinding = within(detail as HTMLElement)
      .getByText("Exact finding evidence")
      .closest("details");
    expect(exactFinding).toBeTruthy();
    expect(exactFinding).not.toHaveAttribute("open");
    await user.click(within(exactFinding as HTMLElement).getByText("Exact finding evidence"));
    expect(exactFinding).toHaveAttribute("open");
    expect(within(exactFinding as HTMLElement).getByText("finding-1")).toBeInTheDocument();
    expect(within(exactFinding as HTMLElement).getByText("x509_certificate")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Run scan" }));
    expect(screen.getByRole("tab", { name: "Sources" })).toHaveAttribute("aria-selected", "true");
    expect((await screen.findAllByRole("button", { name: "Run" }))[0]).toHaveFocus();
  });

  it("sorts the whole discovery run, exposes hidden pages, and retries without losing the first page", async () => {
    const {
      items: [low, high],
    } = await apiMock.discoveryFindings();
    const tail = { ...low, id: "another", ref: "end-of-run.test", risk_score: 99 };
    let failed = false;
    apiMock.discoveryFindings.mockReset().mockImplementation(async ({ cursor, order }: { cursor?: string; order?: string }) => {
      if (cursor === "next" && !failed) {
        failed = true;
        throw new Error("lost page");
      }
      if (cursor) return { items: [high, tail, { ...low, id: "excluded", ref: "different-run", run_id: "another-run" }] };
      if (order === "risk_desc") return { items: [tail, high, low] };
      return { items: [low, high], next_cursor: "next" };
    });
    const user = userEvent.setup();
    renderDiscovery(["/discovery?run_id=run-1"]);
    const more = await screen.findByRole("button", { name: "Load more findings" });
    expect(await screen.findByText(low.ref)).toBeInTheDocument();
    await user.click(more);
    expect(await screen.findByText("lost page")).toBeInTheDocument();
    expect(screen.getByText(low.ref)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Load more findings" }));
    expect(await screen.findByText(tail.ref)).toBeInTheDocument();
    expect(findingsPages()).toHaveBeenLastCalledWith({ limit: 50, cursor: "next", runId: "run-1" });
    expect(screen.queryByText("different-run")).not.toBeInTheDocument();
    expect(within(screen.getByRole("table", { name: "Discovery findings" })).getAllByText(high.ref)).toHaveLength(1);
    expect(screen.queryByRole("button", { name: "Load more findings" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Risk" }));
    await waitFor(() => expect(findingsPages()).toHaveBeenLastCalledWith({ limit: 50, order: "risk_asc", runId: "run-1" }));
    await user.click(await screen.findByRole("button", { name: "Risk" }));
    await waitFor(() => expect(findingsPages()).toHaveBeenLastCalledWith({ limit: 50, order: "risk_desc", runId: "run-1" }));
    const grid = await screen.findByRole("table", { name: "Discovery findings" });
    await waitFor(() => expect(within(grid).getAllByRole("row")[1]).toHaveTextContent(tail.ref));
    expect(within(grid).getByRole("columnheader", { name: "Risk" })).toHaveAttribute("aria-sort", "descending");
    await user.click(within(grid).getByRole("button", { name: "Credential" }));
    await waitFor(() => expect(findingsPages()).toHaveBeenLastCalledWith({ limit: 50, order: "ref_asc", runId: "run-1" }));
  });

  it("keeps a slow continuation out of a new ordering and retains the fingerprint scope", async () => {
    const {
      items: [first, second],
    } = await apiMock.discoveryFindings();
    let finish!: (page: unknown) => void;
    const slow = new Promise((resolve) => {
      finish = resolve;
    });
    apiMock.discoveryFindings.mockReset().mockImplementation(async ({ cursor, order }: { cursor?: string; order?: string }) => {
      if (cursor) return slow;
      if (order) return { items: [second] };
      return { items: [first], next_cursor: "before" };
    });
    const user = userEvent.setup();
    renderDiscovery(["/discovery?fingerprint=abc"]);
    await user.click(await screen.findByRole("button", { name: "Load more findings" }));
    await user.click(screen.getByRole("button", { name: "Credential" }));
    const sorted = within(await screen.findByRole("table", { name: "Discovery findings" }));
    expect(await sorted.findByText(second.ref)).toBeInTheDocument();
    expect(findingsPages()).toHaveBeenLastCalledWith({ limit: 50, fingerprint: "abc", order: "ref_asc" });
    finish({ items: [first] });
    await slow;
    await waitFor(() => expect(sorted.queryByText(first.ref)).not.toBeInTheDocument());
    expect(sorted.getByText(second.ref)).toBeInTheDocument();
  });

  it("shows the server's totals for the whole estate when 50 findings are loaded", async () => {
    const seeded = await apiMock.discoveryFindings();
    const totals = { findings: 5200, unmanaged: 5000, high_risk: 1234, kinds: 7, drift: 321 };
    apiMock.discoveryFindings.mockReset().mockImplementation(async (options?: { totals?: boolean }) => ({
      items: seeded.items,
      next_cursor: "next",
      ...(options?.totals ? { totals } : {}),
    }));
    renderDiscovery();
    const hero = (await screen.findByText("High risk")).closest("section") as HTMLElement;
    await waitFor(() => expect(within(hero).getByText("5000")).toBeInTheDocument());
    expect(within(hero).getByText("1234")).toBeInTheDocument();
    expect(within(hero).getByText("7")).toBeInTheDocument();
    expect(apiMock.discoveryFindings).toHaveBeenCalledWith({ limit: 1, totals: true, state: "open", excludeKind: "trust-store" });
    expect(screen.getByText(/Filters cover the \d+ loaded so far/)).toBeInTheDocument();
    expect(screen.queryByText(/Counts and filters cover/)).not.toBeInTheDocument();
    expect(await screen.findByText("321")).toBeInTheDocument();
  });

  it.each(["omitted", "rejected"])("counts the loaded rows when the totals are %s", async (mode) => {
    const seeded = await apiMock.discoveryFindings();
    apiMock.discoveryFindings.mockReset().mockImplementation(async (options?: { totals?: boolean }) => {
      if (options?.totals && mode === "rejected") throw new Error("older server");
      return { items: seeded.items, next_cursor: "next" };
    });
    renderDiscovery();
    expect(await screen.findByText(/Counts and filters cover the \d+ loaded so far/)).toBeInTheDocument();
    const hero = screen.getByText("High risk").closest("section") as HTMLElement;
    expect(within(hero).queryByText("5000")).not.toBeInTheDocument();
  });

  it("keeps a secret-scan discovery handoff scoped to the exact run until the operator clears it", async () => {
    const seeded = await apiMock.discoveryFindings();
    apiMock.discoveryFindings.mockReset().mockImplementation(async (options?: { runId?: string }) => ({
      items: options?.runId ? seeded.items.filter((finding: { run_id: string }) => finding.run_id === options.runId) : seeded.items,
    }));
    const user = userEvent.setup();
    renderDiscovery(["/discovery?run_id=run-cloud-secrets"]);

    expect(await screen.findByText("Showing only findings from this discovery run.")).toBeInTheDocument();
    expect(screen.getByText("run-cloud-secrets")).toBeInTheDocument();
    expect(apiMock.discoveryFindings).toHaveBeenCalledWith({ limit: 50, runId: "run-cloud-secrets" });
    expect(screen.getByText("vault://vault.example/secret/tls/web")).toBeInTheDocument();
    expect(screen.queryByText("10.0.0.10:443")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Show all findings" }));
    await waitFor(() => expect(screen.getByLabelText("location search")).toHaveTextContent(""));
    await waitFor(() => expect(findingsPages()).toHaveBeenLastCalledWith({ limit: 50, state: "open", excludeKind: "trust-store" }));
    expect(await screen.findByText("10.0.0.10:443")).toBeInTheDocument();
  });

  // A172-L2: a finding's detail lists every finding naming its fingerprint;
  // the list says it is narrowed and clears back to every finding.
  it("narrows the findings to one fingerprint from a finding's detail and clears it", async () => {
    const seeded = await apiMock.discoveryFindings();
    const fingerprint = seeded.items[0].fingerprint as string;
    apiMock.discoveryFindings.mockReset().mockImplementation(async (options?: { fingerprint?: string }) => ({
      items: options?.fingerprint ? seeded.items.filter((finding: { fingerprint: string }) => finding.fingerprint === options.fingerprint) : seeded.items,
    }));
    const user = userEvent.setup();
    renderDiscovery();

    const row = (await screen.findByText(seeded.items[0].ref)).closest("tr");
    await user.click(within(row as HTMLTableRowElement).getByRole("button", { name: "Review finding" }));
    await user.click(screen.getByRole("button", { name: "Show every finding with this fingerprint" }));
    expect(await screen.findByText("Showing every finding that names this fingerprint, whatever its kind.")).toBeInTheDocument();
    await waitFor(() => expect(findingsPages()).toHaveBeenLastCalledWith({ limit: 50, fingerprint }));

    await user.click(screen.getByRole("button", { name: "Show all findings" }));
    await waitFor(() => expect(findingsPages()).toHaveBeenLastCalledWith({ limit: 50, state: "open", excludeKind: "trust-store" }));
  });

  // A172-L1: a leaked secret that holds a stored credential lists, from its
  // detail, every finding with that credential's fingerprint.
  it("lists where a leaked credential is stored from the leak's detail", async () => {
    const seeded = await apiMock.discoveryFindings();
    const credentialFingerprint = "a172l1".padEnd(64, "0");
    const leak = {
      ...seeded.items[0],
      id: "finding-leak",
      kind: "leaked_secret",
      ref: "gitlab-pat@ci/deploy.env",
      fingerprint: "c0ffee:ci/deploy.env:gitlab-pat:4",
      metadata: { rule_id: "gitlab-pat", file: "ci/deploy.env", line: 4, credential_fingerprint: credentialFingerprint, credential_rule: "gitlab_token" },
    };
    const stored = {
      ...seeded.items[0],
      id: "finding-stored",
      kind: "secret_store_api_key",
      ref: "vault://ci/gitlab#token",
      fingerprint: credentialFingerprint,
      metadata: {},
    };
    apiMock.discoveryFindings.mockReset().mockImplementation(async (options?: { fingerprint?: string }) => ({
      items: options?.fingerprint === credentialFingerprint ? [leak, stored] : [leak, ...seeded.items],
    }));
    const user = userEvent.setup();
    renderDiscovery();

    const row = (await screen.findByText("gitlab-pat@ci/deploy.env")).closest("tr");
    await user.click(within(row as HTMLTableRowElement).getByRole("button", { name: "Review finding" }));
    await user.click(screen.getByRole("button", { name: "Show where this credential is stored" }));
    await waitFor(() => expect(findingsPages()).toHaveBeenLastCalledWith({ limit: 50, fingerprint: credentialFingerprint }));
    expect(await screen.findByText("vault://ci/gitlab#token")).toBeInTheDocument();
  });

  it("queues removal of a distrusted root from the host trust store it was found in", async () => {
    const seeded = await apiMock.discoveryFindings();
    const root = {
      ...seeded.items[0],
      id: "finding-emsign",
      kind: "trust-store",
      ref: "os//etc/ssl/certs/emSign_ECC_Root_CA_-_G3.pem",
      fingerprint: "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
      risk_score: 95,
      metadata: {
        trust_store_kind: "os",
        agent_id: "6f1c2a8e-3b4d-5e6f-8a9b-0c1d2e3f4a5b",
        host: "web-01",
        distrust_entry: "emSign ECC Root CA - G3",
        distrust_how: "itself",
        distrust_reason: "Mozilla and Chrome distrust",
      },
    };
    apiMock.discoveryFindings.mockReset().mockResolvedValue({ items: [root] });
    apiMock.removeDistrustedRoot.mockResolvedValue({ id: "receipt-1", status: "trust_anchor_removal_queued" });
    const user = userEvent.setup();
    renderDiscovery();

    const row = (await screen.findByText("os//etc/ssl/certs/emSign_ECC_Root_CA_-_G3.pem")).closest("tr");
    await user.click(within(row as HTMLTableRowElement).getByRole("button", { name: "Review finding" }));
    const detail = screen.getByRole("heading", { name: "Finding detail" }).closest("aside") as HTMLElement;
    expect(within(detail).getByRole("heading", { name: "On the distrust list: emSign ECC Root CA - G3" })).toBeInTheDocument();
    expect(within(detail).getByText("Trust-store root")).toBeInTheDocument();
    await user.click(within(detail).getByRole("button", { name: "Remove from host trust store" }));
    expect(within(detail).getByText(/Remove \/etc\/ssl\/certs\/emSign_ECC_Root_CA_-_G3\.pem from web-01\?/)).toBeInTheDocument();
    await user.click(within(detail).getByRole("button", { name: "Queue removal" }));
    await waitFor(() =>
      expect(apiMock.removeDistrustedRoot).toHaveBeenCalledWith("finding-emsign", {
        fingerprint: "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
        anchor_path: "/etc/ssl/certs/emSign_ECC_Root_CA_-_G3.pem",
        reason: "On the distrust list: emSign ECC Root CA - G3",
      }),
    );
    expect(await screen.findByText("Removal queued for web-01. Receipt receipt-1 shows the host's result.")).toBeInTheDocument();
  });

  it("N0297 acts only on the server-set managed identity and confirms the target first", async () => {
    const seeded = await apiMock.discoveryFindings();
    const planted = {
      ...seeded.items[0],
      id: "finding-planted",
      ref: "planted-ref",
      managed_identity_id: undefined,
      metadata: { managed_identity_id: "victim-identity", identity_id: "victim-identity", nhi_identity_id: "victim-identity" },
    };
    const claimed = { ...planted, id: "finding-claimed", ref: "claimed-ref", managed_identity_id: "owned-identity", metadata: {} };
    apiMock.discoveryFindings.mockReset().mockResolvedValue({ items: [planted, claimed] });
    apiMock.transitionIdentity.mockResolvedValue({ id: "owned-identity", status: "revoked" });
    const user = userEvent.setup();
    renderDiscovery();

    let row = (await screen.findByText("planted-ref")).closest("tr");
    await user.click(within(row as HTMLTableRowElement).getByRole("button", { name: "Review finding" }));
    let detail = screen.getByRole("heading", { name: "Finding detail" }).closest("aside") as HTMLElement;
    await user.click(within(detail).getByText("More actions"));
    expect(within(detail).getByRole("button", { name: "Revoke" })).toBeDisabled();
    await user.click(within(detail).getByRole("button", { name: "Close" }));

    row = (await screen.findByText("claimed-ref")).closest("tr");
    await user.click(within(row as HTMLTableRowElement).getByRole("button", { name: "Review finding" }));
    detail = screen.getByRole("heading", { name: "Finding detail" }).closest("aside") as HTMLElement;
    await user.click(within(detail).getByText("More actions"));
    await user.click(within(detail).getByRole("button", { name: "Revoke" }));
    expect(apiMock.transitionIdentity).not.toHaveBeenCalled();
    expect(within(detail).getByText(/Run revoke on managed identity owned-identity/)).toBeInTheDocument();
    await user.click(within(detail).getByRole("button", { name: "Run action" }));
    await waitFor(() => expect(apiMock.transitionIdentity).toHaveBeenCalledWith("owned-identity", "revoked", expect.any(String)));
  });

  // Q6-L4: a scan finding that holds a live decoy's value names the decoy.
  it("names the decoy a scan finding found planted", async () => {
    const seeded = await apiMock.discoveryFindings();
    apiMock.discoveryFindings.mockReset().mockResolvedValue({
      items: [
        {
          ...seeded.items[0],
          id: "scan-decoy",
          kind: "leaked_secret",
          ref: "generic-api-key@app.env",
          risk_score: 10,
          metadata: { rule_id: "generic-api-key", file: "app.env", line: 2, known_decoy: { id: "d-1", name: "payments-repo-lure" } },
        },
        { ...seeded.items[0], id: "scan-leak", kind: "leaked_secret", ref: "generic-api-key@ci.env", metadata: { rule_id: "generic-api-key" } },
      ],
    });
    renderDiscovery();
    const planted = (await screen.findByText("generic-api-key@app.env")).closest("tr") as HTMLTableRowElement;
    expect(within(planted).getByText("Known decoy: payments-repo-lure (planted on purpose, not a leak)")).toBeInTheDocument();
    const leak = screen.getByText("generic-api-key@ci.env").closest("tr") as HTMLTableRowElement;
    expect(within(leak).queryByText(/Known decoy/)).not.toBeInTheDocument();
  });

  // A certificate file can hold a leaf and its issuer under one path: the
  // subject and a CA marker tell the two findings apart.
  it("tells a leaf and its CA from the same certificate file apart", async () => {
    const seeded = await apiMock.discoveryFindings();
    const path = "/etc/nginx/tls/payments.crt";
    apiMock.discoveryFindings.mockReset().mockResolvedValue({
      items: [
        { ...seeded.items[0], id: "file-leaf", ref: path, fingerprint: "a".repeat(64), metadata: { subject: "CN=payments.svc", is_ca: "false" } },
        { ...seeded.items[0], id: "file-ca", ref: path, fingerprint: "b".repeat(64), metadata: { subject: "CN=Trust Root CA", is_ca: "true" } },
      ],
    });
    renderDiscovery();
    const leaf = (await screen.findByText("Subject CN=payments.svc")).closest("tr") as HTMLTableRowElement;
    expect(within(leaf).queryByText("CA certificate")).not.toBeInTheDocument();
    const ca = screen.getByText("Subject CN=Trust Root CA").closest("tr") as HTMLTableRowElement;
    expect(within(ca).getByText("CA certificate")).toBeInTheDocument();
    expect(within(ca).getAllByText(path).length).toBeGreaterThan(0);
  });

  // N10-L2: a CT finding for a certificate issued to an IP address lists the
  // address with its names and says which watch entry it matched.
  it("shows a CT finding's IP address names and the watch entry it matched", async () => {
    const seeded = await apiMock.discoveryFindings();
    apiMock.discoveryFindings.mockReset().mockResolvedValue({
      items: [
        {
          ...seeded.items[0],
          id: "ct-ip",
          kind: "ct_unexpected_issuance",
          ref: "203.0.113.9",
          metadata: {
            subject: "CN=edge",
            issuer: "CN=Unexpected CA",
            sans: ["edge.example.com"],
            ip_addresses: ["203.0.113.9"],
            matched_domain: "203.0.113.0/24",
          },
        },
      ],
    });
    const user = userEvent.setup();
    renderDiscovery();
    const row = (await screen.findByText("203.0.113.9")).closest("tr") as HTMLTableRowElement;
    await user.click(within(row).getByRole("button", { name: "Review finding" }));
    const names = (await screen.findByText("Subject alternative names")).parentElement as HTMLElement;
    expect(within(names).getByText("edge.example.com, 203.0.113.9")).toBeInTheDocument();
    const matched = screen.getByText("Matched watch entry").parentElement as HTMLElement;
    expect(within(matched).getByText("203.0.113.0/24")).toBeInTheDocument();
  });

  it("says what an inspection rule finding is, where it was read and what does not fit", async () => {
    const seeded = await apiMock.discoveryFindings();
    apiMock.discoveryFindings.mockReset().mockResolvedValue({
      items: [
        {
          ...seeded.items[0],
          id: "rule-1",
          kind: "tls_inspection_certificate",
          ref: "panos://0071/vsys1/inbound-web/shop",
          metadata: { firewall: "fw-1", vsys: "vsys1", rule: "inbound-web", servers: ["web-1"], findings: ["certificate_ends_soon"] },
        },
      ],
    });
    const user = userEvent.setup();
    renderDiscovery();
    const row = (await screen.findByText("panos://0071/vsys1/inbound-web/shop")).closest("tr") as HTMLTableRowElement;
    expect(within(row).getByText("Certificate in an inspection rule")).toBeInTheDocument();
    await user.click(within(row).getByRole("button", { name: "Review finding" }));
    const fact = async (label: string) => (await screen.findByText(label)).parentElement as HTMLElement;
    expect(within(await fact("Firewall and rule")).getByText("fw-1, rule inbound-web (vsys1)")).toBeInTheDocument();
    expect(within(await fact("Server")).getByText("web-1")).toBeInTheDocument();
    expect(within(await fact("What does not fit")).getByText("Ends soon.")).toBeInTheDocument();
  });

  it("retains historical certificate evidence outside the open count and prevents claiming a missing file", async () => {
    const [present] = (await apiMock.discoveryFindings()).items;
    const past = { ...present, id: "past", ref: "/test/removed.pem", risk_score: 98, removed_at: "2026-11-11T05:00:00Z" };
    apiMock.discoveryFindings.mockReset().mockResolvedValue({ items: [present, past] });
    const user = userEvent.setup();
    renderDiscovery();
    const row = (await screen.findByText(past.ref)).closest("tr") as HTMLElement;
    expect(within(row).getByText(/Absent from the same directories/)).toBeInTheDocument();
    expect(within(row).queryByText("Unmanaged")).not.toBeInTheDocument();
    const attention = screen.getByText("What needs attention").closest("section") as HTMLElement;
    expect(within(within(attention).getByText("Unmanaged").closest(".rounded-panel") as HTMLElement).getByText("1")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Filters" }));
    const status = screen.getByRole("combobox", { name: "Triage status" });
    await user.selectOptions(status, "unmanaged");
    expect(screen.queryByText(past.ref)).not.toBeInTheDocument();
    await user.selectOptions(status, "removed");
    expect(screen.queryByText(present.ref)).not.toBeInTheDocument();
    const old = (await screen.findByText(past.ref)).closest("tr") as HTMLElement;
    await user.click(within(old).getByRole("button", { name: "Review finding" }));
    expect(screen.getByText("Previous triage")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Claim" })).toBeDisabled();
  });

  // P7-L2: an MCP server whose configuration left the host reads removed,
  // with the time of the host's report that no longer listed it.
  it("marks an MCP server the host's newest report no longer lists as removed", async () => {
    const seeded = await apiMock.discoveryFindings();
    const server = (id: string, name: string, removedAt?: string) => ({
      ...seeded.items[0],
      id,
      kind: "mcp_server",
      ref: `/home/dev/.config/assistant/config.json#${name}`,
      metadata: { server_name: name, host: "dev-laptop-1", transport: "stdio" },
      ...(removedAt ? { removed_at: removedAt } : {}),
    });
    apiMock.discoveryFindings.mockReset().mockResolvedValue({ items: [server("mcp-gone", "tracker", "2026-11-11T05:00:00Z"), server("mcp-here", "files")] });
    renderDiscovery();
    const gone = (await screen.findByText("/home/dev/.config/assistant/config.json#tracker")).closest("tr") as HTMLTableRowElement;
    expect(within(gone).getByText(/Removed from the host: not in its report of/)).toBeInTheDocument();
    const here = screen.getByText("/home/dev/.config/assistant/config.json#files").closest("tr") as HTMLTableRowElement;
    expect(within(here).queryByText(/Removed from the host/)).not.toBeInTheDocument();
  });

  it("keeps an unavailable source ID in exact evidence instead of leaking it into the default decision path", async () => {
    const seededSources = await apiMock.discoverySources();
    apiMock.discoverySources.mockResolvedValue({
      items: seededSources.items.filter((source: { id: string }) => source.id !== "source-cloud-secrets"),
    });
    const user = userEvent.setup();
    renderDiscovery();

    const findingRow = (await screen.findByText("vault://vault.example/secret/tls/web")).closest("tr");
    expect(findingRow).toBeTruthy();
    expect(within(findingRow as HTMLTableRowElement).getByText("Unknown source")).toBeInTheDocument();
    expect(within(findingRow as HTMLTableRowElement).queryByText("source-cloud-secrets")).not.toBeInTheDocument();

    await user.click(within(findingRow as HTMLTableRowElement).getByRole("button", { name: "Review finding" }));
    const detail = screen.getByRole("heading", { name: "Finding detail" }).closest("aside");
    expect(detail).toBeTruthy();
    expect(within(detail as HTMLElement).getByText("Unknown source")).toBeInTheDocument();
    const exactFinding = within(detail as HTMLElement)
      .getByText("Exact finding evidence")
      .closest("details") as HTMLDetailsElement;
    await user.click(within(exactFinding).getByText("Exact finding evidence"));
    expect(within(exactFinding).getByText("source-cloud-secrets")).toBeInTheDocument();
  });

  it("renders served sources, schedules, runs, and findings without the old blocked disclosure", async () => {
    const storageSpy = vi.spyOn(Storage.prototype, "setItem");
    const user = userEvent.setup();
    renderDiscovery();

    expect(await screen.findByRole("heading", { name: "Discover" })).toBeInTheDocument();
    expect(screen.queryByText("Discovery scan API not served yet")).not.toBeInTheDocument();

    // Findings are the default reading path; exact monitoring/shadow posture is
    // still reachable through one deliberate evidence disclosure.
    await user.click(screen.getByText("Monitoring and exact scan evidence"));
    const monitoring = screen.getByRole("heading", { name: "Continuous monitoring" }).closest("section");
    expect(monitoring).toBeTruthy();
    expect(within(monitoring as HTMLElement).getByText("Scheduled")).toBeInTheDocument();
    expect(within(monitoring as HTMLElement).getByText("1h")).toBeInTheDocument();
    expect(within(monitoring as HTMLElement).getAllByText("/api/v1/certificates").length).toBeGreaterThanOrEqual(1);
    expect(within(monitoring as HTMLElement).getByText("/api/v1/discovery/findings?run_id=run-1")).toBeInTheDocument();
    const shadow = screen.getByRole("heading", { name: "Shadow NHI posture" }).closest("section");
    expect(shadow).toBeTruthy();
    expect(within(shadow as HTMLElement).queryByText("CAP-NHI-05")).not.toBeInTheDocument();
    expect(within(shadow as HTMLElement).getByText("Unregistered")).toBeInTheDocument();
    expect(within(shadow as HTMLElement).getByText("github:user/payments-ci/pat")).toBeInTheDocument();
    expect(screen.queryByText("RAW-TOKEN-VALUE")).not.toBeInTheDocument();
    expect(screen.queryByText("VAULT-RAW-SECRET")).not.toBeInTheDocument();

    const certRow = screen.getByText("10.0.0.10:443").closest("tr") as HTMLTableRowElement;
    await user.click(within(certRow).getByRole("button", { name: "Review finding" }));
    const exactFinding = screen.getByText("Exact finding evidence").closest("details") as HTMLDetailsElement;
    await user.click(within(exactFinding).getByText("Exact finding evidence"));
    expect(within(exactFinding).getByText("abcdef1234567890abcdef1234567890")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Close" }));

    await user.click(screen.getByRole("tab", { name: "Sources" }));
    expect((await screen.findAllByText("edge")).length).toBeGreaterThanOrEqual(1);
    expect((await screen.findAllByText("cloud-secret-managers")).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Cloud secrets").length).toBeGreaterThanOrEqual(1);

    await user.click(screen.getByRole("tab", { name: "Schedules" }));
    expect(await screen.findByText("edge-hourly")).toBeInTheDocument();

    await user.click(screen.getByRole("tab", { name: "Runs" }));
    expect(screen.getByText("run-1")).toBeInTheDocument();

    expect(storageSpy).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("only offers selection to operators who can read identities and claim findings", async () => {
    discoveryUser.permissions = ["discovery:read", "identities:read"];
    renderDiscovery();
    await screen.findByRole("table", { name: "Discovery findings" });
    expect(screen.queryByRole("button", { name: "Select findings" })).not.toBeInTheDocument();
  });

  it("selects only current unclaimed observations when an operator checks all findings", async () => {
    const current = (await apiMock.discoveryFindings({})).items;
    const rows = [
      current[0],
      { ...current[1], triage_status: "managed", managed_identity_id: "already-managed" },
      { ...current[2], removed_at: "2026-06-21T10:00:00Z" },
    ];
    apiMock.discoveryFindings.mockResolvedValue({ items: rows });
    const user = userEvent.setup();
    renderDiscovery();
    await user.click(await screen.findByRole("button", { name: "Select findings" }));
    const table = within(screen.getByRole("table", { name: "Discovery findings" }));
    expect(table.getByRole("checkbox", { name: "Select " + rows[1].ref })).toBeDisabled();
    expect(table.getByRole("checkbox", { name: "Select " + rows[2].ref })).toBeDisabled();
    await user.click(table.getByRole("checkbox", { name: "Select all visible rows" }));
    await user.click(screen.getByRole("button", { name: "Review selected findings" }));
    const form = within(screen.getByRole("dialog"));
    expect(form.getAllByRole("combobox")).toHaveLength(1);
    expect(form.getByRole("combobox", { name: "Managed identity for " + rows[0].ref })).toBeInTheDocument();
  });

  it("claims reviewed findings and retries only the row whose receipt was lost", async () => {
    const user = userEvent.setup();
    const current = (await apiMock.discoveryFindings({})).items;
    const first = current.find((item: { id: string }) => item.id === "finding-1");
    const second = current.find((item: { id: string }) => item.id === "finding-2");
    const roster = await apiMock.identities();
    apiMock.identities.mockResolvedValue([...roster, { ...roster[0], id: "identity-2", name: "Payments automation" }]);
    apiMock.claimDiscoveryFinding
      .mockResolvedValueOnce({ ...first, triage_status: "managed", managed_identity_id: "identity-1" })
      .mockRejectedValueOnce(new Error("Receipt unavailable"))
      .mockResolvedValueOnce({ ...second, triage_status: "managed", managed_identity_id: "identity-2" });
    renderDiscovery();
    await user.click(await screen.findByRole("button", { name: "Select findings" }));
    await user.click(await screen.findByRole("checkbox", { name: "Select 10.0.0.10:443" }));
    await user.click(screen.getByRole("checkbox", { name: "Select github:user/payments-ci/pat" }));
    await user.click(screen.getByRole("button", { name: "Review selected findings" }));
    const form = within(screen.getByRole("dialog"));
    const claim = form.getByRole("button", { name: "Claim selected findings" });
    expect(claim).toBeDisabled();
    await user.selectOptions(form.getByRole("combobox", { name: "Managed identity for 10.0.0.10:443" }), "identity-1");
    await user.selectOptions(form.getByRole("combobox", { name: "Managed identity for github:user/payments-ci/pat" }), "identity-2");
    await user.type(form.getByRole("textbox", { name: "Reason for these claims" }), "Payments owns both workflows");
    await user.click(claim);
    expect(await form.findByText("Receipt unavailable")).toBeInTheDocument();
    const calls = apiMock.claimDiscoveryFinding.mock.calls;
    expect(calls[0][0]).toBe("finding-1");
    expect(calls[1][0]).toBe("finding-2");
    expect(calls[1][1]).toEqual({ managed_identity_id: "identity-2", expected_run_id: "run-1", reason: "Payments owns both workflows" });
    await user.click(form.getByRole("button", { name: "Retry unfinished claims" }));
    await waitFor(() => expect(calls).toHaveLength(3));
    expect(calls[2]).toEqual(calls[1]);
    expect(await form.findByText("2 of 2 findings claimed")).toBeInTheDocument();
  });

  it("opens only the finding named by an alert even if the server returns another record for the same path", async () => {
    const { managed, foreign } = await seedHostKeys();
    const id = "ae343794-bbf2-566a-a7bb-053cccf85c98";
    apiMock.discoveryFindings.mockResolvedValue({ items: [managed, { ...foreign, id, ref: managed.ref, risk_score: 85 }], next_cursor: "irrelevant" });
    const user = userEvent.setup();
    renderDiscovery(["/discovery?finding_id=" + id]);
    const row = (await screen.findByText("/etc/demo/key.pem")).closest("tr")!;
    expect(apiMock.discoveryFindings).toHaveBeenCalledWith({ limit: 50, id });
    expect(within(row).getByText("Unmanaged")).toBeVisible();
    expect(within(row).getByText("85")).toBeVisible();
    expect(screen.getByText("Showing the finding linked to this alert.")).toBeVisible();
    expect(screen.queryByRole("button", { name: "Load more findings" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Show all findings" }));
    await waitFor(() => expect(screen.getAllByText("/etc/demo/key.pem")).toHaveLength(2));
    expect(findingsPages()).toHaveBeenLastCalledWith({ limit: 50, state: "open", excludeKind: "trust-store" });
  });

  it("takes an alert finding out of view if refreshing loses access and recovers after a successful read", async () => {
    const { foreign } = await seedHostKeys();
    const id = "ae343794-bbf2-566a-a7bb-053cccf85c98";
    apiMock.discoveryFindings.mockResolvedValue({ items: [{ ...foreign, id }] });
    const user = userEvent.setup();
    renderDiscovery(["/discovery?finding_id=" + id]);
    expect(await screen.findByText("/etc/other/key.pem")).toBeVisible();
    apiMock.discoveryFindings.mockRejectedValueOnce(new ApiError(403, JSON.stringify({ detail: "missing discovery:read" })));
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(apiMock.discoveryFindings).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByText("/etc/other/key.pem")).not.toBeInTheDocument());
    expect(screen.queryByText("Showing the finding linked to this alert.")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("/etc/other/key.pem")).toBeVisible();
    expect(findingsPages()).toHaveBeenLastCalledWith({ limit: 50, id });
  });

  it("does not widen a missing alert finding to unrelated matches", async () => {
    await seedHostKeys();
    renderDiscovery(["/discovery?finding_id=ae343794-bbf2-566a-a7bb-053cccf85c98"]);
    expect(await screen.findByText("The linked finding is unavailable.")).toBeVisible();
    expect(screen.queryByText("Showing the finding linked to this alert.")).not.toBeInTheDocument();
    expect(screen.queryByText("/etc/demo/key.pem")).not.toBeInTheDocument();
    expect(screen.queryByText("No discovery findings")).not.toBeInTheDocument();
  });

  it.each(["", "bad", "ae343794-bbf2-566a-a7bb-053cccf85c98&finding_id=ae343794-bbf2-566a-a7bb-053cccf85c97"])(
    "does not fetch the whole inventory for a malformed or ambiguous link %s",
    async (value) => {
      await seedHostKeys();
      const user = userEvent.setup();
      renderDiscovery(["/discovery?finding_id=" + value]);
      expect(await screen.findByText("The alert link is invalid.")).toBeVisible();
      await user.click(screen.getByRole("button", { name: "Refresh" }));
      expect(apiMock.discoveryFindings).not.toHaveBeenCalled();
      expect(screen.queryByText("/etc/demo/key.pem")).not.toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: "Show all findings" }));
      expect(await screen.findByText("/etc/demo/key.pem")).toBeVisible();
    },
  );

  async function seedHostKeys() {
    const sample = (await apiMock.discoveryFindings()).items[0];
    const managed = {
      ...sample,
      id: "host-1",
      kind: "private_key",
      ref: "/etc/demo/key.pem",
      managed_identity_id: "identity-1",
      triage_status: "managed",
      metadata: {},
    };
    const foreign = {
      ...sample,
      id: "host-2",
      kind: "private_key",
      ref: "/etc/other/key.pem",
      triage_status: "unmanaged",
      metadata: { managed_identity_id: "identity-1", identity_id: "identity-1" },
    };
    apiMock.discoveryFindings.mockReset().mockResolvedValue({ items: [managed, foreign] });
    return { managed, foreign };
  }

  it("shows the server-linked private key owner and identity in the row, detail and URL filter", async () => {
    await seedHostKeys();
    const user = userEvent.setup();
    renderDiscovery();
    const row = (await screen.findByText("/etc/demo/key.pem")).closest("tr")!;
    expect(await within(row).findByText("platform")).toBeVisible();
    expect(within(row).getByText("Private key")).toBeVisible();
    const other = screen.getByText("/etc/other/key.pem").closest("tr")!;
    expect(within(other).queryByText("platform")).not.toBeInTheDocument();
    expect(within(other).getByText("Private key")).toBeVisible();
    await user.click(within(row).getByRole("button", { name: "Review finding" }));
    const detail = within(screen.getByRole("heading", { name: "Finding detail" }).closest("aside")!);
    expect(detail.getByText("payments-api certificate")).toBeVisible();
    expect(detail.getByText("platform")).toBeVisible();
    expect(detail.getByText("Private key")).toBeVisible();
    await user.click(detail.getByRole("button", { name: "Close" }));
    await user.click(screen.getByRole("button", { name: "Filters" }));
    const filter = screen.getByRole("option", { name: "platform" }).closest("select")!;
    await user.selectOptions(filter, "platform");
    expect(screen.getByLabelText("location search")).toHaveTextContent("owner=platform");
    expect(screen.queryByText("/etc/other/key.pem")).not.toBeInTheDocument();
    expect(screen.getByText("/etc/demo/key.pem")).toBeVisible();
  });

  it("shows the latest observation and does not offer a second claim on a managed private key", async () => {
    const { managed } = await seedHostKeys();
    const first = "2026-11-02T08:40:00Z";
    const last = "2026-12-18T07:23:21Z";
    apiMock.discoveryFindings.mockResolvedValue({ items: [{ ...managed, first_seen_at: first, discovered_at: first, last_seen_at: last, seen_count: 3 }] });
    const user = userEvent.setup();
    renderDiscovery();
    const row = (await screen.findByText("/etc/demo/key.pem")).closest("tr")!;
    expect(row.querySelector("time")).toHaveAttribute("datetime", last);
    await user.click(within(row).getByRole("button", { name: "Review finding" }));
    const detail = within(screen.getByRole("heading", { name: "Finding detail" }).closest("aside")!);
    expect(detail.getByText("Sightings").nextElementSibling).toHaveTextContent("3");
    expect(detail.getByText("First seen").nextElementSibling).toHaveTextContent("Nov 2, 2026");
    expect(detail.getByText("Last seen").nextElementSibling).toHaveTextContent("Dec 18, 2026");
    expect(detail.getByRole("button", { name: "Claim" })).toBeDisabled();
    expect(detail.getByText("This finding is already managed.")).toBeVisible();
  });

  it("does not let source metadata replace a linked owner, including behind the first identity page", async () => {
    const { managed } = await seedHostKeys();
    apiMock.discoveryFindings.mockResolvedValue({ items: [{ ...managed, metadata: { owner: "unverified label" } }] });
    const identity = (await apiMock.identities())[0];
    apiMock.identities.mockResolvedValue([]);
    apiMock.getIdentity.mockResolvedValue(identity);
    renderDiscovery(["/discovery?owner=platform"]);
    const row = (await screen.findByText("/etc/demo/key.pem")).closest("tr")!;
    expect(within(row).getByText("platform")).toBeVisible();
    expect(within(row).queryByText("unverified label")).not.toBeInTheDocument();
    expect(apiMock.getIdentity).toHaveBeenCalledTimes(1);
    expect(apiMock.getIdentity.mock.calls[0][0]).toBe("identity-1");
  });

  it.each([["discovery:read"], ["discovery:read", "identities:read"]])("does not read an unauthorized owner directory for %s", async (...permissions) => {
    discoveryUser.permissions = permissions;
    await seedHostKeys();
    renderDiscovery();
    const row = (await screen.findByText("/etc/demo/key.pem")).closest("tr")!;
    expect(await within(row).findByText("Owner unavailable")).toBeVisible();
    await userEvent.click(within(row).getByRole("button", { name: "Review finding" }));
    const detail = within(screen.getByRole("heading", { name: "Finding detail" }).closest("aside")!);
    expect(detail.getByRole("button", { name: "Claim" })).toBeDisabled();
    expect(apiMock.owners).not.toHaveBeenCalled();
    if (!permissions.includes("identities:read")) expect(apiMock.identities).not.toHaveBeenCalled();
    expect(apiMock.getIdentity).not.toHaveBeenCalled();
    expect(within(row).queryByText("platform")).not.toBeInTheDocument();
  });

  it("drops a previously resolved owner after a failed directory refresh", async () => {
    await seedHostKeys();
    const user = userEvent.setup();
    renderDiscovery();
    const row = (await screen.findByText("/etc/demo/key.pem")).closest("tr")!;
    expect(await within(row).findByText("platform")).toBeVisible();
    apiMock.owners.mockRejectedValue(new ApiError(403, "access revoked"));
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    const current = () => within(screen.getByText("/etc/demo/key.pem").closest("tr")!);
    await waitFor(() => expect(current().getByText("Owner unavailable")).toBeVisible());
    expect(current().queryByText("platform")).not.toBeInTheDocument();
  });

  it("reads the owners again when the claim dialog opens, so an owner created meanwhile is offered", async () => {
    await seedHostKeys();
    const user = userEvent.setup();
    renderDiscovery();
    const row = (await screen.findByText("/etc/other/key.pem")).closest("tr")!;
    await user.click(within(row).getByRole("button", { name: "Review finding" }));
    const before = apiMock.owners.mock.calls.length;
    const detail = within(screen.getByRole("heading", { name: "Finding detail" }).closest("aside")!);
    await user.click(detail.getByRole("button", { name: "Claim" }));
    await waitFor(() => expect(apiMock.owners.mock.calls.length).toBeGreaterThan(before));
  });

  it("claims and dismisses findings while keeping owner and tag filters URL-addressable", async () => {
    const user = userEvent.setup();
    const initialPosture = await apiMock.nhiShadowPosture();
    apiMock.nhiShadowPosture.mockReset();
    apiMock.nhiShadowPosture.mockResolvedValueOnce(initialPosture).mockResolvedValue({
      ...initialPosture,
      generated_at: "2026-06-20T10:04:01Z",
      summary: { ...initialPosture.summary, unmanaged: 1, findings: 1 },
    });
    apiMock.claimDiscoveryFinding.mockResolvedValue({
      id: "finding-1",
      tenant_id: "tenant-1",
      run_id: "run-1",
      source_id: "source-1",
      kind: "x509_certificate",
      ref: "10.0.0.10:443",
      provenance: "network:10.0.0.10:443",
      fingerprint: "abcdef1234567890abcdef1234567890",
      risk_score: 10,
      metadata: { owner: "platform", team: "certops", tags: ["internet", "tls", "follow-up"] },
      discovered_at: "2026-06-20T10:02:04Z",
      triage_status: "managed",
      managed_identity_id: "identity-1",
      triage_reason: "matched managed certificate",
      triage_actor: "operator",
      triaged_at: "2026-06-20T10:04:00Z",
    });
    apiMock.dismissDiscoveryFinding.mockResolvedValue({
      id: "finding-2",
      tenant_id: "tenant-1",
      run_id: "run-1",
      source_id: "source-1",
      kind: "api_key",
      ref: "github:user/payments-ci/pat",
      provenance: "github:audit/pat-1",
      fingerprint: "1234567890abcdef1234567890abcdef",
      risk_score: 80,
      metadata: { owner: "payments", team: "payments", tags: ["orphaned"] },
      discovered_at: "2026-06-20T10:02:06Z",
      triage_status: "dismissed",
      triage_reason: "duplicate scanner evidence",
      triage_actor: "operator",
      triaged_at: "2026-06-20T10:05:00Z",
    });

    renderDiscovery();

    const attention = (await screen.findByText("What needs attention")).closest("section");
    expect(attention).toBeTruthy();
    expect(
      within(
        within(attention as HTMLElement)
          .getByText("Unmanaged")
          .closest(".rounded-panel") as HTMLElement,
      ).getByText("3"),
    ).toBeInTheDocument();

    const certRow = (await screen.findByText("10.0.0.10:443")).closest("tr");
    expect(certRow).toBeTruthy();
    expect(within(certRow as HTMLTableRowElement).getByText("platform")).toBeInTheDocument();

    await user.click(within(certRow as HTMLTableRowElement).getByRole("button", { name: "Review finding" }));
    const claimPanel = screen.getByRole("heading", { name: "Finding detail" }).closest("aside");
    expect(claimPanel).toBeTruthy();
    expect(within(claimPanel as HTMLElement).getByText("certops")).toBeInTheDocument();
    expect(within(claimPanel as HTMLElement).getByText("internet")).toBeInTheDocument();
    await user.click(within(claimPanel as HTMLElement).getByRole("button", { name: "Claim" }));
    expect(await screen.findByRole("option", { name: /payments-api certificate.*X.509 certificate.*issued/i })).toBeInTheDocument();
    expect(screen.queryByDisplayValue("identity-1")).not.toBeInTheDocument();
    await user.type(screen.getByRole("searchbox", { name: "Find a managed identity" }), "payments-api");
    await user.selectOptions(screen.getByLabelText("Managed identity"), "identity-1");
    expect(screen.getByText("payments-api certificate is issued. Type: X.509 certificate. Owner: platform.")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Reason"), "matched managed certificate");
    await user.clear(within(claimPanel as HTMLElement).getByLabelText("Tags"));
    await user.type(within(claimPanel as HTMLElement).getByLabelText("Tags"), "internet, tls, follow-up");
    await user.click(screen.getByRole("button", { name: "Claim as managed" }));

    expect(apiMock.claimDiscoveryFinding).toHaveBeenCalledWith("finding-1", {
      managed_identity_id: "identity-1",
      reason: "matched managed certificate",
      owner: "platform",
      team: "certops",
      tags: ["internet", "tls", "follow-up"],
    });
    expect(await within(certRow as HTMLTableRowElement).findByText("Managed")).toBeInTheDocument();
    expect(
      within(
        within(attention as HTMLElement)
          .getByText("Unmanaged")
          .closest(".rounded-panel") as HTMLElement,
      ).getByText("2"),
    ).toBeInTheDocument();
    expect(apiMock.nhiShadowPosture).toHaveBeenCalledTimes(2);
    await user.click(screen.getByText("Monitoring and exact scan evidence"));
    const shadow = screen.getByRole("heading", { name: "Shadow NHI posture" }).closest("section");
    expect(shadow).toBeTruthy();
    expect(
      within(
        within(shadow as HTMLElement)
          .getByText("Unmanaged")
          .closest(".ui-panel") as HTMLElement,
      ).getByText("1"),
    ).toBeInTheDocument();
    expect(await within(claimPanel as HTMLElement).findByText("follow-up")).toBeInTheDocument();
    await user.click(within(claimPanel as HTMLElement).getByRole("button", { name: "Close" }));

    const tokenRow = screen
      .getAllByText("github:user/payments-ci/pat")
      .map((node) => node.closest("tr"))
      .find((row) => row && within(row as HTMLTableRowElement).queryByRole("button", { name: "Review finding" }));
    expect(tokenRow).toBeTruthy();
    await user.click(within(tokenRow as HTMLTableRowElement).getByRole("button", { name: "Review finding" }));
    const tokenPanel = screen.getByRole("heading", { name: "Finding detail" }).closest("aside") as HTMLElement;
    await user.click(within(tokenPanel).getByText("More actions"));
    await user.click(within(tokenPanel).getByRole("button", { name: "Dismiss" }));
    await user.clear(screen.getByLabelText("Reason"));
    await user.type(screen.getByLabelText("Reason"), "duplicate scanner evidence");
    await user.click(screen.getByRole("button", { name: "Dismiss finding" }));

    expect(apiMock.dismissDiscoveryFinding).toHaveBeenCalledWith("finding-2", {
      reason: "duplicate scanner evidence",
      owner: "payments",
      team: "payments",
      tags: ["orphaned"],
    });
    expect(await within(tokenRow as HTMLTableRowElement).findByText("Dismissed")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Close" }));

    const findingsSection = screen.getByRole("heading", { name: "Credentials to review" }).closest("section");
    expect(findingsSection).toBeTruthy();
    await user.click(within(findingsSection as HTMLElement).getByRole("button", { name: "Filters" }));
    await user.selectOptions(screen.getByLabelText("Owner"), "platform");
    await user.selectOptions(screen.getByLabelText("Team"), "certops");
    await user.selectOptions(screen.getByLabelText("Tag"), "follow-up");
    await user.selectOptions(screen.getByLabelText("Triage status"), "managed");

    const params = new URLSearchParams(screen.getByLabelText("location search").textContent ?? "");
    expect(params.get("owner")).toBe("platform");
    expect(params.get("team")).toBe("certops");
    expect(params.get("tag")).toBe("follow-up");
    expect(params.get("triage")).toBe("managed");
    expect(screen.getByText("10.0.0.10:443")).toBeInTheDocument();
    expect(within(findingsSection as HTMLElement).queryByText("github:user/payments-ci/pat")).not.toBeInTheDocument();
  });

  it.each([
    [{ subject: "CN=caddy.example.test", sans: ["caddy.example.test"] }, "caddy.example.test"],
    [{ subject: "CN=caddy.example.test", sans: ["caddy.example.test", "caddy.example.test"] }, "caddy.example.test"],
    [{ subject: "CN=multi.example.test", sans: ["one.example.test", "two.example.test"] }, "CN=multi.example.test"],
    [{ subject: "CN=unknown.example.test", sans: [{ name: "untyped.example.test" }] }, "CN=unknown.example.test"],
  ])("suggests a certificate identity from unambiguous name evidence %j", async (metadata, expected) => {
    const findings = await apiMock.discoveryFindings.getMockImplementation()?.();
    apiMock.discoveryFindings.mockResolvedValue({
      ...findings,
      items: findings.items.map((f: { id: string }) => (f.id === "finding-1" ? { ...f, metadata } : f)),
    });
    const user = userEvent.setup();
    renderDiscovery();
    const row = (await screen.findByText("10.0.0.10:443")).closest("tr")!;
    await user.click(within(row).getByRole("button", { name: "Review finding" }));
    const panel = screen.getByRole("heading", { name: "Finding detail" }).closest("aside")!;
    await user.click(within(panel).getByRole("button", { name: "Claim" }));
    await user.click(screen.getByRole("button", { name: "Create identity from this finding" }));
    expect(screen.getByLabelText("Identity name")).toHaveValue(expected);
    await user.click(screen.getByRole("button", { name: "Create and select identity" }));
    expect(apiMock.createIdentity).toHaveBeenCalledWith(expect.objectContaining({ name: expected, kind: "x509_certificate" }));
  });

  it("creates and selects a managed identity from a finding without exposing a UUID field", async () => {
    const user = userEvent.setup();
    renderDiscovery();

    const certRow = (await screen.findByText("10.0.0.10:443")).closest("tr") as HTMLTableRowElement;
    await user.click(within(certRow).getByRole("button", { name: "Review finding" }));
    const claimPanel = screen.getByRole("heading", { name: "Finding detail" }).closest("aside") as HTMLElement;
    await user.click(within(claimPanel).getByRole("button", { name: "Claim" }));
    await user.click(screen.getByRole("button", { name: "Create identity from this finding" }));

    expect(screen.getByRole("heading", { name: "Create a managed identity here" })).toBeInTheDocument();
    expect(screen.getByLabelText("Identity name")).toHaveValue("10.0.0.10:443");
    expect(screen.getByLabelText("Credential type")).toHaveValue("x509_certificate");
    expect(screen.getByLabelText("Identity owner")).toHaveValue("owner-platform");
    expect(screen.queryByRole("textbox", { name: /identity id/i })).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Create and select identity" }));

    expect(apiMock.createIdentity).toHaveBeenCalledWith({
      name: "10.0.0.10:443",
      kind: "x509_certificate",
      owner_id: "owner-platform",
      attributes: {
        discovery_finding_id: "finding-1",
        discovery_ref: "10.0.0.10:443",
        discovery_source_id: "source-1",
      },
    });
    expect(await screen.findByText("10.0.0.10:443 is draft. Type: X.509 certificate. Owner: platform.")).toBeInTheDocument();
    expect(screen.getByLabelText("Managed identity")).toHaveValue("identity-created");
  });

  it("shows a failed region and its last good report beside a current region", async () => {
    const base = await apiMock.discoveryCoverage.getMockImplementation()?.();
    apiMock.discoveryCoverage.mockResolvedValue({
      ...base,
      classes: [{ class: "cloud-kms-key", status: "OBSERVED", source_kinds: ["cloud_kms_key"], observed_by: ["kms-east"] }],
      unknowns: [
        {
          kind: "source_failed",
          subject: "kms-west",
          detail: "Last successful run completed at 2026-06-19T10:00:00Z",
          action: "Fix and re-run the west region",
        },
      ],
    });
    renderDiscovery(["/discovery?tab=sources"]);
    const gap = (await screen.findByText("kms-west")).closest("li");
    expect(gap).toHaveTextContent("Last successful run completed at 2026-06-19T10:00:00Z");
    expect(gap).toHaveTextContent("Fix and re-run the west region");
    expect(screen.getByRole("cell", { name: "Observed by kms-east" })).toBeInTheDocument();
  });

  it("lists addresses seen outside every declared segment and declares one (A212)", async () => {
    const user = userEvent.setup();
    const base = await apiMock.discoveryCoverage.getMockImplementation()?.();
    apiMock.discoveryCoverage.mockResolvedValue({
      ...base,
      unknowns: [
        {
          kind: "addresses_outside_segments",
          subject: "1 address",
          detail: "trstctl's own sources saw these addresses outside every declared segment in the last 30 days",
          action: "declare a segment that covers them, or declare them out of scope",
        },
      ],
    });
    apiMock.coverageCandidates.mockResolvedValue({
      items: [{ address: "198.51.100.20:8443", sources: ["certificate_location"], last_seen: "2026-10-28T03:00:00Z", observations: 2 }],
      complete: false,
      window_days: 30,
      note: "Addresses trstctl's own sources saw outside every declared segment, excluded segments included.",
    });
    apiMock.createDiscoverySegment.mockResolvedValue({ id: "segment-seen", name: "seen-198-51-100-20", ranges: ["198.51.100.20"] });
    renderDiscovery(["/discovery?tab=sources"]);
    const panel = within(await screen.findByRole("region", { name: "Addresses seen outside every declared segment" }));
    expect(panel.getByText("198.51.100.20:8443")).toBeInTheDocument();
    expect(panel.getByText("certificate_location")).toBeInTheDocument();
    await user.click(panel.getByRole("button", { name: "Declare 198.51.100.20 as a segment" }));
    await waitFor(() =>
      expect(apiMock.createDiscoverySegment).toHaveBeenCalledWith(
        { name: "seen-198-51-100-20", ranges: ["198.51.100.20"], staleness_hours: 168 },
        expect.any(String),
      ),
    );
    expect(await panel.findByRole("status")).toHaveTextContent("Declared a segment for 198.51.100.20:8443.");
  });

  it("creates a network source with host:port targets and can queue a run", async () => {
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);

    const sourceForm = await screen.findByRole("form", { name: "Set up a discovery source" });
    expect(screen.getByRole("columnheader", { name: "Execution binding" })).toBeInTheDocument();
    expect(screen.getByText(/Relay · production-dmz/)).toBeInTheDocument();
    await user.type(within(sourceForm).getByLabelText("Source name"), "edge-2");
    await user.type(within(sourceForm).getByLabelText("Authorized scope"), "production-dmz");
    await user.type(within(sourceForm).getByLabelText("Network relay"), "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
    await user.type(within(sourceForm).getByLabelText(/Hosts, IPs/), "10.0.0.11:443\n10.0.0.12:8443");
    await user.click(within(sourceForm).getByRole("button", { name: "Review exact plan" }));
    await user.click(await within(sourceForm).findByRole("button", { name: "Save source" }));

    expect(apiMock.createDiscoverySource).toHaveBeenCalledWith({
      name: "edge-2",
      kind: "network",
      config: {
        targets: ["10.0.0.11:443", "10.0.0.12:8443"],
        ports: [443, 8443],
        segment: "production-dmz",
        relay_agent_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      },
    });

    await user.click(screen.getAllByRole("button", { name: "Run" })[0]);
    expect(apiMock.preflightDiscoverySource).toHaveBeenCalledWith("source-1");
    expect(apiMock.startDiscoveryRun).toHaveBeenCalledWith({ source_id: "source-1", dry_run: false });
  });

  it.each([
    {
      kind: "cloud_certificate",
      name: "prod-acm",
      provider: "aws-acm",
      fill: async (user: ReturnType<typeof userEvent.setup>, form: HTMLElement) => {
        await user.type(within(form).getByLabelText("Region"), "us-east-1");
        await user.type(within(form).getByLabelText("Access key ID reference"), "env:TRSTCTL_DISCOVERY_AWS_ACCESS_KEY_ID");
        await user.type(within(form).getByLabelText("Secret access key reference"), "env:TRSTCTL_DISCOVERY_AWS_SECRET_ACCESS_KEY");
      },
      config: {
        providers: [
          {
            provider: "aws-acm",
            region: "us-east-1",
            access_key_id_ref: "env:TRSTCTL_DISCOVERY_AWS_ACCESS_KEY_ID",
            secret_access_key_ref: "env:TRSTCTL_DISCOVERY_AWS_SECRET_ACCESS_KEY",
          },
        ],
      },
    },
    {
      kind: "cloud_secret",
      name: "prod-secret-metadata",
      provider: "aws-secrets-manager",
      fill: async (user: ReturnType<typeof userEvent.setup>, form: HTMLElement) => {
        await user.type(within(form).getByLabelText("Region"), "us-east-1");
        await user.type(within(form).getByLabelText("Access key ID reference"), "env:TRSTCTL_DISCOVERY_AWS_ACCESS_KEY_ID");
        await user.type(within(form).getByLabelText("Secret access key reference"), "env:TRSTCTL_DISCOVERY_AWS_SECRET_ACCESS_KEY");
      },
      config: {
        providers: [
          {
            provider: "aws-secrets-manager",
            region: "us-east-1",
            access_key_id_ref: "env:TRSTCTL_DISCOVERY_AWS_ACCESS_KEY_ID",
            secret_access_key_ref: "env:TRSTCTL_DISCOVERY_AWS_SECRET_ACCESS_KEY",
          },
        ],
      },
    },
    {
      kind: "secret_store",
      name: "prod-vault-metadata",
      provider: "hashicorp-vault",
      fill: async (user: ReturnType<typeof userEvent.setup>, form: HTMLElement) => {
        await user.type(within(form).getByLabelText("Vault URL"), "https://vault.example");
        await user.type(within(form).getByLabelText("Token reference"), "env:TRSTCTL_DISCOVERY_TOKEN");
        await user.clear(within(form).getByLabelText("KV mount"));
        await user.type(within(form).getByLabelText("KV mount"), "secret");
      },
      config: {
        providers: [
          {
            provider: "hashicorp-vault",
            vault_url: "https://vault.example",
            token_ref: "env:TRSTCTL_DISCOVERY_TOKEN",
            mount: "secret",
            api_version: "v1",
          },
        ],
      },
    },
    {
      // A172-L4: the generic high-entropy rule is offered only once content
      // inspection is chosen, and travels as its own opt-in.
      kind: "secret_store",
      name: "prod-vault-generic",
      provider: "hashicorp-vault",
      fill: async (user: ReturnType<typeof userEvent.setup>, form: HTMLElement) => {
        await user.type(within(form).getByLabelText("Vault URL"), "https://vault.example");
        await user.type(within(form).getByLabelText("Token reference"), "env:TRSTCTL_DISCOVERY_TOKEN");
        await user.clear(within(form).getByLabelText("KV mount"));
        await user.type(within(form).getByLabelText("KV mount"), "secret");
        expect(within(form).queryByLabelText(/Also report random-looking values no rule names/)).not.toBeInTheDocument();
        await user.click(within(form).getByLabelText(/Inspect secret content for certificates and credentials/));
        await user.click(within(form).getByLabelText(/Also report random-looking values no rule names/));
      },
      config: {
        providers: [
          {
            provider: "hashicorp-vault",
            vault_url: "https://vault.example",
            token_ref: "env:TRSTCTL_DISCOVERY_TOKEN",
            mount: "secret",
            api_version: "v1",
            inspect_content: true,
            generic_high_entropy: true,
          },
        ],
      },
    },
  ])("previews a reference-only $kind plan before saving", async ({ kind, name, provider, fill, config }) => {
    const user = userEvent.setup();
    renderDiscovery([`/discovery?tab=sources&kind=${kind}`]);

    const sourceForm = await screen.findByRole("form", { name: "Set up a discovery source" });
    await user.type(within(sourceForm).getByLabelText("Source name"), name);
    await user.selectOptions(within(sourceForm).getByLabelText("What should trstctl inspect?"), kind);
    await waitFor(() => expect(within(sourceForm).getByLabelText("Provider")).toHaveValue(provider));
    await fill(user, sourceForm);
    await user.click(within(sourceForm).getByRole("button", { name: "Review exact plan" }));

    expect(apiMock.previewDiscoveryPlan).toHaveBeenLastCalledWith({ name, kind, config });
    expect(apiMock.createDiscoverySource).not.toHaveBeenCalled();
    expect(await within(sourceForm).findByRole("region", { name: "Normalized discovery plan" })).toBeInTheDocument();
  });

  it("explains a missing relay before a discovery run can become a ghost queue", async () => {
    const user = userEvent.setup();
    apiMock.preflightDiscoverySource.mockResolvedValue({
      kind: "network",
      ready: false,
      execution: "network-role relay",
      connection_origin: "No network relay is enrolled",
      normalized_target_count: 2,
      preview_truncated: false,
      excluded_target_count: 0,
      child_job_count: 1,
      concurrency: 16,
      queue_depth: 256,
      estimated_upper_seconds: 10,
      permission: "discovery:write",
      data_handling: "Public metadata only.",
      side_effects: false,
      blocked_reasons: ["Enroll an agent with the network role before starting this source."],
    });
    renderDiscovery(["/discovery?tab=sources"]);

    await user.click((await screen.findAllByRole("button", { name: "Run" }))[0]);

    expect(apiMock.preflightDiscoverySource).toHaveBeenCalledWith("source-1");
    expect(apiMock.startDiscoveryRun).not.toHaveBeenCalled();
    expect(await screen.findByRole("alert")).toHaveTextContent("Enroll an agent with the network role before starting this source.");
  });

  it("shows relay segment and executing-agent provenance in run history", async () => {
    renderDiscovery(["/discovery?tab=runs"]);
    expect(await screen.findByRole("columnheader", { name: "Executor" })).toBeInTheDocument();
    expect(screen.getByText(/Relay · production-dmz · relay-agent-/)).toBeInTheDocument();
    expect(screen.getByText("Control plane")).toBeInTheDocument();
  });

  it.each([
    ["digicert-certcentral", "CertCentral account orders"],
    ["sectigo-scm", "Sectigo SCM certificate records"],
  ])("compares completed %s runs and shows the fingerprints on a replaced record", async (provider, title) => {
    const user = userEvent.setup();
    const seed = (await apiMock.discoveryRuns()).items[0];
    const run = {
      ...seed,
      id: "issuer-read",
      tenant_id: "tenant-a",
      status: "succeeded",
      execution: "control_plane",
      target_results: [{ kind: "cloud_provider", target: provider, status: "succeeded" }],
    };
    apiMock.discoveryRuns.mockResolvedValue({ items: [run] });
    apiMock.getDiscoveryRun.mockImplementation(async (id, after) => ({
      id,
      tenant_id: "tenant-a",
      account_changes:
        after === "0"
          ? {
              status: "compared",
              previous_run_id: "previous-read",
              next_after: "10",
              items: [
                {
                  order_id: "10",
                  status: "replaced",
                  previous_certificate_id: "12",
                  current_certificate_id: "19",
                  previous_fingerprint: "aa11",
                  current_fingerprint: "bb22",
                },
              ],
            }
          : {
              status: "compared",
              previous_run_id: "previous-read",
              items: [{ order_id: "20", status: "no_longer_reported", previous_certificate_id: "14", previous_fingerprint: "cc33" }],
            },
    }));
    renderDiscovery(["/discovery?tab=runs"]);
    await user.click(await screen.findByRole("button", { name: "Compare account orders" }));
    const dialog = within(screen.getByRole("dialog", { name: title }));
    await user.click(await dialog.findByText("Order 10 · Certificate replaced"));
    expect(dialog.getByText(/Previous certificate 12.*aa11/)).toBeVisible();
    expect(dialog.getByText(/Current certificate 19.*bb22/)).toBeVisible();
    expect(dialog.getByRole("link", { name: "Review renewal handoff" })).toHaveAttribute(
      "href",
      "/certificates?import=account&run=issuer-read&order=10&order_fingerprint=bb22",
    );
    expect(dialog.getByRole("link", { name: "Open previous certificate" })).toHaveAttribute("href", "/certificates?fingerprint=aa11");
    expect(dialog.getByRole("link", { name: "Open current certificate" })).toHaveAttribute("href", "/certificates?fingerprint=bb22");
    await user.click(dialog.getByRole("button", { name: "Next orders" }));
    expect(await dialog.findByText("Order 20 · No longer reported by this account")).toBeVisible();
    await user.click(dialog.getByText("Order 20 · No longer reported by this account"));
    expect(dialog.getByRole("link", { name: "Open previous certificate" })).toHaveAttribute("href", "/certificates?fingerprint=cc33");
    expect(dialog.queryByRole("link", { name: "Open current certificate" })).not.toBeInTheDocument();
    await user.click(dialog.getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    apiMock.getDiscoveryRun.mockRejectedValue(new ApiError(403, "discovery access revoked"));
    await user.click(await screen.findByRole("button", { name: "Compare account orders" }));
    const reopened = within(screen.getByRole("dialog", { name: title }));
    expect(reopened.queryByText("Order 10 · Certificate replaced")).not.toBeInTheDocument();
    expect(await reopened.findByRole("alert")).toBeVisible();
    expect(apiMock.getDiscoveryRun).toHaveBeenCalledWith("issuer-read", "10", { headers: { "X-Tenant-ID": "tenant-a" }, signal: expect.any(AbortSignal) });
  });

  it("runs the weak-key audit now from run history (AUD-O1)", async () => {
    const user = userEvent.setup();
    apiMock.runWeakKeyAudit.mockResolvedValue({ id: "7f3c2a10-0000-4000-8000-000000000001", source_id: "weak-key-source", status: "queued" });
    renderDiscovery(["/discovery?tab=runs"]);
    await user.click(await screen.findByRole("button", { name: "Run the weak-key audit now" }));
    expect(apiMock.runWeakKeyAudit).toHaveBeenCalledTimes(1);
    expect(await screen.findByText(/The weak-key audit is queued as run 7f3c2a10/)).toBeInTheDocument();
  });

  it("uses structured templates instead of primary JSON textareas for complex source creation", async () => {
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);

    await screen.findByRole("heading", { name: "Import sanitized observations" });
    const sourceForm = screen.getByRole("heading", { name: "Import sanitized observations" }).closest("form");
    expect(sourceForm).toBeTruthy();

    const complexSources = [
      { kind: "nhi_cross_surface", oldJsonLabel: "Observations JSON" },
      { kind: "api_key", oldJsonLabel: "Observations JSON" },
      { kind: "oauth_grant", oldJsonLabel: "OAuth grants JSON" },
      { kind: "service_account", oldJsonLabel: "Service accounts JSON" },
      { kind: "nhi_behavior", oldJsonLabel: "Behavior events JSON" },
      { kind: "credential_compromise", oldJsonLabel: "Compromise signals JSON" },
      { kind: "k8s_ingress_gateway", oldJsonLabel: "Kubernetes resources JSON" },
    ];

    for (const source of complexSources) {
      await user.selectOptions(within(sourceForm as HTMLFormElement).getByLabelText("Kind"), source.kind);

      expect(within(sourceForm as HTMLFormElement).queryByLabelText(source.oldJsonLabel)).not.toBeInTheDocument();
      expect(within(sourceForm as HTMLFormElement).getByLabelText("Source template")).toBeInTheDocument();
      expect(
        within(sourceForm as HTMLFormElement).getByRole("button", {
          name: source.kind === "nhi_cross_surface" ? "Load complete sample" : "Load sample",
        }),
      ).toBeInTheDocument();
      expect(within(sourceForm as HTMLFormElement).getByLabelText("CSV upload")).toBeInTheDocument();
      expect(within(sourceForm as HTMLFormElement).getByRole("button", { name: "Advanced JSON import" })).toBeInTheDocument();
    }
  });

  it("loads a complete six-surface NHI sample and explains the full evidence rule before submission", async () => {
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);

    await screen.findByRole("heading", { name: "Import sanitized observations" });
    const sourceForm = screen.getByRole("heading", { name: "Import sanitized observations" }).closest("form");
    expect(sourceForm).toBeTruthy();
    const form = within(sourceForm as HTMLFormElement);

    await user.selectOptions(form.getByLabelText("Kind"), "nhi_cross_surface");
    expect(form.getByText("Required evidence: one metadata-only observation from each surface — IdP, Cloud, SaaS, On-prem, Code, and CI.")).toBeInTheDocument();
    await user.click(form.getByRole("button", { name: "Load complete sample" }));

    expect(form.getByLabelText("Name")).toHaveValue("NHI surfaces sample");
    const surfaceFields = form.getAllByLabelText("Surface") as HTMLSelectElement[];
    expect(surfaceFields).toHaveLength(6);
    expect(surfaceFields.map((field) => field.value)).toEqual(["idp", "cloud", "saas", "on_prem", "code", "ci"]);
    expect(form.getByText("6 of 6 required surfaces included")).toBeInTheDocument();

    await user.click(form.getByRole("button", { name: "Create source" }));

    const request = apiMock.createDiscoverySource.mock.calls.at(-1)?.[0];
    expect(request).toMatchObject({ name: "NHI surfaces sample", kind: "nhi_cross_surface" });
    expect(request?.config.observations).toHaveLength(6);
  });

  it("reports every missing NHI surface together before calling the API", async () => {
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);

    await screen.findByRole("heading", { name: "Import sanitized observations" });
    const sourceForm = screen.getByRole("heading", { name: "Import sanitized observations" }).closest("form");
    expect(sourceForm).toBeTruthy();
    const form = within(sourceForm as HTMLFormElement);
    await user.type(form.getByLabelText("Name"), "incomplete-cross-surface");
    await user.selectOptions(form.getByLabelText("Kind"), "nhi_cross_surface");
    await user.click(form.getByRole("button", { name: "Advanced JSON import" }));
    fireEvent.change(form.getByLabelText("NHI surfaces JSON import"), {
      target: { value: JSON.stringify([{ surface: "idp", system: "okta", external_id: "app/payments" }]) },
    });

    await user.click(form.getByRole("button", { name: "Create source" }));

    expect(apiMock.createDiscoverySource).not.toHaveBeenCalled();
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "NHI surfaces require one metadata-only observation from every surface. Missing: Cloud, SaaS, On-prem, Code, CI.",
    );
  });

  it("creates a cross-surface NHI source from metadata-only observations", async () => {
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);

    await screen.findByRole("heading", { name: "Import sanitized observations" });
    const sourceForm = screen.getByRole("heading", { name: "Import sanitized observations" }).closest("form");
    expect(sourceForm).toBeTruthy();
    await user.type(within(sourceForm as HTMLFormElement).getByLabelText("Name"), "nhi-quarterly");
    await user.selectOptions(within(sourceForm as HTMLFormElement).getByLabelText("Kind"), "nhi_cross_surface");
    await user.click(within(sourceForm as HTMLFormElement).getByRole("button", { name: "Advanced JSON import" }));
    fireEvent.change(within(sourceForm as HTMLFormElement).getByLabelText("NHI surfaces JSON import"), {
      target: {
        value: JSON.stringify([
          { surface: "idp", system: "okta", external_id: "app/payments", principal: "payments-api" },
          { surface: "cloud", system: "aws-iam", external_id: "role/payments-prod", principal: "payments-role" },
          { surface: "saas", system: "github", external_id: "app/installations/42", principal: "payments-ci-app" },
          { surface: "on_prem", system: "ldap", external_id: "svc-payments", principal: "svc-payments" },
          { surface: "code", system: "github-code-search", external_id: "repo/payments/path/deploy.yaml", principal: "payments-deploy-key" },
          { surface: "ci", system: "github-actions", external_id: "repo/payments/env/prod", principal: "payments-ci-token" },
        ]),
      },
    });
    await user.click(within(sourceForm as HTMLFormElement).getByRole("button", { name: "Create source" }));

    expect(apiMock.createDiscoverySource).toHaveBeenCalledWith({
      name: "nhi-quarterly",
      kind: "nhi_cross_surface",
      config: {
        observations: expect.arrayContaining([
          expect.objectContaining({ surface: "idp", system: "okta" }),
          expect.objectContaining({ surface: "ci", system: "github-actions" }),
        ]),
      },
    });
  });

  it("creates a reference-only AD CS source for a network relay", async () => {
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);

    const sourceForm = await screen.findByRole("form", { name: "Set up a discovery source" });
    const form = within(sourceForm);
    await user.type(form.getByLabelText("Source name"), "corp-adcs");
    await user.selectOptions(form.getByLabelText("What should trstctl inspect?"), "adcs");
    await user.clear(form.getByLabelText("Directory URL"));
    await user.type(form.getByLabelText("Directory URL"), "ldaps://dc01.corp.example:636");
    await user.type(form.getByLabelText("Configuration naming context"), "CN=Configuration,DC=corp,DC=example");
    await user.type(form.getByLabelText("Bind identity"), "CN=trstctl-reader,OU=Service Accounts,DC=corp,DC=example");
    await user.type(form.getByLabelText("Password reference"), "secret://adcs/domain-reader");
    await user.type(form.getByLabelText("Directory CA reference"), "secret://adcs/directory-ca");
    await user.type(form.getByLabelText("Expected directory name"), "dc01.corp.example");
    await user.type(form.getByLabelText("Network relay"), "11111111-1111-4111-8111-111111111111");
    await user.click(form.getByRole("checkbox", { name: /Read nested enrollment groups/ }));
    await user.type(form.getByLabelText("Membership domain naming context"), "DC=corp,DC=example");
    await user.click(form.getByText("Enrollment endpoint boundary"));
    await user.type(form.getByLabelText("Enrollment endpoints"), "Corporate web enrollment | web_enrollment | https://certs.corp.example/certsrv/");
    await user.click(form.getByRole("checkbox", { name: /Allow an approved private endpoint/ }));
    await user.type(form.getByLabelText("Approved private endpoint CIDRs"), "10.42.0.0/16");
    await user.click(form.getByRole("button", { name: "Review exact plan" }));
    await user.click(await form.findByRole("button", { name: "Save source" }));

    expect(apiMock.createDiscoverySource).toHaveBeenCalledWith({
      name: "corp-adcs",
      kind: "adcs",
      config: {
        nested_groups_enabled: true,
        membership_domain_dn: "DC=corp,DC=example",
        url: "ldaps://dc01.corp.example:636",
        configuration_dn: "CN=Configuration,DC=corp,DC=example",
        bind_dn: "CN=trstctl-reader,OU=Service Accounts,DC=corp,DC=example",
        password_ref: "secret://adcs/domain-reader",
        tls_ca_ref: "secret://adcs/directory-ca",
        tls_server_name: "dc01.corp.example",
        relay_agent_id: "11111111-1111-4111-8111-111111111111",
        enrollment_endpoints: [
          {
            enrollment_service: "Corporate web enrollment",
            kind: "web_enrollment",
            url: "https://certs.corp.example/certsrv/",
          },
        ],
        allow_private_endpoint: true,
        private_egress_cidrs: ["10.42.0.0/16"],
      },
    });
  });

  it("creates an API-key and token source from metadata-only observations", async () => {
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);

    await screen.findByRole("heading", { name: "Import sanitized observations" });
    const sourceForm = screen.getByRole("heading", { name: "Import sanitized observations" }).closest("form");
    expect(sourceForm).toBeTruthy();
    await user.type(within(sourceForm as HTMLFormElement).getByLabelText("Name"), "tokens-quarterly");
    await user.selectOptions(within(sourceForm as HTMLFormElement).getByLabelText("Kind"), "api_key");
    await user.click(within(sourceForm as HTMLFormElement).getByRole("button", { name: "Advanced JSON import" }));
    fireEvent.change(within(sourceForm as HTMLFormElement).getByLabelText("API keys JSON import"), {
      target: {
        value: JSON.stringify([
          {
            surface: "saas",
            system: "github",
            external_id: "user/payments-ci/pat",
            principal: "payments-ci",
            credential_kind: "personal_access_token",
            credential_ref: "github:user/payments-ci/pat",
            masked_fingerprint: "sha256:github-pat-ref",
            evidence_refs: ["github:audit/pat-1"],
          },
          {
            surface: "cloud",
            system: "aws-iam",
            external_id: "access-key/AKIAEXAMPLE",
            principal: "arn:aws:iam::111111111111:user/payments-deploy",
            credential_kind: "access_key",
            credential_ref: "aws-iam:111111111111:access-key/AKIAEXAMPLE",
            masked_fingerprint: "sha256:aws-access-key-ref",
            evidence_refs: ["aws-iam:credential-report"],
          },
        ]),
      },
    });
    await user.click(within(sourceForm as HTMLFormElement).getByRole("button", { name: "Review exact plan" }));

    const expectedConfig = {
      observations: expect.arrayContaining([
        expect.objectContaining({ system: "github", credential_kind: "personal_access_token" }),
        expect.objectContaining({ system: "aws-iam", credential_kind: "access_key" }),
      ]),
    };
    expect(apiMock.previewDiscoveryPlan).toHaveBeenCalledWith({
      name: "tokens-quarterly",
      kind: "api_key",
      config: expectedConfig,
    });
    expect(apiMock.createDiscoverySource).not.toHaveBeenCalled();
    expect(await within(sourceForm as HTMLFormElement).findByRole("region", { name: "API key discovery plan" })).toBeInTheDocument();

    await user.click(within(sourceForm as HTMLFormElement).getByRole("button", { name: "Create source" }));

    expect(apiMock.createDiscoverySource).toHaveBeenCalledWith({
      name: "tokens-quarterly",
      kind: "api_key",
      config: expectedConfig,
    });
  });

  it("fails closed before saving when the API-key discovery plan is unavailable", async () => {
    apiMock.previewDiscoveryPlan.mockRejectedValueOnce(new ApiError(503, JSON.stringify({ detail: "plan oracle unavailable" })));
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);

    const importForm = (await screen.findByRole("heading", { name: "Import sanitized observations" })).closest("form");
    expect(importForm).toBeTruthy();
    const form = within(importForm as HTMLFormElement);
    await user.type(form.getByLabelText("Name"), "tokens-blocked");
    await user.selectOptions(form.getByLabelText("Kind"), "api_key");
    await user.click(form.getByRole("button", { name: "Load sample" }));
    await user.click(form.getByRole("button", { name: "Review exact plan" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("plan oracle unavailable");
    expect(apiMock.createDiscoverySource).not.toHaveBeenCalled();
    expect(form.queryByRole("button", { name: "Create source" })).not.toBeInTheDocument();
  });

  it("keeps API-key source creation locked when the server blocks the exact plan", async () => {
    apiMock.previewDiscoveryPlan.mockResolvedValueOnce({
      ready: false,
      side_effects: false,
      permission: "discovery:write",
      data_handling: "Metadata only; token values are rejected.",
      blocked_reasons: ["The metadata boundary could not be proved."],
    });
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);

    const importForm = (await screen.findByRole("heading", { name: "Import sanitized observations" })).closest("form");
    expect(importForm).toBeTruthy();
    const form = within(importForm as HTMLFormElement);
    await user.type(form.getByLabelText("Name"), "tokens-server-blocked");
    await user.selectOptions(form.getByLabelText("Kind"), "api_key");
    await user.click(form.getByRole("button", { name: "Load sample" }));
    await user.click(form.getByRole("button", { name: "Review exact plan" }));

    expect(await form.findByText("The metadata boundary could not be proved.")).toBeInTheDocument();
    expect(apiMock.createDiscoverySource).not.toHaveBeenCalled();
    expect(form.queryByRole("button", { name: "Create source" })).not.toBeInTheDocument();
    expect(form.getByRole("button", { name: "Review exact plan" })).toBeInTheDocument();
  });

  it("invalidates an approved API-key plan when the exact draft changes", async () => {
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);

    const importForm = (await screen.findByRole("heading", { name: "Import sanitized observations" })).closest("form");
    expect(importForm).toBeTruthy();
    const form = within(importForm as HTMLFormElement);
    const name = form.getByLabelText("Name");
    await user.type(name, "tokens-before-change");
    await user.selectOptions(form.getByLabelText("Kind"), "api_key");
    await user.click(form.getByRole("button", { name: "Load sample" }));
    await user.click(form.getByRole("button", { name: "Review exact plan" }));
    expect(await form.findByRole("button", { name: "Create source" })).toBeInTheDocument();

    await user.clear(name);
    await user.type(name, "tokens-after-change");

    expect(form.queryByRole("region", { name: "API key discovery plan" })).not.toBeInTheDocument();
    expect(form.queryByRole("button", { name: "Create source" })).not.toBeInTheDocument();
    await user.click(form.getByRole("button", { name: "Review exact plan" }));
    expect(apiMock.previewDiscoveryPlan).toHaveBeenCalledTimes(2);
    expect(apiMock.previewDiscoveryPlan).toHaveBeenLastCalledWith(expect.objectContaining({ name: "tokens-after-change", kind: "api_key" }));
    expect(apiMock.createDiscoverySource).not.toHaveBeenCalled();
  });

  it("creates an OAuth grant source from metadata-only app consent records", async () => {
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);

    await screen.findByRole("heading", { name: "Import sanitized observations" });
    const sourceForm = screen.getByRole("heading", { name: "Import sanitized observations" }).closest("form");
    expect(sourceForm).toBeTruthy();
    await user.type(within(sourceForm as HTMLFormElement).getByLabelText("Name"), "oauth-quarterly");
    await user.selectOptions(within(sourceForm as HTMLFormElement).getByLabelText("Kind"), "oauth_grant");
    const csv = [
      "provider,app_id,app_name,principal,resource,scopes,consent_type,third_party,owner,publisher_verified,threat_signals,evidence_refs",
      'okta,0oa-payments,Payments BI Export,payments-bi-export,google-workspace,"drive.readonly, admin.directory.user.readonly",admin,true,finance-platform,false,consent_phishing,okta:audit/consent-42',
    ].join("\n");
    await user.upload(within(sourceForm as HTMLFormElement).getByLabelText("CSV upload"), new File([csv], "oauth-grants.csv", { type: "text/csv" }));
    await user.click(within(sourceForm as HTMLFormElement).getByRole("button", { name: "Create source" }));

    expect(apiMock.createDiscoverySource).toHaveBeenCalledWith({
      name: "oauth-quarterly",
      kind: "oauth_grant",
      config: {
        grants: [
          expect.objectContaining({
            provider: "okta",
            app_id: "0oa-payments",
            resource: "google-workspace",
            publisher_verified: false,
            threat_signals: ["consent_phishing"],
            evidence_refs: ["okta:audit/consent-42"],
          }),
        ],
      },
    });
  });

  it("creates a service-account source from AD and cloud inventory metadata", async () => {
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);

    await screen.findByRole("heading", { name: "Import sanitized observations" });
    const sourceForm = screen.getByRole("heading", { name: "Import sanitized observations" }).closest("form");
    expect(sourceForm).toBeTruthy();
    await user.type(within(sourceForm as HTMLFormElement).getByLabelText("Name"), "service-accounts");
    await user.selectOptions(within(sourceForm as HTMLFormElement).getByLabelText("Kind"), "service_account");
    await user.click(within(sourceForm as HTMLFormElement).getByRole("button", { name: "Advanced JSON import" }));
    fireEvent.change(within(sourceForm as HTMLFormElement).getByLabelText("Service accounts JSON import"), {
      target: {
        value: JSON.stringify([
          {
            surface: "active_directory",
            provider: "ad",
            directory: "corp.example",
            account_id: "S-1-5-21-1000",
            principal: "svc-payments@corp.example",
            owner: "identity",
            groups: ["CN=Payments,OU=Service Accounts,DC=corp,DC=example"],
            credential_refs: ["ad:corp.example:svc-payments"],
          },
          {
            surface: "cloud",
            provider: "aws-iam",
            directory: "111111111111",
            account_id: "role/payments-prod",
            principal: "arn:aws:iam::111111111111:role/payments-prod",
            owner: "platform",
            privileged: true,
            roles: ["AdministratorAccess"],
            credential_refs: ["aws:iam:role/payments-prod"],
          },
        ]),
      },
    });
    await user.click(within(sourceForm as HTMLFormElement).getByRole("button", { name: "Create source" }));

    expect(apiMock.createDiscoverySource).toHaveBeenCalledWith({
      name: "service-accounts",
      kind: "service_account",
      config: {
        accounts: [
          expect.objectContaining({ surface: "active_directory", provider: "ad" }),
          expect.objectContaining({ surface: "cloud", provider: "aws-iam", privileged: true }),
        ],
      },
    });
  });

  it("creates an NHI behavior source from metadata-only activity events", async () => {
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);

    await screen.findByRole("heading", { name: "Import sanitized observations" });
    const sourceForm = screen.getByRole("heading", { name: "Import sanitized observations" }).closest("form");
    expect(sourceForm).toBeTruthy();
    await user.type(within(sourceForm as HTMLFormElement).getByLabelText("Name"), "behavior-quarterly");
    await user.selectOptions(within(sourceForm as HTMLFormElement).getByLabelText("Kind"), "nhi_behavior");
    await user.click(within(sourceForm as HTMLFormElement).getByRole("button", { name: "Advanced JSON import" }));
    fireEvent.change(within(sourceForm as HTMLFormElement).getByLabelText("NHI behavior JSON import"), {
      target: {
        value: JSON.stringify([
          {
            principal: "payments-api",
            occurred_at: "2026-06-01T10:00:00Z",
            ip: "198.51.100.10",
            geo: "US",
            user_agent: "payments-agent/1.0",
            usage_count: 10,
            baseline: true,
          },
          {
            principal: "payments-api",
            occurred_at: "2026-06-02T02:15:00Z",
            ip: "203.0.113.9",
            geo: "DE",
            user_agent: "curl/8.7",
            usage_count: 90,
          },
        ]),
      },
    });
    await user.click(within(sourceForm as HTMLFormElement).getByRole("button", { name: "Create source" }));

    expect(apiMock.createDiscoverySource).toHaveBeenCalledWith({
      name: "behavior-quarterly",
      kind: "nhi_behavior",
      config: {
        business_hours: { start_hour: 8, end_hour: 18 },
        events: [expect.objectContaining({ principal: "payments-api", baseline: true }), expect.objectContaining({ principal: "payments-api", geo: "DE" })],
      },
    });
  });

  it("creates a compromised-credential source from metadata-only external signals", async () => {
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);

    await screen.findByRole("heading", { name: "Import sanitized observations" });
    const sourceForm = screen.getByRole("heading", { name: "Import sanitized observations" }).closest("form");
    expect(sourceForm).toBeTruthy();
    await user.type(within(sourceForm as HTMLFormElement).getByLabelText("Name"), "compromise-signals");
    await user.selectOptions(within(sourceForm as HTMLFormElement).getByLabelText("Kind"), "credential_compromise");
    await user.click(within(sourceForm as HTMLFormElement).getByRole("button", { name: "Advanced JSON import" }));
    fireEvent.change(within(sourceForm as HTMLFormElement).getByLabelText("Compromised credentials JSON import"), {
      target: {
        value: JSON.stringify([
          {
            principal: "payments-api",
            credential_ref: "api-token:payments-ci",
            credential_kind: "api_token",
            provider: "github-actions",
            detector: "honeytoken",
            observed_at: "2026-06-03T03:15:00Z",
            reason: "revoked token replayed from unfamiliar network",
            confidence: "critical",
            evidence_refs: ["audit:api-token-use/evt-42"],
          },
        ]),
      },
    });
    await user.click(within(sourceForm as HTMLFormElement).getByRole("button", { name: "Create source" }));

    expect(apiMock.createDiscoverySource).toHaveBeenCalledWith({
      name: "compromise-signals",
      kind: "credential_compromise",
      config: {
        signals: [
          expect.objectContaining({
            principal: "payments-api",
            credential_ref: "api-token:payments-ci",
            detector: "honeytoken",
          }),
        ],
      },
    });
  });

  it("creates a privileged account sign-in source naming a provider that can read sign-ins (A274)", async () => {
    const user = userEvent.setup();
    apiMock.dynamicSecretProviders.mockResolvedValue({
      configured_providers: [
        { id: "lab-host", label: "Lab host", type: "unix", ready: true, allowed_roles: ["host/single"] },
        { id: "orders-db", label: "Orders database", type: "postgresql", ready: true, allowed_roles: ["db/orders"] },
        { id: "okta-org", label: "Okta", type: "okta-user", ready: true, allowed_roles: ["bg/okta"] },
      ],
    });
    renderDiscovery(["/discovery?tab=sources"]);

    await screen.findByRole("heading", { name: "Import sanitized observations" });
    const sourceForm = screen.getByRole("heading", { name: "Import sanitized observations" }).closest("form") as HTMLFormElement;
    await user.type(within(sourceForm).getByLabelText("Name"), "orders-db-signins");
    await user.selectOptions(within(sourceForm).getByLabelText("Kind"), "pam_signin");
    const provider = await within(sourceForm).findByLabelText("Provider");
    expect(within(provider).queryByRole("option", { name: "Okta (okta-user)" })).not.toBeInTheDocument();
    await user.selectOptions(provider, "orders-db");
    await user.type(within(sourceForm).getByLabelText("Lookback (seconds, optional)"), "900");
    await user.click(within(sourceForm).getByRole("button", { name: "Create source" }));

    expect(apiMock.createDiscoverySource).toHaveBeenCalledWith({
      name: "orders-db-signins",
      kind: "pam_signin",
      config: { provider_id: "orders-db", lookback_seconds: 900 },
    });
  });

  it("creates a Kubernetes ingress/gateway source from metadata-only TLS resources", async () => {
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);

    await screen.findByRole("heading", { name: "Import sanitized observations" });
    const sourceForm = screen.getByRole("heading", { name: "Import sanitized observations" }).closest("form");
    expect(sourceForm).toBeTruthy();
    await user.type(within(sourceForm as HTMLFormElement).getByLabelText("Name"), "k8s-tls");
    await user.selectOptions(within(sourceForm as HTMLFormElement).getByLabelText("Kind"), "k8s_ingress_gateway");
    await user.click(within(sourceForm as HTMLFormElement).getByRole("button", { name: "Advanced JSON import" }));
    fireEvent.change(within(sourceForm as HTMLFormElement).getByLabelText("Kubernetes TLS JSON import"), {
      target: {
        value: JSON.stringify([
          {
            kind: "Ingress",
            namespace: "payments",
            name: "payments-web",
            tls_secret_name: "payments-web-tls",
            hosts: ["payments.example.com"],
            auto_issue: true,
          },
          {
            kind: "Gateway",
            namespace: "edge",
            name: "public",
            tls_secret_name: "edge-public-tls",
            hosts: ["edge.example.com", "api.example.com"],
            auto_issue: true,
          },
        ]),
      },
    });
    await user.click(within(sourceForm as HTMLFormElement).getByRole("button", { name: "Create source" }));

    expect(apiMock.createDiscoverySource).toHaveBeenCalledWith({
      name: "k8s-tls",
      kind: "k8s_ingress_gateway",
      config: {
        resources: [
          expect.objectContaining({ kind: "Ingress", namespace: "payments", tls_secret_name: "payments-web-tls" }),
          expect.objectContaining({ kind: "Gateway", namespace: "edge", tls_secret_name: "edge-public-tls" }),
        ],
      },
    });
  });

  it("uses permission and empty states when discovery records are unavailable or absent", async () => {
    apiMock.discoverySources.mockRejectedValueOnce(new ApiError(403, JSON.stringify({ detail: "missing discovery:read" })));
    apiMock.discoverySchedules.mockResolvedValueOnce({ items: [] });
    apiMock.discoveryRuns.mockResolvedValueOnce({ items: [] });
    apiMock.discoveryFindings.mockResolvedValueOnce({ items: [] });
    const user = userEvent.setup();
    renderDiscovery();

    expect(await screen.findByText("Permission denied")).toBeInTheDocument();
    expect(screen.getByText("missing discovery:read")).toBeInTheDocument();
    expect(screen.getByText("No discovery findings")).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "Schedules" }));
    expect(screen.getByText("No discovery schedules")).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "Runs" }));
    expect(screen.getByText("No discovery runs")).toBeInTheDocument();
  });

  it("AUD-71 renders the served failure detail and parent refresh reloads CT state", async () => {
    apiMock.discoveryRuns.mockResolvedValueOnce({
      items: [
        {
          id: "run-failed",
          tenant_id: "tenant-1",
          source_id: "source-1",
          status: "failed",
          dry_run: false,
          execution: "control_plane",
          targets: 1,
          discovered: 0,
          failed: 1,
          rejected: 0,
          blocked: 0,
          error: "ctmonitor: GET /ct/v1/get-sth: 404 Not Found",
          created_at: "2026-06-20T10:02:00Z",
          completed_at: "2026-06-20T10:02:05Z",
        },
      ],
    });
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=runs"]);

    expect(await screen.findByText("ctmonitor: GET /ct/v1/get-sth: 404 Not Found")).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "What was found" }));
    await waitFor(() => expect(apiMock.ctMonitoring).toHaveBeenCalledTimes(1));
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(apiMock.ctMonitoring).toHaveBeenCalledTimes(2));
  });

  it("B15-L1 binds a Kubernetes TLS source to the host-role agent running in the cluster", async () => {
    const agent = (id: string, name: string, roles: Array<"host" | "network">, offboarded?: string) => ({
      id,
      name,
      roles,
      status: "active",
      ...(offboarded ? { offboarded_at: offboarded } : {}),
    });
    apiMock.agents.mockResolvedValue([
      agent("a1b2c3d4-0000-4000-8000-000000000001", "payments-cluster", ["host"]),
      agent("a1b2c3d4-0000-4000-8000-000000000002", "dmz-relay", ["network"]),
      agent("a1b2c3d4-0000-4000-8000-000000000003", "retired-cluster", ["host"], "2026-10-01T00:00:00Z"),
    ]);
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);

    await screen.findByRole("heading", { name: "Import sanitized observations" });
    const sourceForm = screen.getByRole("heading", { name: "Import sanitized observations" }).closest("form") as HTMLFormElement;
    await user.type(within(sourceForm).getByLabelText("Name"), "payments-k8s");
    await user.selectOptions(within(sourceForm).getByLabelText("Kind"), "k8s_ingress_gateway");
    await user.click(within(sourceForm).getByRole("button", { name: "Advanced JSON import" }));
    fireEvent.change(within(sourceForm).getByLabelText("Kubernetes TLS JSON import"), {
      target: {
        value: JSON.stringify([
          { kind: "Ingress", namespace: "payments", name: "payments-web", tls_secret_name: "payments-web-tls", hosts: ["payments.example.com"] },
        ]),
      },
    });

    const delivery = within(sourceForm).getByRole("group", { name: "In-cluster delivery" });
    const agentPicker = within(delivery).getByLabelText("Cluster agent");
    await waitFor(() => expect(within(agentPicker).getAllByRole("option")).toHaveLength(2));
    expect(within(agentPicker).getByRole("option", { name: "None (inventory only)" })).toBeInTheDocument();
    expect(within(agentPicker).getByRole("option", { name: /payments-cluster/ })).toBeInTheDocument();
    expect(within(delivery).queryByLabelText(/Certificate owner/)).not.toBeInTheDocument();

    await user.selectOptions(agentPicker, "a1b2c3d4-0000-4000-8000-000000000001");
    const ownerPicker = within(delivery).getByLabelText(/Certificate owner/);
    expect(ownerPicker).toBeRequired();
    await user.selectOptions(ownerPicker, "owner-platform");
    await user.type(within(delivery).getByLabelText("Verify address"), "ingress-nginx-controller.ingress-nginx.svc:443");
    await user.click(within(sourceForm).getByRole("button", { name: "Create source" }));

    expect(apiMock.createDiscoverySource).toHaveBeenCalledWith({
      name: "payments-k8s",
      kind: "k8s_ingress_gateway",
      config: expect.objectContaining({
        cluster_agent_id: "a1b2c3d4-0000-4000-8000-000000000001",
        owner_id: "owner-platform",
        verify_address: "ingress-nginx-controller.ingress-nginx.svc:443",
        resources: [expect.objectContaining({ kind: "Ingress", namespace: "payments", tls_secret_name: "payments-web-tls" })],
      }),
    });
  });

  it("B15-L1 counts Kubernetes TLS resources queued for or delivered by the cluster agent apart from failures", async () => {
    apiMock.discoveryRuns.mockResolvedValueOnce({
      items: [
        {
          id: "run-k8s-delivery",
          tenant_id: "tenant-1",
          source_id: "source-k8s",
          status: "partial",
          dry_run: false,
          execution: "control_plane",
          targets: 3,
          discovered: 3,
          failed: 0,
          rejected: 0,
          blocked: 0,
          error: "1 Kubernetes TLS resource was not delivered: this resource's identity is retired; it is not delivered again",
          target_results: [
            { kind: "k8s_tls_auto_issuance", target: "Gateway:edge/gw", status: "delivered" },
            { kind: "k8s_tls_auto_issuance", target: "Ingress:payments/api", status: "delivery_queued" },
            {
              kind: "k8s_tls_auto_issuance",
              target: "Ingress:payments/web",
              status: "not_delivered",
              error: "this resource's identity is retired; it is not delivered again",
            },
          ],
          created_at: "2026-10-26T10:02:00Z",
          completed_at: "2026-10-26T10:02:05Z",
        },
      ],
    });
    renderDiscovery(["/discovery?tab=runs"]);

    const outcomes = await screen.findByRole("list", { name: "Target outcomes" });
    expect(within(outcomes).getByText("Ingress:payments/web")).toBeInTheDocument();
    expect(within(outcomes).queryByText("Gateway:edge/gw")).not.toBeInTheDocument();
    expect(within(outcomes).queryByText("Ingress:payments/api")).not.toBeInTheDocument();
    expect(screen.getByText("1 delivered · 1 queued for delivery")).toBeInTheDocument();
  });

  it("B15-L1 reports each Kubernetes TLS resource as not delivered, with the reason", async () => {
    apiMock.discoveryRuns.mockResolvedValueOnce({
      items: [
        {
          id: "run-k8s",
          tenant_id: "tenant-1",
          source_id: "source-k8s",
          status: "partial",
          dry_run: false,
          execution: "control_plane",
          targets: 1,
          discovered: 1,
          failed: 0,
          rejected: 0,
          blocked: 0,
          error: "1 Kubernetes TLS resource was not delivered: no in-cluster agent is bound to this source",
          target_results: [
            {
              kind: "k8s_tls_auto_issuance",
              target: "Ingress:payments/web",
              status: "not_delivered",
              error: "no in-cluster agent is bound to this source: set cluster_agent_id to the host-role agent running in the cluster",
            },
          ],
          created_at: "2026-10-25T10:02:00Z",
          completed_at: "2026-10-25T10:02:05Z",
        },
      ],
    });
    renderDiscovery(["/discovery?tab=runs"]);

    const outcomes = await screen.findByRole("list", { name: "Target outcomes" });
    expect(within(outcomes).getByText("Ingress:payments/web")).toBeInTheDocument();
    expect(within(outcomes).getByText("Not delivered")).toBeInTheDocument();
    expect(within(outcomes).getByText(/set cluster_agent_id to the host-role agent/)).toBeInTheDocument();
  });

  it("states a reason the run summary already gives once, not under every resource", async () => {
    const reason = "no in-cluster agent is bound to this source: set cluster_agent_id to the host-role agent running in the cluster";
    apiMock.discoveryRuns.mockResolvedValueOnce({
      items: [
        {
          id: "run-k8s-two",
          tenant_id: "tenant-1",
          source_id: "source-k8s",
          status: "partial",
          dry_run: false,
          execution: "control_plane",
          targets: 2,
          discovered: 2,
          failed: 0,
          rejected: 0,
          blocked: 0,
          error: `2 Kubernetes TLS resources were not delivered: ${reason}`,
          target_results: [
            { kind: "k8s_tls_auto_issuance", target: "Gateway:edge/gw", status: "not_delivered", error: reason },
            { kind: "k8s_tls_auto_issuance", target: "Ingress:payments/web", status: "not_delivered", error: reason },
          ],
          created_at: "2026-10-25T10:02:00Z",
          completed_at: "2026-10-25T10:02:05Z",
        },
      ],
    });
    renderDiscovery(["/discovery?tab=runs"]);

    const outcomes = await screen.findByRole("list", { name: "Target outcomes" });
    expect(within(outcomes).getByText("Gateway:edge/gw")).toBeInTheDocument();
    expect(within(outcomes).getByText("Ingress:payments/web")).toBeInTheDocument();
    expect(within(outcomes).getAllByText("Not delivered")).toHaveLength(2);
    expect(within(outcomes).queryByText(/set cluster_agent_id/)).not.toBeInTheDocument();
    expect(screen.getAllByText(/set cluster_agent_id/)).toHaveLength(1);
  });

  it("recovers a failed run as a separate server-backed run and renders lineage after reload", async () => {
    apiMock.discoverySources.mockResolvedValue({
      items: [
        {
          id: "source-cloud-certificate",
          tenant_id: "tenant-1",
          kind: "cloud_certificate",
          name: "production ACM",
          config: { providers: [{ provider: "aws-acm", region: "us-east-1" }] },
          created_at: "2026-06-20T10:00:00Z",
          updated_at: "2026-06-20T10:00:00Z",
        },
      ],
    });
    apiMock.discoveryRuns.mockResolvedValue({
      items: [
        {
          id: "run-retry",
          tenant_id: "tenant-1",
          source_id: "source-cloud-certificate",
          status: "queued",
          dry_run: false,
          execution: "relay",
          retry_of_run_id: "run-failed",
          targets: 0,
          discovered: 0,
          failed: 0,
          rejected: 0,
          blocked: 0,
          created_at: "2026-06-20T11:06:00Z",
        },
        {
          id: "run-failed",
          tenant_id: "tenant-1",
          source_id: "source-cloud-certificate",
          status: "failed",
          dry_run: false,
          execution: "relay",
          targets: 1,
          discovered: 0,
          failed: 1,
          rejected: 0,
          blocked: 0,
          error: "relay temporarily unavailable",
          created_at: "2026-06-20T10:02:00Z",
          completed_at: "2026-06-20T10:02:05Z",
        },
      ],
    });
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=runs"]);

    expect(await screen.findByText("relay temporarily unavailable")).toBeInTheDocument();
    expect(screen.getByText("Retries run-failed")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Retry run run-retry/ })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Retry run run-faile/ }));

    expect(screen.getAllByText("production ACM").length).toBeGreaterThanOrEqual(1);
    expect(apiMock.preflightDiscoverySource).toHaveBeenCalledWith("source-cloud-certificate");
    expect(apiMock.retryDiscoveryRun).toHaveBeenCalledWith("run-failed");
    expect(await screen.findByRole("status")).toHaveTextContent(/Recovery run run-retry queued/);
  });

  it("keeps recent recovery runs visible and lets an operator reach older run pages", async () => {
    const newest = {
      id: "run-newest",
      tenant_id: "tenant-1",
      source_id: "source-1",
      status: "succeeded",
      dry_run: false,
      execution: "relay",
      targets: 1,
      discovered: 1,
      failed: 0,
      rejected: 0,
      blocked: 0,
      created_at: "2026-06-20T12:00:00Z",
      retry_of_run_id: "run-failed",
    };
    const older = { ...newest, id: "run-older", retry_of_run_id: undefined, created_at: "2026-06-20T10:00:00Z" };
    apiMock.discoveryRuns.mockImplementation(async (options: { limit?: number; cursor?: string; order?: string }) => {
      if (options.order !== "recent") throw new Error("runs must be requested newest first");
      return options.cursor === "older-page" ? { items: [older], next_cursor: "" } : { items: [newest], next_cursor: "older-page" };
    });

    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=runs"]);
    expect(await screen.findByText("Retries run-failed")).toBeInTheDocument();
    expect(apiMock.discoveryRuns).toHaveBeenCalledWith({ limit: 50, order: "recent" });
    await user.click(screen.getByRole("button", { name: "Load older runs" }));
    expect(await screen.findByText("run-older")).toBeInTheDocument();
    expect(apiMock.discoveryRuns).toHaveBeenCalledWith({ limit: 50, order: "recent", cursor: "older-page" });
  });

  it("offers the enrolled network-role relays by name and fills the relay ID from the pick (DP2-015)", async () => {
    apiMock.agents.mockResolvedValue([
      { id: "11111111-2222-4333-8444-555555555555", name: "dmz-relay", status: "active", roles: ["network", "host"] },
      { id: "99999999-8888-4777-8666-555555555555", name: "host-only", status: "active", roles: ["host"] },
    ]);
    const user = userEvent.setup();
    renderDiscovery(["/discovery?tab=sources"]);
    const sourceForm = await screen.findByRole("form", { name: "Set up a discovery source" });
    const picker = (await within(sourceForm).findByLabelText("Enrolled network relays")) as HTMLSelectElement;
    const offered = Array.from(picker.options).map((option) => option.textContent ?? "");
    expect(offered.some((label) => label.startsWith("dmz-relay"))).toBe(true);
    expect(offered.some((label) => label.startsWith("host-only"))).toBe(false);
    await user.selectOptions(picker, "11111111-2222-4333-8444-555555555555");
    expect(within(sourceForm).getByLabelText("Network relay")).toHaveValue("11111111-2222-4333-8444-555555555555");
    await user.type(within(sourceForm).getByLabelText("Source name"), "edge-3");
    await user.type(within(sourceForm).getByLabelText("Authorized scope"), "production-dmz");
    await user.type(within(sourceForm).getByLabelText(/Hosts, IPs/), "10.0.0.13:443");
    await user.click(within(sourceForm).getByRole("button", { name: "Review exact plan" }));
    await user.click(await within(sourceForm).findByRole("button", { name: "Save source" }));
    const request = apiMock.createDiscoverySource.mock.calls.at(-1)?.[0];
    expect(request?.config.relay_agent_id).toBe("11111111-2222-4333-8444-555555555555");
  });
});
