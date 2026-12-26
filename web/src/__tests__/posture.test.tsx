import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { Posture } from "@/pages/Posture";
import { AppQueryProvider } from "@/lib/query";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    discoverySources: vi.fn(),
    discoveryRuns: vi.fn(),
    discoveryMonitoring: vi.fn(),
    getDiscoveryRun: vi.fn(),
    discoveryFindings: vi.fn(),
    ctMonitoring: vi.fn(),
    updateCTMonitoring: vi.fn(),
    driftRemediation: vi.fn(),
    decideDriftRemediation: vi.fn(),
    resolveDiscoveryFinding: vi.fn(),
    preflightDiscoverySource: vi.fn(),
    retryDiscoveryRun: vi.fn(),
    listCBOMAssets: vi.fn(),
    cryptoReadiness: vi.fn(),
    previewCBOMScan: vi.fn(),
    startCBOMScan: vi.fn(),
    editions: vi.fn(),
    planPQCMigration: vi.fn(),
    startPQCMigration: vi.fn(),
    getPQCMigrationProgress: vi.fn(),
    rollbackPQCMigration: vi.fn(),
    connectorTargets: vi.fn(),
    identities: vi.fn(),
  },
}));

vi.mock("@/lib/bootstrapApi", async (orig) => {
  const actual = await orig<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: { ...actual.bootstrapApi, ...apiMock } };
});

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

async function renderPosture() {
  const result = render(
    <MemoryRouter>
      <AppQueryProvider>
        <Posture />
      </AppQueryProvider>
    </MemoryRouter>,
  );
  await waitFor(() => expect(apiMock.listCBOMAssets).toHaveBeenCalled());
  await waitFor(() => expect(apiMock.ctMonitoring).toHaveBeenCalled());
  await waitFor(() => expect(apiMock.driftRemediation).toHaveBeenCalled());
  return result;
}

const ctFinding = {
  id: "finding-ct",
  tenant_id: "tenant-1",
  run_id: "run-ct",
  source_id: "source-ct",
  kind: "ct_unexpected_issuance",
  ref: "*.payments.example.com",
  provenance: "ct:https://ct.googleapis.com/logs/argon2026/",
  fingerprint: "abcdef1234567890abcdef1234567890",
  risk_score: 88,
  metadata: {
    log_url: "https://ct.googleapis.com/logs/argon2026/",
    index: 41,
    issuer: "CN=Unexpected Issuing CA",
    sans: ["*.payments.example.com", "payments.example.com"],
    secret_value: "RAW-CT-LEAK",
  },
  triage_status: "unmanaged",
  discovered_at: "2026-06-20T10:00:04Z",
  first_seen_at: "2026-06-20T10:00:04Z",
  last_seen_at: "2026-06-21T10:00:04Z",
  seen_count: 2,
};

describe("posture collector disclosures", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    apiMock.discoverySources.mockReset().mockResolvedValue({
      items: [
        {
          id: "source-ct",
          tenant_id: "tenant-1",
          kind: "ct_log",
          name: "Public CT logs",
          config: {},
          created_at: "2026-06-20T09:00:00Z",
          updated_at: "2026-06-20T09:00:00Z",
        },
        {
          id: "source-drift",
          tenant_id: "tenant-1",
          kind: "drift",
          name: "Agent drift watch",
          config: {},
          created_at: "2026-06-20T09:05:00Z",
          updated_at: "2026-06-20T09:05:00Z",
        },
      ],
    });
    apiMock.discoveryRuns.mockReset().mockResolvedValue({
      items: [
        {
          id: "run-ct",
          tenant_id: "tenant-1",
          source_id: "source-ct",
          status: "succeeded",
          dry_run: false,
          requested_by: "operator",
          targets: 1,
          discovered: 1,
          failed: 0,
          rejected: 0,
          created_at: "2026-06-20T10:00:00Z",
          completed_at: "2026-06-20T10:00:05Z",
        },
        {
          id: "run-drift",
          tenant_id: "tenant-1",
          source_id: "source-drift",
          status: "failed",
          dry_run: false,
          requested_by: "agent",
          targets: 1,
          discovered: 1,
          failed: 1,
          rejected: 0,
          created_at: "2026-06-20T10:05:00Z",
          completed_at: "2026-06-20T10:05:07Z",
        },
      ],
    });
    apiMock.discoveryMonitoring.mockReset().mockResolvedValue({
      sources: [{ kind: "drift", source_id: "source-drift", last_run_id: "run-drift", last_run_status: "failed" }],
    });
    apiMock.getDiscoveryRun.mockReset();
    apiMock.discoveryFindings.mockReset().mockResolvedValue({
      items: [
        {
          id: "finding-ct",
          tenant_id: "tenant-1",
          run_id: "run-ct",
          source_id: "source-ct",
          kind: "x509_certificate",
          ref: "*.payments.example.com",
          provenance: "ct_log:argon2026",
          fingerprint: "abcdef1234567890abcdef1234567890",
          risk_score: 88,
          metadata: { alert: "unexpected SAN outside approved issuer profile", secret_value: "RAW-CT-LEAK" },
          discovered_at: "2026-06-20T10:00:04Z",
        },
        {
          id: "finding-drift",
          tenant_id: "tenant-1",
          run_id: "run-drift",
          source_id: "source-drift",
          kind: "credential_drift",
          ref: "agent-7:/etc/tls/current.pem",
          provenance: "drift:/etc/tls/current.pem",
          fingerprint: "fedcba0987654321fedcba0987654321",
          risk_score: 91,
          metadata: { evidence: "fingerprint mismatch on deployed certificate", secret_value: "RAW-DRIFT-LEAK" },
          discovered_at: "2026-06-20T10:05:06Z",
        },
      ],
    });
    apiMock.ctMonitoring.mockReset().mockResolvedValue({
      capability: "F17",
      watchlist_path: "/api/v1/discovery/ct-monitoring",
      sources_path: "/api/v1/discovery/sources",
      runs_path: "/api/v1/discovery/runs",
      findings_path: "/api/v1/discovery/findings",
      notification_destination: "notification.unexpected_issuance",
      outbox_backed_alerts: true,
      watched_domains: ["example.com"],
      logs: [{ url: "https://ct.googleapis.com/logs/argon2026/", next_index: 42 }],
      source: {
        id: "source-ct",
        tenant_id: "tenant-1",
        kind: "ct_log",
        name: "Public CT logs",
        config: {
          logs: ["https://ct.googleapis.com/logs/argon2026/"],
          watched_domains: ["example.com"],
          max_batch: 25,
        },
        created_at: "2026-06-20T09:00:00Z",
        updated_at: "2026-06-20T09:00:00Z",
      },
      summary: {
        source_count: 1,
        watched_domain_count: 1,
        log_count: 1,
        finding_count: 1,
        unexpected_issuance_count: 1,
        open_finding_count: 1,
        investigating_count: 0,
        managed_count: 0,
        dismissed_count: 0,
        outbox_alert_channel_count: 1,
      },
      findings: [ctFinding],
    });
    apiMock.updateCTMonitoring.mockReset().mockResolvedValue({
      capability: "F17",
      watched_domains: ["example.com", "payments.example.com"],
      logs: [{ url: "https://ct.example/log", next_index: 0 }],
      source: {
        id: "source-ct",
        tenant_id: "tenant-1",
        kind: "ct_log",
        name: "Public CT logs",
        config: {
          logs: ["https://ct.example/log"],
          watched_domains: ["example.com", "payments.example.com"],
          max_batch: 10,
        },
        created_at: "2026-06-20T09:00:00Z",
        updated_at: "2026-06-20T11:00:00Z",
      },
      run: {
        id: "run-ct-next",
        tenant_id: "tenant-1",
        source_id: "source-ct",
        status: "queued",
        dry_run: false,
        requested_by: "operator",
        targets: 0,
        discovered: 0,
        failed: 0,
        rejected: 0,
        created_at: "2026-06-20T11:00:00Z",
      },
      summary: {
        source_count: 1,
        watched_domain_count: 2,
        log_count: 1,
        finding_count: 1,
        unexpected_issuance_count: 1,
        open_finding_count: 1,
        outbox_alert_channel_count: 1,
      },
      findings: [],
      outbox_backed_alerts: true,
    });
    apiMock.driftRemediation.mockReset().mockResolvedValue({
      capability: "F18",
      dashboard_path: "/api/v1/discovery/drift-remediation",
      sources_path: "/api/v1/discovery/sources",
      runs_path: "/api/v1/discovery/runs",
      findings_path: "/api/v1/discovery/findings",
      summary: {
        source_count: 1,
        finding_count: 1,
        open_finding_count: 1,
        investigating_count: 0,
        remediated_count: 0,
        dismissed_count: 0,
        remediation_decision_count: 0,
        deleted_count: 0,
        replaced_count: 1,
        relocated_count: 0,
        permission_changed_count: 0,
        certificate_count: 1,
        ssh_key_count: 0,
        secret_count: 0,
      },
      findings: [
        {
          finding_id: "finding-drift",
          run_id: "run-drift",
          source_id: "source-drift",
          source_name: "Agent drift watch",
          ref: "agent-7:/etc/tls/current.pem",
          provenance: "drift:/etc/tls/current.pem",
          fingerprint: "fedcba0987654321fedcba0987654321",
          risk_score: 91,
          drift_type: "replaced",
          credential_class: "certificate",
          triage_status: "unmanaged",
          metadata: { evidence: "fingerprint mismatch on deployed certificate", secret_value: "RAW-DRIFT-LEAK" },
          recommended_action: "rotate and redeploy the expected certificate, or mark the new fingerprint managed with change evidence",
          available_decisions: ["investigate", "mark_managed", "dismiss"],
          evidence_refs: ["discovery.finding:finding-drift", "discovery.run:run-drift", "discovery.source:source-drift"],
        },
      ],
    });
    apiMock.decideDriftRemediation.mockReset().mockResolvedValue({
      decision: "investigate",
      evidence_refs: ["event:discovery.finding.triage_changed", "discovery.finding:finding-drift"],
      finding: {
        finding_id: "finding-drift",
        run_id: "run-drift",
        source_id: "source-drift",
        source_name: "Agent drift watch",
        ref: "agent-7:/etc/tls/current.pem",
        provenance: "drift:/etc/tls/current.pem",
        fingerprint: "fedcba0987654321fedcba0987654321",
        risk_score: 91,
        drift_type: "replaced",
        credential_class: "certificate",
        triage_status: "investigating",
        triage_reason: "operator opened drift remediation investigation",
        metadata: { evidence: "fingerprint mismatch on deployed certificate" },
        recommended_action: "rotate and redeploy the expected certificate, or mark the new fingerprint managed with change evidence",
        available_decisions: ["mark_managed", "dismiss"],
        evidence_refs: ["discovery.finding:finding-drift", "event:discovery.finding.triage_changed"],
      },
    });
    apiMock.preflightDiscoverySource.mockReset().mockResolvedValue({
      kind: "drift",
      ready: true,
      execution: "control plane",
      connection_origin: "control plane",
      normalized_targets: ["/etc/tls/current.pem"],
      normalized_target_count: 1,
      preview_truncated: false,
      excluded_target_count: 0,
      child_job_count: 1,
      concurrency: 1,
      queue_depth: 256,
      estimated_upper_seconds: 0,
      permission: "discovery:write",
      data_handling: "Stores stable non-secret fingerprints and changed metadata; credential values are never stored.",
      side_effects: false,
      blocked_reasons: [],
    });
    apiMock.retryDiscoveryRun.mockReset().mockResolvedValue({
      id: "run-drift-retry",
      tenant_id: "tenant-1",
      source_id: "source-drift",
      retry_of_run_id: "run-drift",
      status: "queued",
      dry_run: false,
      requested_by: "operator",
      execution: "control_plane",
      targets: 0,
      discovered: 0,
      failed: 0,
      rejected: 0,
      blocked: 0,
      created_at: "2026-06-20T10:06:00Z",
    });
    apiMock.listCBOMAssets.mockReset().mockResolvedValue({
      migration_progress: {
        total_assets: 2,
        out_of_policy_assets: 1,
        quantum_vulnerable_assets: 1,
        post_quantum_ready_assets: 1,
        percent_migrated: 50,
      },
      items: [
        {
          id: "11111111-1111-1111-1111-111111111111",
          kind: "tls_endpoint",
          location: "legacy mesh edge",
          algorithm: "RSA",
          key_bits: 1024,
          protocol: "TLS 1.0",
          cipher: "RC4",
          library: "openssl-1.0.1",
          migration_generation: "wave-0",
          migration_standard: "FIPS 203",
          migration_target: "ML-KEM hybrid",
          out_of_policy: true,
          quantum_vulnerable: true,
          reasons: ["RSA-1024 below policy floor"],
          strength: "weak",
        },
        {
          id: "asset-modern-1",
          kind: "tls_endpoint",
          location: "https://edge.example.com:443",
          algorithm: "ECDSA",
          key_bits: 256,
          protocol: "TLS 1.3",
          cipher: "AES-GCM",
          library: "boringssl",
          migration_generation: "wave-1",
          migration_standard: "FIPS 203",
          migration_target: "ML-KEM hybrid",
          out_of_policy: false,
          quantum_vulnerable: false,
          reasons: ["meets current policy floor"],
          strength: "strong",
        },
      ],
    });
    apiMock.cryptoReadiness.mockReset().mockResolvedValue({
      format: "trstctl.crypto-readiness.v1",
      tenant_id: "tenant-1",
      dataset_digest: "sha256:aud65",
      urgent: 1,
      unlocated: 0,
      coverage_guidance: "Discovery-observed topology only.",
      items: [
        {
          asset: { id: "crypto:11111111-1111-1111-1111-111111111111", kind: "crypto_asset", name: "RSA" },
          exhibitors: [{ id: "res:legacy mesh edge", kind: "resource", name: "legacy mesh edge" }],
          dependents: [
            {
              node: { id: "wl:checkout", kind: "workload", name: "checkout-service" },
              via: { id: "res:legacy mesh edge", kind: "resource", name: "legacy mesh edge" },
              edge: "CONNECTS_TO",
            },
          ],
          owners: ["payments-team"],
          quantum_vulnerable: true,
          out_of_policy: true,
          unlocated: false,
          recommendation: "Coordinate this migration with payments-team.",
          actions: [
            {
              campaign_id: "campaign-a",
              name: "Payments crypto blocker",
              owner: "payments-team",
              deadline: "2026-09-13T13:15:00Z",
              wave: "wave-1",
              status: "open",
              readiness_status: "pending",
              disposition: "pending",
              evidence_refs: ["change:CAB-2048"],
              evidence_digests: [],
              readiness_digest: "sha256:row-a",
              stale: false,
            },
          ],
        },
      ],
    });
    apiMock.startCBOMScan.mockReset();
    apiMock.previewCBOMScan.mockReset();
    apiMock.editions.mockReset().mockResolvedValue({
      tier: "community",
      state: "community",
      features: [{ name: "pqc", tier: "enterprise", licensed: false, mode: "off" }],
      fips: { module_active: false, required: false, self_test_passed: true },
      packaging: {
        category_label: "",
        positioning: "",
        billable_unit: "",
        provider_billing_unit: "",
        no_per_certificate_billing: true,
        no_ephemeral_identity_billing: true,
        certificate_counters_classification: "",
        managed_boundary: "",
        commercial_posture: "",
        evidence_rail: [],
        editions: [],
        meters: [],
      },
    });
    apiMock.planPQCMigration.mockReset();
    apiMock.startPQCMigration.mockReset();
    apiMock.getPQCMigrationProgress.mockReset();
    apiMock.rollbackPQCMigration.mockReset();
    apiMock.connectorTargets.mockReset().mockResolvedValue({
      items: [
        {
          id: "apache-1",
          name: "Lab Apache",
          connector: "apache",
          enabled: true,
          config: {
            executor: "agent",
            cert_path: "/lab/tls/apache.crt",
            key_path: "/lab/tls/apache.key",
            verify_address: "127.0.0.1:10443",
            verify_server_name: "apache.partner-lab.example.com",
          },
        },
      ],
    });
    apiMock.identities.mockReset().mockResolvedValue([
      {
        id: "identity-1",
        kind: "x509_certificate",
        status: "requested",
        name: "apache.partner-lab.example.com",
        attributes: { subject_key_algorithm: "ML-DSA-65", deployment_target_id: "apache-1" },
      },
    ]);
  });

  it("leads with the upgrade decision and keeps collector machinery behind named disclosures", async () => {
    const user = userEvent.setup();
    await renderPosture();

    expect(screen.getByRole("heading", { level: 1, name: "Algorithms and future readiness" })).toBeInTheDocument();
    expect(screen.getByText("Which credentials use outdated or incompatible cryptography.", { exact: true })).toBeInTheDocument();

    const operate = screen.getByTestId("page-depth-operate");
    const planUpgrade = within(operate).getByRole("button", { name: "Plan upgrade" });
    expect(within(operate).getAllByRole("button")).toHaveLength(1);
    expect(screen.getByRole("heading", { level: 2, name: "Upgrade status" })).toBeInTheDocument();
    const upgradeStatus = screen.getByRole("region", { name: "Upgrade status" });
    expect(within(upgradeStatus).getByText("Checked", { exact: true })).toBeInTheDocument();
    expect(within(upgradeStatus).getByText("2", { exact: true })).toBeInTheDocument();
    expect(within(upgradeStatus).getByRole("link", { name: "1 cryptography asset is out of policy or quantum vulnerable." })).toHaveAttribute(
      "href",
      "#crypto-upgrade-assets",
    );
    expect(screen.getByRole("list", { name: "Upgrade status" })).toHaveTextContent("legacy mesh edge");

    const inventory = screen.getByText("Algorithm inventory and scan evidence", { exact: true }).closest("details");
    const compatibility = screen.getByText("Compatibility, PQC policy, and upgrade planning", { exact: true }).closest("details");
    const supporting = screen.getByText("Certificate, AD CS, authority, and drift evidence", { exact: true }).closest("details");
    expect(inventory).not.toHaveAttribute("open");
    expect(compatibility).not.toHaveAttribute("open");
    expect(supporting).not.toHaveAttribute("open");
    expect(screen.queryByRole("heading", { name: "Certificate Transparency monitoring" })).not.toBeInTheDocument();

    await user.click(planUpgrade);
    expect(compatibility).toHaveAttribute("open");
    expect(screen.getByText("Compatibility, PQC policy, and upgrade planning", { exact: true })).toHaveFocus();
    expect(screen.getByRole("heading", { name: "PQC migration campaigns" })).toBeVisible();
  });

  it("joins canonical graph readiness and owner actions into the CBOM inventory", async () => {
    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Compatibility, PQC policy, and upgrade planning", { exact: true }));

    await waitFor(() => expect(apiMock.cryptoReadiness).toHaveBeenCalledTimes(1));
    expect(await screen.findByText("checkout-service")).toBeInTheDocument();
    expect(screen.getAllByText("payments-team").length).toBeGreaterThan(0);
    expect(screen.getByText("Payments crypto blocker")).toBeInTheDocument();
    expect(screen.getByText("Coordinate this migration with payments-team.")).toBeInTheDocument();
  });

  it("keeps CT posture read-only and points to the single reviewed Discovery workflow", async () => {
    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Certificate, AD CS, authority, and drift evidence", { exact: true }));

    expect(screen.getByRole("heading", { name: "Algorithms and future readiness" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Certificate Transparency monitoring" })).toBeInTheDocument();
    expect(screen.getAllByText("https://ct.googleapis.com/logs/argon2026/").length).toBeGreaterThan(0);
    expect(screen.getByText("42")).toBeInTheDocument();
    expect(screen.getByText("This is the read-only posture view.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open CT monitoring in Discovery" })).toHaveAttribute("href", "/discovery");
    expect(apiMock.updateCTMonitoring).not.toHaveBeenCalled();

    const findings = screen.getByRole("table", { name: "Certificate Transparency findings" });
    const row = within(findings).getByRole("row", { name: /\*\.payments\.example\.com and 1 more names CN=Unexpected Issuing CA/i });
    expect(within(row).getByText("entry 41")).toBeInTheDocument();
    expect(within(row).getByText("Unmanaged")).toBeInTheDocument();
    expect(screen.queryByText("RAW-CT-LEAK")).not.toBeInTheDocument();
    // A105: the dashboard reads its own findings; the page takes no findings sample.
    expect(apiMock.discoveryFindings).not.toHaveBeenCalled();
    expect(screen.queryByText("Dedicated CT dashboard coming soon")).not.toBeInTheDocument();
  });

  it("filters the CT dashboard by triage status and pages it on the server", async () => {
    const first = await apiMock.ctMonitoring();
    apiMock.ctMonitoring.mockClear();
    apiMock.ctMonitoring.mockImplementation(async (options?: { triageStatus?: string; cursor?: string }) => {
      if (options?.cursor === "page-2") {
        return { ...first, findings: [{ ...ctFinding, id: "finding-ct-2", ref: "api.payments.example.com", metadata: { log_url: "https://ct.example/log" } }] };
      }
      if (options?.triageStatus === "dismissed") return { ...first, findings: [] };
      return { ...first, summary: { ...first.summary, finding_count: 2, open_finding_count: 2 }, findings: [ctFinding], next_cursor: "page-2" };
    });
    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Certificate, AD CS, authority, and drift evidence", { exact: true }));

    const findings = await screen.findByRole("table", { name: "Certificate Transparency findings" });
    expect(screen.getByText("Showing 1 of 2")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Load more findings" }));
    await waitFor(() => expect(apiMock.ctMonitoring).toHaveBeenCalledWith({ triageStatus: undefined, cursor: "page-2" }));
    expect(await within(findings).findByText("api.payments.example.com")).toBeInTheDocument();
    expect(within(findings).getByText("*.payments.example.com")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Load more findings" })).not.toBeInTheDocument();

    const filters = screen.getAllByRole("combobox", { name: "Show" });
    await user.selectOptions(filters[0], "dismissed");
    await waitFor(() => expect(apiMock.ctMonitoring).toHaveBeenCalledWith({ triageStatus: "dismissed" }));
    expect(await screen.findByText("No CT findings in this status")).toBeInTheDocument();
  });

  it("resolves a CT finding by accepting its risk until a time, then re-reads the server's counts", async () => {
    const first = await apiMock.ctMonitoring();
    apiMock.ctMonitoring.mockClear();
    apiMock.resolveDiscoveryFinding.mockReset().mockResolvedValue({ ...ctFinding, triage_status: "accepted_risk" });
    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Certificate, AD CS, authority, and drift evidence", { exact: true }));
    apiMock.ctMonitoring.mockResolvedValue({
      ...first,
      summary: { ...first.summary, open_finding_count: 0, accepted_risk_count: 1, triage_counts: { accepted_risk: 1 } },
      findings: [{ ...ctFinding, triage_status: "accepted_risk", risk_accepted_until: "2026-12-01T00:00:00Z" }],
    });

    await user.click(await screen.findByRole("button", { name: "Resolve *.payments.example.com" }));
    const panel = screen.getByRole("region", { name: "Resolve *.payments.example.com" });
    await user.selectOptions(within(panel).getByRole("combobox", { name: "Resolution" }), "accept_risk");
    await user.type(within(panel).getByRole("textbox", { name: "Reason" }), "partner CA under contract");
    await user.type(within(panel).getByLabelText("Accepted until"), "2026-12-01T00:00");
    await user.click(within(panel).getByRole("button", { name: "Record resolution" }));

    await waitFor(() =>
      expect(apiMock.resolveDiscoveryFinding).toHaveBeenCalledWith("finding-ct", {
        action: "accept_risk",
        reason: "partner CA under contract",
        expires_at: new Date("2026-12-01T00:00").toISOString(),
      }),
    );
    expect(await screen.findByText("Resolution recorded for *.payments.example.com")).toBeInTheDocument();
    await waitFor(() => expect(apiMock.ctMonitoring).toHaveBeenCalledWith({ triageStatus: undefined }));
    const findings = await screen.findByRole("table", { name: "Certificate Transparency findings" });
    expect(await within(findings).findByText("Risk accepted")).toBeInTheDocument();
    expect(screen.getAllByRole("option", { name: "Risk accepted (1)" }).length).toBeGreaterThan(0);
    expect(screen.queryByRole("region", { name: "Resolve *.payments.example.com" })).not.toBeInTheDocument();
  });

  it("renders a valid empty CT checkpoint list without crashing", async () => {
    apiMock.ctMonitoring.mockResolvedValue({
      capability: "F17",
      watchlist_path: "/api/v1/discovery/ct-monitoring",
      sources_path: "/api/v1/discovery/sources",
      runs_path: "/api/v1/discovery/runs",
      findings_path: "/api/v1/discovery/findings",
      notification_destination: "notification.unexpected_issuance",
      outbox_backed_alerts: true,
      watched_domains: [],
      logs: null,
      source: null,
      summary: {
        source_count: 0,
        watched_domain_count: 0,
        log_count: 0,
        finding_count: 0,
        unexpected_issuance_count: 0,
        open_finding_count: 0,
        outbox_alert_channel_count: 0,
      },
      findings: [],
    });

    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Certificate, AD CS, authority, and drift evidence", { exact: true }));

    expect(screen.getByRole("heading", { name: "Certificate Transparency monitoring" })).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "CT log checkpoints" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open CT monitoring in Discovery" })).toHaveAttribute("href", "/discovery");
    expect(screen.queryByLabelText("CT log URLs")).not.toBeInTheDocument();
  });

  it("renders drift remediation workflow and records an operator decision", async () => {
    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Certificate, AD CS, authority, and drift evidence", { exact: true }));

    expect(screen.getByRole("heading", { name: "Drift detection" })).toBeInTheDocument();
    const workflow = screen.getByRole("table", { name: "Drift remediation workflow" });
    expect(
      within(workflow).getByRole("row", {
        name: /agent-7:\/etc\/tls\/current\.pem Agent drift watch Replaced certificate .* 91 Unmanaged rotate and redeploy/i,
      }),
    ).toBeInTheDocument();
    // After the decision the dashboard re-reads its first page, so counts and status come from the server.
    const decided = await apiMock.decideDriftRemediation();
    apiMock.decideDriftRemediation.mockClear();
    const before = await apiMock.driftRemediation();
    apiMock.driftRemediation.mockClear();
    apiMock.driftRemediation.mockResolvedValue({
      ...before,
      summary: { ...before.summary, open_finding_count: 0, investigating_count: 1, remediation_decision_count: 1, triage_counts: { investigating: 1 } },
      findings: [decided.finding],
    });

    await user.click(within(workflow).getByRole("button", { name: "Investigate agent-7:/etc/tls/current.pem" }));
    await waitFor(() =>
      expect(apiMock.decideDriftRemediation).toHaveBeenCalledWith("finding-drift", {
        decision: "investigate",
        reason: "operator opened drift remediation investigation",
      }),
    );
    expect(await screen.findByText("Investigation decision recorded for agent-7:/etc/tls/current.pem")).toBeInTheDocument();
    await waitFor(() => expect(apiMock.driftRemediation).toHaveBeenCalledWith({ triageStatus: undefined }));
    expect(await within(screen.getByRole("table", { name: "Drift remediation workflow" })).findByText("Investigating")).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "Investigating (1)" })).toBeInTheDocument();
    expect(screen.queryByText("RAW-DRIFT-LEAK")).not.toBeInTheDocument();
  });

  it("requires an exact effect-free drift plan before retrying a failed run", async () => {
    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Certificate, AD CS, authority, and drift evidence", { exact: true }));

    expect(screen.queryByRole("button", { name: "Retry failed drift run run-drift" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Review exact recovery plan for Agent drift watch" }));

    await waitFor(() => expect(apiMock.preflightDiscoverySource).toHaveBeenCalledWith("source-drift"));
    const plan = await screen.findByRole("region", { name: "Drift recovery plan" });
    expect(plan).toHaveTextContent("Agent drift watch");
    expect(plan).toHaveTextContent("/etc/tls/current.pem");
    expect(plan).toHaveTextContent("discovery:write");
    expect(plan).toHaveTextContent("No scan or retry has been queued.");
    expect(plan).not.toHaveTextContent("fedcba0987654321fedcba0987654321");

    await user.click(within(plan).getByRole("button", { name: "Retry failed drift run run-drift" }));
    await waitFor(() => expect(apiMock.retryDiscoveryRun).toHaveBeenCalledWith("run-drift"));
    expect(
      await screen.findByText("Recovery run run-drift-retry is queued. The original run-drift failure remains unchanged as evidence."),
    ).toBeInTheDocument();
  });

  it("uses the server's exact latest drift run when it fell outside the first history page", async () => {
    apiMock.discoveryMonitoring.mockResolvedValueOnce({
      sources: [{ kind: "drift", source_id: "source-drift", last_run_id: "run-newer", last_run_status: "succeeded" }],
    });
    apiMock.getDiscoveryRun.mockResolvedValueOnce({
      id: "run-newer",
      tenant_id: "tenant-1",
      source_id: "source-drift",
      status: "succeeded",
      dry_run: false,
      targets: 1,
      discovered: 1,
      failed: 0,
      rejected: 0,
      created_at: "2026-06-20T11:00:00Z",
    });
    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Certificate, AD CS, authority, and drift evidence", { exact: true }));

    expect(await screen.findByText("The latest run does not need recovery.")).toBeInTheDocument();
    expect(apiMock.getDiscoveryRun).toHaveBeenCalledWith("run-newer");
    expect(screen.getByRole("button", { name: "Review exact recovery plan for Agent drift watch" })).toBeDisabled();
  });

  it("withholds drift retry when monitoring's latest run cannot be read", async () => {
    apiMock.discoveryMonitoring.mockResolvedValueOnce({
      sources: [{ kind: "drift", source_id: "source-drift", last_run_id: "run-newer", last_run_status: "succeeded" }],
    });
    apiMock.getDiscoveryRun.mockRejectedValueOnce(new Error("latest run unavailable"));
    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Certificate, AD CS, authority, and drift evidence", { exact: true }));

    expect((await screen.findAllByText("latest run unavailable")).length).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: "Review exact recovery plan for Agent drift watch" })).not.toBeInTheDocument();
    expect(apiMock.retryDiscoveryRun).not.toHaveBeenCalled();
  });

  it("fails drift recovery closed when the saved plan cannot be validated", async () => {
    apiMock.preflightDiscoverySource.mockRejectedValueOnce(new Error("Watched credential 1 no longer has an expected fingerprint."));
    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Certificate, AD CS, authority, and drift evidence", { exact: true }));
    await user.click(screen.getByRole("button", { name: "Review exact recovery plan for Agent drift watch" }));

    expect(await screen.findByText("Watched credential 1 no longer has an expected fingerprint.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retry failed drift run run-drift" })).not.toBeInTheDocument();
    expect(apiMock.retryDiscoveryRun).not.toHaveBeenCalled();
  });

  it("renders CBOM crypto posture with a served scan trigger and inventory rows", async () => {
    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Algorithm inventory and scan evidence", { exact: true }));

    expect(screen.getByRole("heading", { name: "CBOM and cryptographic observability" })).toBeInTheDocument();
    expect(screen.getByLabelText("TLS services")).toBeInTheDocument();
    expect(screen.getByLabelText("Host configuration files")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Review scan plan" })).toBeInTheDocument();
    expect(screen.getByText(/RSA-2048, EC-256, and TLS 1.2/)).toBeInTheDocument();
    expect(screen.getByText(/3DES\/DES\/RC4\/NULL\/EXPORT\/MD5/)).toBeInTheDocument();

    const row = screen.getByRole("row", { name: /https:\/\/edge\.example\.com:443 tls_endpoint ecdsa-256 tls 1\.3 \/ aes-gcm allowed/i });
    expect(within(row).getByText("ML-KEM hybrid")).toBeInTheDocument();
    expect(screen.queryByText("CBOM dashboard controls coming soon")).not.toBeInTheDocument();
    expect(screen.queryByText("Non-interactive CBOM preview")).not.toBeInTheDocument();
  });

  // X2-L7: a host-config fact the product reaches only through its built-in
  // default says so, with the package whose default it is.
  it("shows a retained public key before scanning a listener and pages metadata-only certificates", async () => {
    const base = await apiMock.listCBOMAssets();
    const key = {
      certificate_id: "cert-one",
      fingerprint: "a".repeat(64),
      subject: "CN=payments.example.test",
      status: "active",
      algorithm: "ECDSA",
      key_bits: 256,
      evidence: "verified_leaf",
    };
    apiMock.listCBOMAssets.mockImplementation(async (cursor?: string) => ({
      ...base,
      items: [],
      certificate_keys: cursor
        ? {
            items: [
              { certificate_id: "cert-two", fingerprint: "b".repeat(64), subject: "CN=archive.example.test", status: "active", evidence: "metadata_only" },
            ],
          }
        : { items: [key], next_cursor: "second-page" },
    }));
    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Algorithm inventory and scan evidence", { exact: true }));
    const row = await screen.findByRole("row", { name: /payments.example.test/ });
    expect(row).toHaveTextContent("ECDSA 256 bits");
    expect(row).toHaveTextContent("Verified against the retained public certificate");
    expect(screen.getByText("No CBOM scan or import observations yet")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Next certificates" }));
    expect(await screen.findByRole("row", { name: /archive.example.test/ })).toHaveTextContent("Inventory metadata only");
    expect(apiMock.listCBOMAssets).toHaveBeenCalledWith("second-page");
    await user.click(screen.getByRole("button", { name: "Previous certificates" }));
    expect(await screen.findByRole("row", { name: /payments.example.test/ })).toBeVisible();
  });

  it("marks a host-config asset that is a product default with its package version (X2-L7)", async () => {
    const base = await apiMock.listCBOMAssets();
    apiMock.listCBOMAssets.mockResolvedValue({
      ...base,
      items: [
        ...base.items,
        {
          id: "asset-default-1",
          kind: "host-config",
          location: "/etc/haproxy/haproxy.cfg",
          algorithm: "X25519",
          library: "haproxy",
          migration_generation: "wave-1",
          migration_standard: "FIPS 203",
          migration_target: "ML-KEM hybrid",
          out_of_policy: false,
          quantum_vulnerable: true,
          reasons: ["X25519 key exchange is breakable by a cryptographically-relevant quantum computer"],
          strength: "acceptable",
          config_source: "default",
          product_version: "libssl3t64 3.0.13-0ubuntu3.4",
        },
      ],
    });
    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Algorithm inventory and scan evidence", { exact: true }));
    const row = await screen.findByRole("row", { name: /\/etc\/haproxy\/haproxy\.cfg host-config/i });
    expect(within(row).getByText("Product default, not stated in the file (libssl3t64 3.0.13-0ubuntu3.4)")).toBeInTheDocument();
    const stated = screen.getByRole("row", { name: /https:\/\/edge\.example\.com:443 tls_endpoint/i });
    expect(within(stated).queryByText(/Product default/)).not.toBeInTheDocument();
  });

  it("lists a host agent's library by its version and its keystore key by type and size (X2-L5R)", async () => {
    const base = await apiMock.listCBOMAssets();
    apiMock.listCBOMAssets.mockResolvedValue({
      ...base,
      items: [
        ...base.items,
        {
          id: "asset-library-1",
          kind: "crypto-library",
          location: "web-01:/opt/old/libcrypto.so.3",
          library: "openssl",
          product_version: "openssl 3.0.13",
          migration_generation: "migration-required",
          migration_standard: "licensed",
          migration_target: "licensed-key-establishment-transition",
          out_of_policy: false,
          quantum_vulnerable: true,
          reasons: ["openssl 3.0.13 cannot negotiate X25519MLKEM768, so its TLS key exchanges are breakable by a cryptographically-relevant quantum computer"],
          strength: "acceptable",
        },
        {
          id: "asset-keystore-1",
          kind: "keystore-key",
          location: "web-01:/opt/app/keystore.p12#tomcat",
          algorithm: "RSA",
          key_bits: 2048,
          migration_generation: "migration-required",
          migration_standard: "licensed",
          migration_target: "licensed-signature-transition",
          out_of_policy: false,
          quantum_vulnerable: true,
          reasons: ["RSA is breakable by a cryptographically-relevant quantum computer"],
          strength: "acceptable",
        },
      ],
    });
    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Algorithm inventory and scan evidence", { exact: true }));
    const library = await screen.findByRole("row", { name: /web-01:\/opt\/old\/libcrypto\.so\.3 crypto-library/i });
    expect(within(library).getAllByText("openssl 3.0.13").length).toBeGreaterThan(0);
    expect(within(library).getByText(/cannot negotiate X25519MLKEM768/)).toBeInTheDocument();
    const key = screen.getByRole("row", { name: /web-01:\/opt\/app\/keystore\.p12#tomcat keystore-key/i });
    expect(within(key).getByText("RSA-2048")).toBeInTheDocument();
  });

  it("counts the assets that need an upgrade from the server, once each, not from the listed assets", async () => {
    apiMock.listCBOMAssets.mockReset().mockResolvedValue({
      migration_progress: {
        total_assets: 900,
        out_of_policy_assets: 30,
        quantum_vulnerable_assets: 25,
        needs_attention_assets: 40,
        post_quantum_ready_assets: 100,
        percent_migrated: 11,
      },
      items: [
        {
          id: "asset-1",
          kind: "tls_endpoint",
          location: "legacy edge",
          algorithm: "RSA",
          key_bits: 1024,
          protocol: "TLS 1.0",
          cipher: "RC4",
          migration_generation: "wave-0",
          migration_standard: "FIPS 203",
          migration_target: "ML-KEM hybrid",
          out_of_policy: true,
          quantum_vulnerable: true,
          reasons: ["RSA-1024 below policy floor"],
          strength: "weak",
        },
      ],
    });
    await renderPosture();

    expect(await screen.findByText("40 cryptography assets are out of policy or quantum vulnerable.")).toBeInTheDocument();
    expect(screen.queryByText("55 cryptography assets are out of policy or quantum vulnerable.")).not.toBeInTheDocument();
  });

  it("reads the saved CBOM inventory back and shows an explicit verification receipt", async () => {
    apiMock.previewCBOMScan.mockResolvedValue({
      capability: "F52",
      ready: true,
      effect_free: true,
      normalized_request: { tls_endpoints: ["edge.example.com:443"] },
      source_count: 1,
      tls_connection_limit: 1,
      host_read_selector_count: 0,
      host_file_read_limit: 0,
      host_file_byte_limit: 1_048_576,
      finding_write_limit: 1_024,
      worker_limit: 4,
      queue_depth: 64,
      per_endpoint_timeout_seconds: 5,
      outside_calls: ["TLS handshake with edge.example.com:443"],
      host_reads: [],
      durable_writes: ["Append and project tenant-scoped cbom.asset.observed records"],
      signer_calls: 0,
      outbox_calls: 0,
      blockers: [],
      recovery_steps: ["Correct an unreachable target, review a new plan, and retry only that target."],
      safety_notes: ["No application data is sent."],
    });
    apiMock.startCBOMScan.mockResolvedValue({
      report: { sources: 1, findings: 1, weak: 0, quantum_vulnerable: 1, out_of_policy: 0, failed: 0 },
      observed_asset_ids: ["asset-edge-1"],
      migration_progress: {
        total_assets: 1,
        out_of_policy_assets: 0,
        quantum_vulnerable_assets: 1,
        post_quantum_ready_assets: 0,
        percent_migrated: 0,
      },
    });
    apiMock.listCBOMAssets
      .mockResolvedValueOnce({
        items: [],
        migration_progress: {
          total_assets: 0,
          out_of_policy_assets: 0,
          quantum_vulnerable_assets: 0,
          post_quantum_ready_assets: 0,
          percent_migrated: 0,
        },
      })
      .mockResolvedValueOnce({
        items: [
          {
            id: "asset-edge-1",
            kind: "tls_endpoint",
            location: "edge.example.com:443",
            algorithm: "RSA",
            key_bits: 2048,
            protocol: "TLS 1.3",
            cipher: "AES-GCM",
            strength: "strong",
            quantum_vulnerable: true,
            out_of_policy: false,
            reasons: ["classical public-key algorithm"],
            migration_target: "licensed-signature-transition",
            migration_standard: "licensed",
            migration_generation: "wave-1",
          },
        ],
        migration_progress: {
          total_assets: 1,
          out_of_policy_assets: 0,
          quantum_vulnerable_assets: 1,
          post_quantum_ready_assets: 0,
          percent_migrated: 0,
        },
      });

    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Algorithm inventory and scan evidence", { exact: true }));
    await user.type(screen.getByLabelText("TLS services"), "edge.example.com:443");
    await user.click(screen.getByRole("button", { name: "Review scan plan" }));
    await user.click(await screen.findByRole("button", { name: "Run this reviewed plan" }));

    await waitFor(() => expect(apiMock.startCBOMScan).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(apiMock.listCBOMAssets).toHaveBeenCalledTimes(2));
    const receipt = await screen.findByRole("region", { name: "Saved inventory verification" });
    expect(receipt).toHaveTextContent("Saved evidence verified");
    expect(receipt).toHaveTextContent("A separate server read found every asset ID from this scan");
    expect(within(receipt).getAllByText("1", { exact: true })).toHaveLength(2);
    expect(receipt).toHaveTextContent("asset-edge-1");
    expect(receipt).toHaveTextContent("licensed-signature-transition");
    expect(apiMock.listCBOMAssets).toHaveBeenCalledTimes(2);
  });

  it("fails closed when the post-scan inventory readback cannot prove the saved observations", async () => {
    apiMock.previewCBOMScan.mockResolvedValue({
      capability: "F52",
      ready: true,
      effect_free: true,
      normalized_request: { tls_endpoints: ["edge.example.com:443"] },
      source_count: 1,
      tls_connection_limit: 1,
      host_read_selector_count: 0,
      host_file_read_limit: 0,
      host_file_byte_limit: 1_048_576,
      finding_write_limit: 1_024,
      worker_limit: 4,
      queue_depth: 64,
      per_endpoint_timeout_seconds: 5,
      outside_calls: ["TLS handshake with edge.example.com:443"],
      host_reads: [],
      durable_writes: ["Append and project tenant-scoped cbom.asset.observed records"],
      signer_calls: 0,
      outbox_calls: 0,
      blockers: [],
      recovery_steps: ["Reload the inventory, review a new plan, and retry only this target."],
      safety_notes: ["No application data is sent."],
    });
    apiMock.startCBOMScan.mockResolvedValue({
      report: { sources: 1, findings: 1, weak: 0, quantum_vulnerable: 1, out_of_policy: 0, failed: 0 },
      observed_asset_ids: ["asset-edge-1"],
      migration_progress: {
        total_assets: 1,
        out_of_policy_assets: 0,
        quantum_vulnerable_assets: 1,
        post_quantum_ready_assets: 0,
        percent_migrated: 0,
      },
    });
    apiMock.listCBOMAssets
      .mockResolvedValueOnce({
        items: [],
        migration_progress: {
          total_assets: 0,
          out_of_policy_assets: 0,
          quantum_vulnerable_assets: 0,
          post_quantum_ready_assets: 0,
          percent_migrated: 0,
        },
      })
      .mockResolvedValueOnce({
        items: [],
        migration_progress: {
          total_assets: 0,
          out_of_policy_assets: 0,
          quantum_vulnerable_assets: 0,
          post_quantum_ready_assets: 0,
          percent_migrated: 0,
        },
      });

    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Algorithm inventory and scan evidence", { exact: true }));
    await user.type(screen.getByLabelText("TLS services"), "edge.example.com:443");
    await user.click(screen.getByRole("button", { name: "Review scan plan" }));
    await user.click(await screen.findByRole("button", { name: "Run this reviewed plan" }));

    const failure = await screen.findByRole("alert");
    expect(failure).toHaveTextContent("The scan did not finish");
    expect(failure).toHaveTextContent(/could not verify the saved inventory/i);
    expect(failure).toHaveTextContent(/No success claim was made/i);
    expect(screen.queryByRole("region", { name: "Saved inventory verification" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry this exact plan" })).toBeInTheDocument();
  });

  it("renders crypto-agility readiness from CBOM inventory", async () => {
    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Compatibility, PQC policy, and upgrade planning", { exact: true }));

    expect(screen.getByRole("heading", { name: "Crypto-agility readiness" })).toBeInTheDocument();
    const readiness = screen.getByRole("region", { name: "Crypto-agility readiness" });
    expect(
      within(readiness).getByRole("row", {
        name: /legacy mesh edge tls_endpoint RSA-1024 \/ TLS 1\.0 \/ RC4 checkout-service via legacy mesh edge payments-team/i,
      }),
    ).toBeInTheDocument();
    expect(
      within(readiness).getByRole("row", { name: /https:\/\/edge\.example\.com:443 tls_endpoint ECDSA-256 \/ TLS 1\.3 \/ AES-GCM Unknown/i }),
    ).toBeInTheDocument();
    expect(screen.queryByText(/coming soon/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/fixture/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /run inventory|enable pqc|change algorithm/i })).not.toBeInTheDocument();
  });

  it("offers core migration without a removed commercial feature", async () => {
    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Compatibility, PQC policy, and upgrade planning", { exact: true }));
    expect(screen.getByRole("heading", { name: "PQC migration workflow" })).toBeInTheDocument();
    expect(screen.getByText(/The host agent retains the subject key and original certificate for verified rollback/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Preview migration plan" })).toBeDisabled();
    expect(apiMock.editions).not.toHaveBeenCalled();
    expect(apiMock.planPQCMigration).not.toHaveBeenCalled();
    expect(apiMock.startPQCMigration).not.toHaveBeenCalled();
  });

  it("previews, starts, monitors issuance, and queues a core rollback", async () => {
    apiMock.listCBOMAssets.mockResolvedValue({
      migration_progress: {
        total_assets: 1,
        out_of_policy_assets: 1,
        quantum_vulnerable_assets: 1,
        post_quantum_ready_assets: 0,
        percent_migrated: 0,
      },
      items: [
        {
          id: "11111111-1111-1111-1111-111111111111",
          kind: "certificate-key",
          location: "127.0.0.1:10443",
          algorithm: "RSA",
          key_bits: 1024,
          migration_generation: "wave-0",
          migration_standard: "FIPS 203",
          migration_target: "ML-DSA-65",
          out_of_policy: true,
          quantum_vulnerable: true,
          reasons: ["RSA-1024 below policy floor"],
          strength: "weak",
        },
      ],
    });
    apiMock.planPQCMigration.mockResolvedValue({
      reissues: [
        {
          asset_id: "11111111-1111-1111-1111-111111111111",
          location: "127.0.0.1:10443",
          current_algorithm: "RSA-1024",
          target_algorithm: "ML-DSA-65",
          effective_algorithm: "ML-DSA-65",
          protocol: "host-csr",
          rollback_on_failure: true,
        },
      ],
      tls_rollouts: [],
      residuals: [],
      reissue_count: 1,
      tls_rollout_count: 0,
    });
    apiMock.startPQCMigration.mockResolvedValue({
      run_id: "run-pqc-1",
      queued: 1,
      certificate_reissues_queued: 1,
      tls_findings_queued: 0,
      target_algorithm: "ML-DSA-65",
      effective_algorithm: "ML-DSA-65",
      protocol: "host-csr",
      rollback_configured: true,
      migration_progress: {
        total_assets: 2,
        out_of_policy_assets: 1,
        quantum_vulnerable_assets: 1,
        post_quantum_ready_assets: 1,
        percent_migrated: 50,
      },
      queued_at: "2026-07-27T12:00:00Z",
    });
    apiMock.getPQCMigrationProgress.mockResolvedValue({
      run_id: "run-pqc-1",
      total: 1,
      queued: 0,
      issued: 1,
      applied: 0,
      failed: 0,
      rolled_back: 0,
      rollback_unverified: 0,
      findings: [],
    });
    apiMock.rollbackPQCMigration.mockResolvedValue({
      run_id: "run-pqc-1",
      queued: 1,
      reason: "operator rollback from the Posture console",
      migration_progress: {
        total_assets: 2,
        out_of_policy_assets: 1,
        quantum_vulnerable_assets: 1,
        post_quantum_ready_assets: 1,
        percent_migrated: 50,
      },
      queued_at: "2026-07-27T12:01:00Z",
    });

    const user = userEvent.setup();
    await renderPosture();
    await user.click(screen.getByText("Compatibility, PQC policy, and upgrade planning", { exact: true }));
    await user.click(screen.getByRole("checkbox", { name: "Select 127.0.0.1:10443 for PQC migration" }));
    await user.selectOptions(await screen.findByRole("combobox", { name: "Deployment target for 127.0.0.1:10443" }), "apache-1");
    await user.selectOptions(screen.getByRole("combobox", { name: "Requested identity for 127.0.0.1:10443" }), "identity-1");
    await user.click(screen.getByRole("button", { name: "Preview migration plan" }));
    await waitFor(() =>
      expect(apiMock.planPQCMigration).toHaveBeenCalledWith({
        asset_ids: ["11111111-1111-1111-1111-111111111111"],
        target_algorithm: "ML-DSA-65",
        protocol: "host-csr",
        rollback_on_failure: true,
        certificate_bindings: [{ asset_id: "11111111-1111-1111-1111-111111111111", target_id: "apache-1", identity_id: "identity-1" }],
      }),
    );

    const startButton = await screen.findByRole("button", { name: "Start migration" });
    expect(startButton).toBeDisabled();
    expect(screen.getByText("Host certificate rollouts")).toBeInTheDocument();
    await user.click(screen.getByRole("checkbox", { name: /Completion requires a signed readback/ }));
    await user.click(startButton);
    expect(await screen.findByText("Migration run run-pqc-1 queued")).toBeInTheDocument();
    expect(apiMock.startPQCMigration).toHaveBeenCalledWith({
      asset_ids: ["11111111-1111-1111-1111-111111111111"],
      target_algorithm: "ML-DSA-65",
      protocol: "host-csr",
      rollback_on_failure: true,
      certificate_bindings: [{ asset_id: "11111111-1111-1111-1111-111111111111", target_id: "apache-1", identity_id: "identity-1" }],
    });

    await user.click(screen.getByRole("button", { name: "Refresh progress" }));
    expect(await screen.findByText("0 applied · 0 queued · 0 failed · 0 rolled back")).toBeInTheDocument();
    expect(screen.getByText("1 issued; endpoint verification pending.")).toBeInTheDocument();
    expect(apiMock.getPQCMigrationProgress).toHaveBeenCalledWith("run-pqc-1");

    await user.click(screen.getByRole("checkbox", { name: /I reviewed the current run evidence/ }));
    expect(screen.getByRole("button", { name: "Queue rollback" })).toBeDisabled();
    expect(apiMock.rollbackPQCMigration).not.toHaveBeenCalled();
  });
});
