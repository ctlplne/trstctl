import { readFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AuthProvider } from "@/auth/AuthProvider";
import { AdminAccess, AdminEditions, AdminSystem } from "@/pages/Platform";
import { AppQueryProvider } from "@/lib/query";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    me: vi.fn(),
    authMethods: vi.fn().mockResolvedValue({ oidc: true, saml: false, ldap: false }),
    accessRoles: vi.fn(),
    oidcMappingStatus: vi.fn(),
    members: vi.fn(),
    editions: vi.fn(),
    enterpriseSupportStatus: vi.fn(),
    managedOfferingStatus: vi.fn(),
    scaleOrchestration: vi.fn(),
    platformSystem: vi.fn(),
    activeActiveIssuance: vi.fn(),
    platformDistribution: vi.fn(),
    provisionManagedTenant: vi.fn(),
    upsertMember: vi.fn(),
    offboardMember: vi.fn(),
    apiTokens: vi.fn(),
    pamSessions: vi.fn(),
    pamTargets: vi.fn(),
    createAPIToken: vi.fn(),
    logout: vi.fn(),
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

function renderAdminPage(page: "access" | "system" | "editions") {
  const element = page === "access" ? <AdminAccess /> : page === "system" ? <AdminSystem /> : <AdminEditions />;
  return render(
    <AppQueryProvider>
      <AuthProvider>
        <MemoryRouter>{element}</MemoryRouter>
      </AuthProvider>
    </AppQueryProvider>,
  );
}

describe("SIMP-01 Platform served-data reduction", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
    apiMock.pamTargets.mockResolvedValue({ items: [] });
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "access-admin", tenant_id: "tenant-admin", email: "access-admin@example.test" });
    apiMock.accessRoles.mockResolvedValue({
      items: [{ name: "access-admin", permissions: ["access:read", "access:write"] }],
    });
    apiMock.oidcMappingStatus.mockResolvedValue({
      enabled: true,
      tenant_claim: "tenant",
      groups_claim: "groups",
      claim_is_tenant: false,
      allow_default_tenant: false,
      tenant_mappings: [{ group: "access-admins", tenant_id: "tenant-admin", roles: ["access-admin"] }],
    });
    apiMock.members.mockResolvedValue({
      items: [
        {
          tenant_id: "tenant-admin",
          subject: "access-admin@example.test",
          roles: ["access-admin"],
          source: "oidc",
          status: "active",
          created_at: "2026-06-26T14:00:00Z",
          updated_at: "2026-06-26T14:01:00Z",
        },
      ],
    });
    apiMock.apiTokens.mockResolvedValue({
      items: [
        {
          id: "tok-admin",
          tenant_id: "tenant-admin",
          subject: "ops-automation",
          scopes: ["access:read"],
          created_at: "2026-06-26T14:02:00Z",
        },
      ],
    });
    apiMock.pamSessions.mockResolvedValue({ items: [] });
    apiMock.editions.mockResolvedValue({
      tier: "community",
      state: "community",
      features: [{ name: "fips", tier: "enterprise", licensed: false, mode: "off" }],
      fips: { module_active: false, required: false, self_test_passed: true },
    });
    apiMock.enterpriseSupportStatus.mockResolvedValue({
      served: true,
      capability: "CAP-MODEL-04",
      tier: "community",
      license_state: "community",
      support_mode: "off",
      license_feature: "ha_support",
      contract_boundary: "Commercial support terms control legal SLA credits and named contacts.",
      support_tiers: [
        {
          id: "business-hours",
          name: "Enterprise business-hours support",
          coverage: "Monday-Friday regional business hours",
          initial_response_sla: "P1: 4 hours",
          update_cadence_sla: "P1: every business day",
          escalation: "Named support engineer",
          license_mode: "off",
          contract_boundary: "Requires ha_support.",
        },
      ],
      sla_targets: [
        {
          severity: "P1",
          applies_to: "Production outage",
          initial_response_sla: "1 hour",
          update_cadence_sla: "Every 4 hours",
          target_restore: "Mitigation path",
          escalation: "Incident commander",
        },
      ],
      professional_services: [
        {
          id: "deployment-architecture",
          name: "Deployment architecture review",
          engagement_model: "Fixed-scope design review",
          deliverables: ["Topology review", "Readiness report", "Residual-risk backlog"],
        },
      ],
      evidence_refs: ["internal/api/enterprise_support.go"],
    });
    apiMock.managedOfferingStatus.mockResolvedValue({
      served: true,
      deployment_model: "managed_provider",
      tier: "community",
      license_state: "community",
      provider_plane_mode: "off",
      idempotency_required: true,
      event_type: "tenant.registered",
      mutation_path: "/api/v1/managed-offering/tenants",
    });
    apiMock.scaleOrchestration.mockResolvedValue({
      capability: "CAP-SCALE-01",
      served: true,
      generated_at: "2026-06-29T00:00:00Z",
      target_credential_bands: [
        { id: "SCALE-100K", managed_credential: "100,000 managed credentials", capacity_tier: "CAP-MEDIUM", topology: "external datastore production" },
        { id: "SCALE-1M", managed_credential: "1,000,000 managed credentials", capacity_tier: "CAP-LARGE", topology: "multi-replica enterprise" },
      ],
      selected_capacity_tier: {
        id: "CAP-LARGE",
        name: "multi-replica enterprise",
        tenants: 250,
        managed_credentials: 1000000,
        events_per_day: 10000000,
        postgres_gib_30_day: 700,
        jetstream_gib_30_day: 1200,
        control_plane_cpu: "16 vCPU",
        control_plane_memory_gib: 32,
        signer_cpu: "6 vCPU",
        signer_memory_gib: 8,
        estimated_monthly_cost_usd: 14500,
        estimated_cost_per_credential_usd: 0.0145,
        notes: "External HA PostgreSQL and JetStream.",
      },
      hot_path_slos: [],
      execution_lanes: [
        {
          id: "scale-signer",
          subsystem: "signer",
          worker_pool: "isolated signer process pool",
          queue: "signer RPC backlog",
          bulkhead_env: ["TRSTCTL_SIGNER_WORKERS", "TRSTCTL_SIGNER_QUEUE"],
          failure_mode: "signer saturation does not import SQL or HTTP",
          external_side_effect: "signature only",
          replay_source: "orchestrator idempotency and events",
          scale_trigger: "signer p95",
          hot_path_slo: "PERF-SLO-007",
          operator_control: "scale signer separately",
          backpressure_signal: "signer queue saturation",
          measurement: "perf live signer.rpc",
          architecture_invariant: "AN-3/AN-4/AN-7/AN-8",
        },
      ],
      shard_plan: [],
      backpressure_policy: [],
      release_gates: [
        { id: "perf-live", command: "scripts/perf/run-local.sh --profile live", artifact: "scripts/perf/artifacts/live-load-baseline.json", required: true },
      ],
      operator_actions: ["run perf-live"],
      residuals: ["customer infrastructure costs are operator-specific"],
      evidence_refs: ["internal/perf/contract.go"],
      measurement_artifacts: ["scripts/perf/artifacts/smoke-baseline.json", "scripts/perf/artifacts/live-load-baseline.json"],
      estimated_daily_event_load: 10000000,
      estimated_monthly_cost_usd: 14500,
      unit_economics: { estimated_cost_per_credential_usd: 0.0145, postgres_gib_30_day: 700, jetstream_gib_30_day: 1200, events_per_day: 10000000 },
      tenant_isolation: { storage_enforcement: "RLS", query_rule: "tenant_id filter", evidence_refs: ["README.md: AN-1"] },
      datastore: { postgres: "external HA PostgreSQL", jetstream: "external JetStream", rls: "tenant_id", outbox: "transactional outbox" },
      signer: { process_model: "separate signer process", transport: "gRPC over UDS", scaling: "scale signer separately" },
      projection_replay: { replay_floor_events_per_second: 500, max_lag_events: 50, rebuild_source: "append-only event log" },
    });
    apiMock.platformSystem.mockResolvedValue({
      version: "test",
      commit: "test",
      build_date: "2026-07-31T00:00:00Z",
      go_version: "go1.26",
      started_at: "2026-07-31T00:00:00Z",
      uptime_seconds: 1,
      signer_mode: "child",
      fips_module_active: false,
      dependencies: [],
      idempotency_results: {
        state: "complete",
        fleet_ready: true,
        sealed_only_floor: true,
        raw_v0_remaining: 0,
        legacy_dynamic_remaining: 0,
        sealed_results: 7,
        pending_results: 0,
        indeterminate_results: 0,
        recovery: "no action",
      },
    });
    apiMock.activeActiveIssuance.mockResolvedValue({
      capability: "CAP-SCALE-02",
      served: true,
      evidence_scope: "reference_architecture",
      generated_at: "2026-06-29T00:00:00Z",
      topology: "multi-region active ingress on a shared writer plane",
      write_model: "active regional API acceptance with idempotency and event append fencing",
      regions: [
        {
          id: "region-a",
          region: "primary-us-east",
          role: "active issuance ingress",
          writable_scope: "tenant issuance requests that commit in the shared writer plane",
          datastore: "external PostgreSQL",
          event_stream: "replicated JetStream",
          signer: "isolated signer",
          health_signal: "readyz and synthetic issue smoke",
        },
        {
          id: "region-b",
          region: "secondary-us-west",
          role: "active issuance ingress",
          writable_scope: "same idempotent writer plane",
          datastore: "external PostgreSQL",
          event_stream: "replicated JetStream",
          signer: "isolated signer",
          health_signal: "readyz and projection lag",
        },
      ],
      tenant_write_fences: [
        {
          id: "idempotency",
          scope: "every issuance mutation",
          mechanism: "Idempotency-Key recorded before execution",
          conflict_outcome: "retry returns original result",
          evidence: "AN-5",
        },
        { id: "event-log", scope: "issued certificate state", mechanism: "append event first", conflict_outcome: "one ordered event stream", evidence: "AN-2" },
        { id: "outbox", scope: "external calls", mechanism: "transactional intent", conflict_outcome: "leader delivers side effects", evidence: "AN-6" },
      ],
      issuance_lanes: [],
      failover_runbook: [{ id: "fence", trigger: "stale writer", action: "hold issuance traffic", gate: "single writer plane healthy" }],
      release_gates: [
        { id: "regional-smoke", command: "regional smoke", artifact: "regional-issuance-smoke.json", required: true },
        { id: "failover-drill", command: "failover drill", artifact: "ha-failover-drill.json", required: true },
      ],
      rpo_seconds: 5,
      rto_seconds: 30,
      operator_actions: ["route only healthy regional ingress"],
      residuals: ["customer DNS and datastore promotion determine real RTO"],
      evidence_refs: ["internal/perf/contract.go"],
      architecture_invariants: ["AN-1", "AN-2", "AN-4", "AN-5", "AN-6", "AN-7", "AN-8"],
    });
    apiMock.platformDistribution.mockResolvedValue({
      production_mode: "self_hosted",
      control_plane_lineage: "one binary lineage",
      offline_license_verifier: true,
      core_audit_and_export: true,
      run_modes: [],
      supported_host_archives: [],
      air_gap: {},
    });
    apiMock.logout.mockResolvedValue(undefined);
  });

  it("quarantines editions & license on its own route, off Access and System (S-A3/DA-26, C-A1)", async () => {
    const user = userEvent.setup();
    // /admin/access shows no license/edition framing.
    const access = renderAdminPage("access");
    await screen.findByRole("heading", { name: "People and roles" });
    expect(screen.queryByRole("heading", { name: "Editions" })).not.toBeInTheDocument();
    access.unmount();

    // /admin/system keeps deployment posture but not the license/edition rows.
    const system = renderAdminPage("system");
    await user.click(await screen.findByText("Dependency health", { exact: true }));
    expect(await screen.findByRole("heading", { name: "Tenant boundary" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Editions" })).not.toBeInTheDocument();
    system.unmount();

    // /admin/editions is where the answer-first plan and license journey lives.
    renderAdminPage("editions");
    expect(await screen.findByRole("heading", { name: "Plan and license" })).toBeInTheDocument();
    expect(screen.getByText("Feature table", { exact: true })).toBeInTheDocument();
  });

  it("keeps each admin route fetch-scoped to what it renders (C-A1)", async () => {
    const user = userEvent.setup();
    // /admin/access loads only access-admin data.
    const access = renderAdminPage("access");
    expect(await screen.findByRole("heading", { name: "People and roles" })).toBeInTheDocument();
    await waitFor(() => expect(apiMock.accessRoles).toHaveBeenCalledTimes(1));
    expect(apiMock.members).toHaveBeenCalledWith({ includeOffboarded: true, limit: 50 });
    expect(apiMock.oidcMappingStatus).not.toHaveBeenCalled();
    expect(apiMock.apiTokens).not.toHaveBeenCalled();
    expect(apiMock.pamSessions).not.toHaveBeenCalled();
    expect(apiMock.enterpriseSupportStatus).not.toHaveBeenCalled();
    expect(apiMock.scaleOrchestration).not.toHaveBeenCalled();
    expect(apiMock.platformSystem).not.toHaveBeenCalled();
    expect(apiMock.activeActiveIssuance).not.toHaveBeenCalled();
    expect(screen.getAllByText("access-admin").length).toBeGreaterThan(0);
    await user.click(screen.getByText("SSO groups and role bindings", { exact: true }));
    await waitFor(() => expect(apiMock.oidcMappingStatus).toHaveBeenCalledTimes(1));
    expect(await screen.findByText("access-admins")).toBeInTheDocument();
    expect(screen.getAllByText("access-admin@example.test").length).toBeGreaterThan(0);
    await user.click(screen.getByText("Sessions and access keys", { exact: true }));
    await waitFor(() => expect(apiMock.apiTokens).toHaveBeenCalledWith({ includeRevoked: true, limit: 50 }));
    expect(apiMock.pamSessions).toHaveBeenCalledWith({ limit: 20 });
    expect(screen.getByText("ops-automation")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "API capability view" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "CLI companion" })).not.toBeInTheDocument();
    expect(screen.queryByText("Required permission scopes by feature")).not.toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/trstctl-cli|OpenAPI|Capability view|API capability groups|Token-safe command/i);
    expect(document.body.textContent).not.toMatch(/certs:issue|graph:read|secrets:write|static capability|fixture|coming soon|not served yet/i);
    access.unmount();

    // /admin/system answers from one minimal read, then fetches each exact
    // evidence layer only after the operator opens it.
    for (const mock of Object.values(apiMock)) mock.mockClear();
    const system = renderAdminPage("system");
    expect(await screen.findByRole("heading", { name: "System health" })).toBeInTheDocument();
    expect(apiMock.platformSystem).toHaveBeenCalledTimes(1);
    expect(apiMock.scaleOrchestration).not.toHaveBeenCalled();
    expect(apiMock.enterpriseSupportStatus).not.toHaveBeenCalled();
    expect(apiMock.managedOfferingStatus).not.toHaveBeenCalled();
    await user.click(screen.getByText("Configuration evidence", { exact: true }));
    expect(screen.getByRole("heading", { name: "Idempotency result protection" })).toBeInTheDocument();
    expect(await screen.findByText("Sealed-only enforced")).toBeInTheDocument();
    await user.click(screen.getByText("Dependency health", { exact: true }));
    expect(await screen.findByRole("heading", { name: "Tenant boundary" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Transport" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Auth session" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Capacity planning reference" })).toBeInTheDocument();
    expect(screen.getAllByText("7").length).toBeGreaterThan(0);
    expect(await screen.findByText("Reference model available")).toBeInTheDocument();
    expect(screen.getByText(/not this install's current usage or bill/i)).toBeInTheDocument();
    expect(screen.getByText("SCALE-1M")).toBeInTheDocument();
    await user.click(screen.getByText("Exceptions", { exact: true }));
    expect(await screen.findByRole("heading", { name: "Managed offering" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Enterprise support" })).toBeInTheDocument();
    expect(screen.queryByText(/CAP-MODEL/)).not.toBeInTheDocument();
    expect(apiMock.members).not.toHaveBeenCalled();
    expect(apiMock.apiTokens).not.toHaveBeenCalled();
    expect(apiMock.activeActiveIssuance).not.toHaveBeenCalled();
    system.unmount();

    // /admin/editions answers from the license read alone. Deployment proof is
    // nested and does not load until the operator asks for it.
    for (const mock of Object.values(apiMock)) mock.mockClear();
    renderAdminPage("editions");
    expect(await screen.findByRole("heading", { name: "Plan and license" })).toBeInTheDocument();
    await waitFor(() => expect(apiMock.editions).toHaveBeenCalledTimes(1));
    expect(apiMock.activeActiveIssuance).not.toHaveBeenCalled();
    expect(apiMock.platformDistribution).not.toHaveBeenCalled();
    await user.click(screen.getByText("Entitlement evidence", { exact: true }));
    await user.click(screen.getByText("Deployment architecture evidence", { exact: true }));
    expect(await screen.findByRole("heading", { name: "Regional issuance reference" })).toBeInTheDocument();
    expect(screen.getByText("Reference architecture available")).toBeInTheDocument();
    expect(screen.getByText("idempotency")).toBeInTheDocument();
    expect(apiMock.members).not.toHaveBeenCalled();
    expect(apiMock.scaleOrchestration).not.toHaveBeenCalled();
    expect(apiMock.platformSystem).not.toHaveBeenCalled();
    expect(apiMock.activeActiveIssuance).toHaveBeenCalledTimes(1);
    expect(apiMock.platformDistribution).toHaveBeenCalledTimes(1);
  });

  it("renders loading, request failure, partial migration, and empty protection states", async () => {
    const user = userEvent.setup();
    apiMock.platformSystem.mockReturnValue(new Promise(() => {}));
    const loading = renderAdminPage("system");
    await user.click(await screen.findByText("Configuration evidence", { exact: true }));
    expect(await screen.findByText("Loading result-protection status.")).toBeInTheDocument();
    loading.unmount();

    apiMock.platformSystem.mockRejectedValue(new Error("database detail must not render"));
    const failed = renderAdminPage("system");
    await user.click(await screen.findByText("Configuration evidence", { exact: true }));
    expect(await screen.findByText("Result-protection status is unavailable")).toBeInTheDocument();
    expect(screen.queryByText(/database detail/)).not.toBeInTheDocument();
    failed.unmount();

    apiMock.platformSystem.mockResolvedValue({
      version: "test",
      commit: "test",
      build_date: "2026-07-31T00:00:00Z",
      go_version: "go1.26",
      started_at: "2026-07-31T00:00:00Z",
      uptime_seconds: 1,
      signer_mode: "child",
      fips_module_active: false,
      dependencies: [],
      idempotency_results: {
        state: "partial",
        fleet_ready: false,
        sealed_only_floor: false,
        raw_v0_remaining: 2,
        legacy_dynamic_remaining: 1,
        sealed_results: 4,
        pending_results: 0,
        indeterminate_results: 0,
        failure: "backend detail",
        recovery: "backend guidance",
      },
    });
    const partial = renderAdminPage("system");
    await user.click(await screen.findByText("Configuration evidence", { exact: true }));
    expect((await screen.findAllByText("Migration incomplete")).length).toBeGreaterThan(0);
    expect(screen.getByText(/Stop old writers and restart an upgraded node/)).toBeInTheDocument();
    expect(screen.queryByText("backend detail")).not.toBeInTheDocument();
    partial.unmount();

    apiMock.platformSystem.mockResolvedValue({
      version: "test",
      commit: "test",
      build_date: "2026-07-31T00:00:00Z",
      go_version: "go1.26",
      started_at: "2026-07-31T00:00:00Z",
      uptime_seconds: 1,
      signer_mode: "child",
      fips_module_active: false,
      dependencies: [],
      idempotency_results: {
        state: "empty",
        fleet_ready: false,
        sealed_only_floor: false,
        raw_v0_remaining: 0,
        legacy_dynamic_remaining: 0,
        sealed_results: 0,
        pending_results: 0,
        indeterminate_results: 0,
        recovery: "backend guidance",
      },
    });
    renderAdminPage("system");
    await user.click(await screen.findByText("Configuration evidence", { exact: true }));
    expect(await screen.findByText("This tenant has no cached mutation results yet.")).toBeInTheDocument();
  });

  it("removes the static Platform API, CLI, and scope-map fixtures from the module", () => {
    const source = readFileSync(path.join(process.cwd(), "src/pages/Platform.tsx"), "utf8");
    expect(source).not.toMatch(/const\s+requiredScopes|const\s+apiCapabilities|const\s+cliCommands/);
    expect(source).not.toMatch(/interface\s+ScopeRequirement|interface\s+APICapability/);
    expect(source).not.toMatch(/API capability view|CLI companion|Required permission scopes by feature|trstctl-cli/);
  });
});
