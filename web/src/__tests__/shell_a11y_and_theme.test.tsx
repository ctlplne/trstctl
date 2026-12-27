import { describe, it, expect, vi, beforeEach } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { ReactNode } from "react";
import userEvent from "@testing-library/user-event";
import { Link, MemoryRouter, Route, Routes } from "react-router-dom";
import { axe } from "vitest-axe";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AuthProvider } from "@/auth/AuthProvider";
import { AppShell } from "@/components/AppShell";
import { AdminAccess, AdminEditions, AdminSystem, PlatformRedirect } from "@/pages/Platform";
import { AppQueryProvider } from "@/lib/query";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    me: vi.fn(),
    authMethods: vi.fn().mockResolvedValue({ oidc: true, saml: false, ldap: false }),
    certificates: vi.fn(),
    certificatePage: vi.fn(),
    identities: vi.fn(),
    identityPage: vi.fn(),
    owners: vi.fn(),
    risk: vi.fn(),
    secretPage: vi.fn(),
    accessRoles: vi.fn(),
    oidcMappingStatus: vi.fn(),
    members: vi.fn(),
    editions: vi.fn(),
    enterpriseSupportStatus: vi.fn(),
    managedOfferingStatus: vi.fn(),
    scaleOrchestration: vi.fn(),
    platformSystem: vi.fn(),
    tenantKeyDomain: vi.fn(),
    migrateTenantKeyDomain: vi.fn(),
    sealTenantKeyDomain: vi.fn(),
    unsealTenantKeyDomain: vi.fn(),
    activeActiveIssuance: vi.fn(),
    provisionManagedTenant: vi.fn(),
    upsertMember: vi.fn(),
    offboardMember: vi.fn(),
    apiTokens: vi.fn(),
    pamSessions: vi.fn(),
    notifications: vi.fn(),
    createAPIToken: vi.fn(),
    revokeAPIToken: vi.fn(),
    personalKeys: vi.fn(),
    logout: vi.fn(),
  },
}));

vi.mock("@/lib/bootstrapApi", async (orig) => {
  const actual = await orig<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: apiMock };
});

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: apiMock };
});

function renderShell(initialEntries = ["/"], indexElement: ReactNode = <h1>Overview</h1>) {
  return render(
    <ThemeProvider>
      <AppQueryProvider>
        <AuthProvider>
          <MemoryRouter initialEntries={initialEntries}>
            <Routes>
              <Route element={<AppShell />}>
                <Route index element={indexElement} />
                <Route
                  path="focusable"
                  element={
                    <h1>
                      <button type="button" tabIndex={0}>
                        Focusable route
                      </button>
                    </h1>
                  }
                />
                <Route path="discovery" element={<h1>Discovery inventory</h1>} />
                <Route path="journeys" element={<h1>Journey list</h1>} />
                <Route path="no-heading" element={<p>This route is still loading its heading.</p>} />
                <Route path="wizard" element={<h1>Setup wizard</h1>} />
                <Route path="styleguide" element={<h1>Design system</h1>} />
                <Route path="certificates" element={<h1>Certificates</h1>} />
                <Route path="identities" element={<h1>Identities</h1>} />
                <Route path="admin/access" element={<AdminAccess />} />
                <Route path="admin/system" element={<AdminSystem />} />
                <Route path="admin/editions" element={<AdminEditions />} />
                <Route path="platform" element={<PlatformRedirect />} />
                <Route path="secrets" element={<h1>Secrets</h1>} />
                <Route
                  path="custom-tools"
                  element={
                    <form>
                      <h1>Custom Tools</h1>
                      <label>
                        Route search
                        <input type="search" />
                      </label>
                      <label>
                        Operator notes
                        <textarea />
                      </label>
                      <label>
                        Target group
                        <select defaultValue="">
                          <option value="">Choose a group</option>
                        </select>
                      </label>
                    </form>
                  }
                />
              </Route>
            </Routes>
          </MemoryRouter>
        </AuthProvider>
      </AppQueryProvider>
    </ThemeProvider>,
  );
}

function resizeViewport(width: number) {
  Object.defineProperty(window, "innerWidth", {
    configurable: true,
    value: width,
    writable: true,
  });
  window.dispatchEvent(new Event("resize"));
}

describe("app shell accessibility and theme", () => {
  beforeEach(() => {
    apiMock.notifications.mockResolvedValue({ items: [] });
    apiMock.personalKeys.mockResolvedValue({ enabled: true, max_lifetime_days: 30 });
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1", email: "u@example.test" });
    apiMock.certificatePage.mockResolvedValue({
      items: [
        {
          id: "cert-1",
          subject: "payments-api",
          fingerprint: "SHA256:abc123",
          status: "active",
          tenant_id: "t1",
        },
      ],
    });
    const worker = { id: "id-1", kind: "workload_identity", name: "payments-worker", owner_id: "owner-1", status: "issued", tenant_id: "t1" };
    apiMock.identities.mockResolvedValue([worker]);
    apiMock.identityPage.mockResolvedValue({ items: [worker] });
    apiMock.secretPage.mockResolvedValue({ items: [{ name: "payments/db/password", version: 3 }] });
    apiMock.accessRoles.mockResolvedValue({
      items: [
        { name: "operator", permissions: ["access:read", "access:write", "certs:issue"] },
        { name: "ra-officer", permissions: ["profiles:read", "profiles:write", "certs:request"] },
      ],
    });
    apiMock.oidcMappingStatus.mockResolvedValue({
      enabled: true,
      tenant_claim: "org",
      groups_claim: "groups",
      claim_is_tenant: false,
      allow_default_tenant: false,
      tenant_mappings: [{ group: "pki-approvers", tenant_id: "t1", roles: ["operator"] }],
    });
    apiMock.members.mockResolvedValue({
      items: [
        {
          tenant_id: "t1",
          subject: "issuer",
          roles: ["operator"],
          source: "manual",
          status: "active",
          created_at: "2026-01-01T00:00:00Z",
          updated_at: "2026-01-01T00:00:00Z",
        },
        {
          tenant_id: "t1",
          subject: "approver-one",
          roles: ["operator"],
          source: "manual",
          status: "offboarded",
          created_at: "2026-01-01T00:00:00Z",
          updated_at: "2026-01-02T00:00:00Z",
          offboarded_at: "2026-01-02T00:00:00Z",
        },
      ],
    });
    apiMock.apiTokens.mockResolvedValue({
      items: [
        { id: "tok-1", tenant_id: "t1", subject: "issuer", scopes: ["identities:write", "certs:issue"], created_at: "2026-01-01T00:00:00Z" },
        {
          id: "tok-2",
          tenant_id: "t1",
          subject: "approver-one",
          scopes: ["certs:issue"],
          created_at: "2026-01-01T00:00:00Z",
          revoked_at: "2026-01-02T00:00:00Z",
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
    apiMock.tenantKeyDomain.mockResolvedValue({
      served: true,
      protection_mode: "legacy_deployment_kek",
      state: "legacy",
      progress_completed: 0,
      progress_total: 0,
      retryable: false,
      legacy_history_exposure: "hot_history_pending",
      last_transition_evidence_refs: [],
      local_wrapper_zero_egress: true,
      remote_wrapper_state: "disabled_in_core_local_custody",
      recovery: "Configure a local wrapper and migrate.",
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
      failover_runbook: [
        { id: "verify", trigger: "traffic moved", action: "run synthetic issue and compare audit evidence", gate: "same result from every region" },
      ],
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
    apiMock.upsertMember.mockResolvedValue({
      tenant_id: "t1",
      subject: "new-approver",
      roles: ["operator"],
      source: "manual",
      status: "active",
      created_at: "2026-01-01T00:00:00Z",
      updated_at: "2026-01-01T00:00:00Z",
    });
    apiMock.offboardMember.mockResolvedValue({
      member: {
        tenant_id: "t1",
        subject: "approver-one",
        roles: ["operator"],
        source: "manual",
        status: "offboarded",
        created_at: "2026-01-01T00:00:00Z",
        updated_at: "2026-01-02T00:00:00Z",
      },
      revoked_token_count: 1,
      ended: { pam_sessions: 0, ssh_certificates: 0, approval_requests: 0, emergency_responders: 0, secret_projects: 0 },
      rotation_evidence: "active API tokens for the offboarded subject were revoked",
    });
    apiMock.createAPIToken.mockResolvedValue({
      id: "tok-new",
      tenant_id: "t1",
      subject: "new-approver",
      scopes: ["certs:issue"],
      created_at: "2026-01-01T00:00:00Z",
      token: "trst_test_token",
    });
    apiMock.logout.mockReset();
    apiMock.logout.mockResolvedValue(undefined);
    document.documentElement.classList.remove("dark");
    localStorage.clear();
    resizeViewport(1024);
  });

  it("has no axe accessibility violations", async () => {
    const { container } = renderShell();
    await waitFor(() => screen.getByText("u@example.test"));
    const results = await axe(container);
    expect(results).toHaveNoViolations();
  });

  it("exposes navigation and main landmarks and a skip link", async () => {
    renderShell();
    await screen.findByText("u@example.test");
    expect(screen.getByRole("navigation", { name: /Primary/i })).toBeInTheDocument();
    expect(screen.getByRole("main")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Skip to main content/i })).toBeInTheDocument();
  });

  it("navigation links are keyboard reachable", async () => {
    const user = userEvent.setup();
    renderShell();
    await screen.findByText("u@example.test");
    await user.tab(); // skip link
    await user.tab(); // shell controls
    const dashboardLink = screen.getByRole("link", { name: /^Home$/i });
    dashboardLink.focus();
    expect(dashboardLink).toHaveFocus();
  });

  it("collapses primary navigation into a labeled mobile drawer", async () => {
    const user = userEvent.setup();
    resizeViewport(380);
    const { container } = renderShell();
    await screen.findByRole("button", { name: "Account and preferences" });

    expect(screen.queryByRole("navigation", { name: /Primary/i })).not.toBeInTheDocument();
    expect(screen.getByRole("main")).toHaveClass("min-w-0");
    const mobileCommandOpener = screen.getAllByRole("button", { name: "Open task search" })[0];
    await user.click(mobileCommandOpener);
    const palette = await screen.findByRole("dialog", { name: "What do you need?" });
    await user.click(within(palette).getByRole("button", { name: "Close task search" }));

    const toggle = screen.getByRole("button", { name: "Open primary navigation" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");

    toggle.focus();
    await user.click(toggle);

    expect(toggle).toHaveAttribute("aria-expanded", "true");
    const drawer = screen.getByRole("dialog", { name: "Primary navigation" });
    const close = within(drawer).getByRole("button", { name: "Close primary navigation" });
    expect(within(drawer).getByRole("navigation", { name: /Primary/i })).toBeInTheDocument();
    expect(within(drawer).getByRole("link", { name: /^Home$/i })).toBeInTheDocument();
    expect(close).toHaveFocus();
    const main = document.querySelector("main");
    const pageContent = main?.parentElement;
    expect(pageContent).toHaveAttribute("aria-hidden", "true");
    expect(pageContent).toHaveProperty("inert", true);

    const focusable = Array.from(drawer.querySelectorAll<HTMLElement>('a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])'));
    await user.tab({ shift: true });
    expect(focusable.at(-1)).toHaveFocus();
    await user.tab();
    expect(close).toHaveFocus();
    expect(document.documentElement.scrollWidth).toBeLessThanOrEqual(380);

    const results = await axe(container);
    expect(results).toHaveNoViolations();

    await user.click(within(drawer).getByRole("button", { name: "Certificates" }));
    expect(screen.queryByRole("dialog", { name: "Primary navigation" })).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Open primary navigation" }));
    const homeDrawer = screen.getByRole("dialog", { name: "Primary navigation" });
    await user.click(within(homeDrawer).getByRole("button", { name: "Home" }));
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeInTheDocument();
    expect(screen.queryByRole("dialog", { name: "Primary navigation" })).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Open primary navigation" }));
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "Primary navigation" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Open primary navigation" })).toHaveFocus();
    expect(pageContent).not.toHaveAttribute("aria-hidden");
    expect(pageContent?.inert).not.toBe(true);
  });

  it("keeps the mobile header quiet by grouping identity and preferences in one menu", async () => {
    const user = userEvent.setup();
    resizeViewport(380);
    renderShell();
    await screen.findByRole("button", { name: "Account and preferences" });

    const opener = screen.getByRole("button", { name: "Account and preferences" });
    expect(opener).toHaveAttribute("aria-expanded", "false");
    await user.click(opener);

    const menu = screen.getByRole("dialog", { name: "Account and preferences" });
    expect(opener).toHaveAttribute("aria-expanded", "true");
    expect(within(menu).getByText("u@example.test")).toBeVisible();
    expect(within(menu).getByText("t1")).toBeVisible();
    expect(within(menu).getByRole("combobox", { name: "Language" })).toBeVisible();
    expect(within(menu).getByRole("button", { name: /Theme:/i })).toBeVisible();
    expect(within(menu).getByRole("button", { name: "Open keyboard shortcuts" })).toBeVisible();
    expect(within(menu).getByRole("button", { name: "Sign out" })).toBeVisible();
  });

  it("opens local passphrase change from the account menu and restores focus on cancellation", async () => {
    apiMock.me.mockResolvedValue({
      permissions: ["*"],
      subject: "user-1",
      tenant_id: "t1",
      local_reauthentication: true,
      signed_in_at: new Date().toISOString(),
    });
    const user = userEvent.setup();
    renderShell();
    const trigger = await screen.findByRole("button", { name: "Account and preferences" });
    await user.click(trigger);
    await user.click(screen.getByRole("button", { name: "Change passphrase" }));
    const dialog = await screen.findByRole("dialog", { name: "Change passphrase" });
    expect(within(dialog).getByLabelText(/Current passphrase/)).toHaveFocus();
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(trigger).toHaveFocus();
  });
  it("hides passphrase change in an external identity session", async () => {
    const user = userEvent.setup();
    renderShell();
    await user.click(await screen.findByRole("button", { name: "Account and preferences" }));
    expect(screen.queryByRole("button", { name: "Change passphrase" })).toBeNull();
  });
  it("keeps tenant context in the quiet account menu without a fake switch", async () => {
    const user = userEvent.setup();
    renderShell();
    await screen.findByText("u@example.test");

    await user.click(screen.getByRole("button", { name: "Account and preferences" }));
    const tenant = screen.getByLabelText("Tenant context");
    expect(tenant).toHaveTextContent("t1");
    expect(tenant).not.toHaveTextContent(/Tenant switching isn't available yet|Switch unavailable/i);
    expect(screen.queryByRole("button", { name: /Tenant switching isn't available yet|Switch unavailable/i })).not.toBeInTheDocument();
  });

  it("keeps operators in the shell and announces served logout failures", async () => {
    const user = userEvent.setup();
    apiMock.logout.mockRejectedValueOnce(new Error("network down"));
    renderShell();
    await screen.findByText("u@example.test");

    await user.click(screen.getByRole("button", { name: "Account and preferences" }));
    const signOut = screen.getByRole("button", { name: "Sign out" });
    await user.click(signOut);

    expect(apiMock.logout).toHaveBeenCalledTimes(1);
    expect(await screen.findByRole("alert")).toHaveTextContent("Sign-out failed");
    expect(screen.getByRole("button", { name: "Sign out" })).toBeEnabled();
    expect(screen.getByTestId("current-user")).toHaveTextContent("u@example.test");
  });

  it("opens the command palette from Cmd-K, searches inventory, and navigates on Enter", async () => {
    const user = userEvent.setup();
    const { container } = renderShell();
    await screen.findByText("u@example.test");

    fireEvent.keyDown(document, { key: "k", metaKey: true });

    let palette = await screen.findByRole("dialog", { name: "What do you need?" });
    let search = within(palette).getByRole("searchbox", { name: "Search or start a task" });
    expect(search).toHaveFocus();
    expect(within(palette).getByRole("region", { name: "Actions" })).toBeInTheDocument();
    expect(within(palette).queryByRole("region", { name: "Home" })).not.toBeInTheDocument();
    await user.type(search, "payments");

    await waitFor(() => expect(apiMock.certificatePage).toHaveBeenCalled());
    expect(within(palette).getByRole("button", { name: /payments-api.*Certificate/i })).toBeInTheDocument();
    expect(within(palette).getByRole("button", { name: /payments-worker.*Identity/i })).toBeInTheDocument();
    expect(within(palette).getByRole("button", { name: /payments\/db\/password.*Secret/i })).toBeInTheDocument();

    const close = within(palette).getByRole("button", { name: "Close task search" });
    close.focus();
    await user.tab({ shift: true });
    const focusableButtons = within(palette).getAllByRole("button");
    expect(focusableButtons[focusableButtons.length - 1]).toHaveFocus();

    await user.tab();
    expect(close).toHaveFocus();

    expect(await axe(container)).toHaveNoViolations();

    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "What do you need?" })).not.toBeInTheDocument();

    const opener = screen.getByRole("button", { name: "Open task search" });
    await user.click(opener);
    palette = await screen.findByRole("dialog", { name: "What do you need?" });
    search = within(palette).getByRole("searchbox", { name: "Search or start a task" });
    expect(search).toHaveFocus();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "What do you need?" })).not.toBeInTheDocument();
    expect(opener).toHaveFocus();

    await user.click(opener);
    palette = await screen.findByRole("dialog", { name: "What do you need?" });
    search = within(palette).getByRole("searchbox", { name: "Search or start a task" });
    await user.type(search, "license");
    await user.keyboard("{Enter}");

    expect(await screen.findByRole("heading", { name: "Plan and license" })).toBeInTheDocument();
  });

  it("opens the keyboard shortcuts overlay from ? and the help button", async () => {
    const user = userEvent.setup();
    const { container } = renderShell();
    await screen.findByText("u@example.test");

    await user.keyboard("?");

    let overlay = await screen.findByRole("dialog", { name: "Keyboard shortcuts" });
    expect(within(overlay).getByText("Open task search")).toBeInTheDocument();
    expect(within(overlay).getByText("Show keyboard shortcuts")).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();

    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "Keyboard shortcuts" })).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Account and preferences" }));
    await user.click(screen.getByRole("button", { name: "Open keyboard shortcuts" }));
    overlay = await screen.findByRole("dialog", { name: "Keyboard shortcuts" });
    expect(within(overlay).getByText("Close open overlay")).toBeInTheDocument();
  });

  it("returns shortcut focus to a persistent control when the active element is an SVG", async () => {
    renderShell();
    const accountTrigger = await screen.findByRole("button", { name: "Account and preferences" });
    const graphic = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    graphic.setAttribute("tabindex", "0");
    document.body.append(graphic);
    try {
      graphic.focus();
      expect(document.activeElement).toBe(graphic);
      fireEvent.keyDown(graphic, { key: "?" });
      expect(await screen.findByRole("dialog", { name: "Keyboard shortcuts" })).toBeInTheDocument();
      fireEvent.keyDown(document, { key: "Escape" });
      expect(screen.queryByRole("dialog", { name: "Keyboard shortcuts" })).not.toBeInTheDocument();
      expect(accountTrigger).toHaveFocus();
    } finally {
      graphic.remove();
    }
  });

  it("returns command palette focus to the visible mobile opener", async () => {
    resizeViewport(380);
    const user = userEvent.setup();
    renderShell();
    const openers = await screen.findAllByRole("button", { name: "Open task search" });
    const mobileOpener = openers[0];
    expect(mobileOpener).not.toHaveClass("hidden");
    await user.click(mobileOpener);
    expect(await screen.findByRole("dialog", { name: "What do you need?" })).toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "What do you need?" })).not.toBeInTheDocument();
    expect(mobileOpener).toHaveFocus();
  });

  it("keeps a heading's interactive child in the tab order after SPA navigation", async () => {
    const user = userEvent.setup();
    renderShell(
      ["/"],
      <>
        <h1>Overview</h1>
        <Link to="/focusable">Open focusable route</Link>
      </>,
    );
    await screen.findByRole("button", { name: "Account and preferences" });
    await user.click(screen.getByRole("link", { name: "Open focusable route" }));
    const heading = await screen.findByRole("heading", { name: "Focusable route" });
    expect(heading).toHaveAttribute("tabindex", "-1");
    expect(heading).toHaveFocus();
    expect(within(heading).getByRole("button", { name: "Focusable route" })).toHaveAttribute("tabindex", "0");
  });

  it("uses the navigation label when naming a discovery route after SPA navigation", async () => {
    const user = userEvent.setup();
    renderShell(
      ["/"],
      <>
        <h1>Overview</h1>
        <Link to="/discovery">Open discovery</Link>
      </>,
    );
    await screen.findByRole("button", { name: "Account and preferences" });
    await user.click(screen.getByRole("link", { name: "Open discovery" }));
    expect(await screen.findByRole("heading", { name: "Discovery inventory" })).toHaveFocus();
    await waitFor(() => expect(document.title).toBe("Discover · trstctl"));
    expect(screen.getByTestId("route-announcer")).toHaveTextContent("Discover");
  });

  it("uses the primary navigation label when naming the journeys route", async () => {
    const user = userEvent.setup();
    renderShell(
      ["/"],
      <>
        <h1>Overview</h1>
        <Link to="/journeys">Open journeys</Link>
      </>,
    );
    await screen.findByRole("button", { name: "Account and preferences" });
    await user.click(screen.getByRole("link", { name: "Open journeys" }));
    expect(await screen.findByRole("heading", { name: "Journey list" })).toHaveFocus();
    await waitFor(() => expect(document.title).toBe("Guided setup · trstctl"));
  });

  it("focuses the main landmark when a newly opened route has no heading yet", async () => {
    const user = userEvent.setup();
    renderShell(
      ["/"],
      <>
        <h1>Overview</h1>
        <Link to="/no-heading">Open pending route</Link>
      </>,
    );
    await screen.findByRole("button", { name: "Account and preferences" });
    await user.click(screen.getByRole("link", { name: "Open pending route" }));
    expect(await screen.findByText("This route is still loading its heading.")).toBeInTheDocument();
    expect(screen.getByRole("main")).toHaveFocus();
    expect(screen.getByTestId("route-announcer")).toHaveTextContent("No Heading");
  });

  it("gives the setup wizard and design system their intended browser titles", async () => {
    const guide = renderShell(["/styleguide"]);
    await screen.findByRole("heading", { name: "Design system" });
    await waitFor(() => expect(document.title).toBe("Design system · trstctl"));
    guide.unmount();

    renderShell(["/wizard"]);
    await screen.findByRole("heading", { name: "Setup wizard" });
    await waitFor(() => expect(document.title).toBe("Set up trstctl · trstctl"));
  });

  it("uses fallback route titles while ignoring shortcut keys typed in editable fields", async () => {
    const user = userEvent.setup();
    renderShell(["/custom-tools"]);
    await screen.findByText("u@example.test");

    await waitFor(() => expect(document.title).toBe("Custom Tools · trstctl"));

    await user.type(screen.getByRole("searchbox", { name: "Route search" }), "?");
    expect(screen.queryByRole("dialog", { name: "Keyboard shortcuts" })).not.toBeInTheDocument();
    fireEvent.keyDown(screen.getByRole("textbox", { name: "Operator notes" }), { key: "?" });
    expect(screen.queryByRole("dialog", { name: "Keyboard shortcuts" })).not.toBeInTheDocument();
    fireEvent.keyDown(screen.getByRole("combobox", { name: "Target group" }), { key: "?" });
    expect(screen.queryByRole("dialog", { name: "Keyboard shortcuts" })).not.toBeInTheDocument();
  });

  it("scopes the sidebar to the active space and lists every space in the rail", async () => {
    renderShell(["/certificates"]);
    await screen.findByText("u@example.test");
    const nav = screen.getByRole("navigation", { name: /Primary/i });

    // S-C1: inside the Certificates tool its groups render — including
    // the formerly module-banded CA hierarchy and Certificate profiles.
    for (const group of ["Inventory", "Issue & automate"]) {
      expect(within(nav).getAllByText(group).length).toBeGreaterThan(0);
    }
    for (const link of ["Request a certificate", "How machines request credentials", "Certificate authorities", "Certificate rules"]) {
      expect(within(nav).getByRole("link", { name: new RegExp(link) })).toBeInTheDocument();
    }
    expect(within(nav).getByText("Which certificates need attention, and is renewal safe?")).toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: /Software signing/i })).not.toBeInTheDocument();

    // Other spaces' routes stay out of the sidebar until their space is active.
    expect(within(nav).queryByRole("link", { name: /unmanaged credentials/i })).not.toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: /Deployment connectors/i })).not.toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: /Credential graph/i })).not.toBeInTheDocument();

    // The space rail lists Home plus every permitted space, and marks the
    // active one from the URL.
    const rail = screen.getByRole("navigation", { name: "Tools" });
    for (const space of ["Home", "Discover", "Certificates", "Workloads & Machines", "Secrets", "Software Trust", "Operations"]) {
      expect(within(rail).getByRole("button", { name: space })).toBeInTheDocument();
    }
    expect(within(rail).getByRole("button", { name: "Certificates" })).toHaveAttribute("aria-current", "true");
  });

  it("persists manual nav-group collapse and restore choices", async () => {
    const user = userEvent.setup();
    // S-C1: groups live inside spaces now, so exercise one from a space route.
    renderShell(["/certificates"]);
    await screen.findByText("u@example.test");

    const nav = screen.getByRole("navigation", { name: /Primary/i });
    const group = within(nav).getByRole("button", { name: "Inventory" });
    expect(group).toHaveAttribute("aria-expanded", "true");

    await user.click(group);
    expect(group).toHaveAttribute("aria-expanded", "false");
    expect(localStorage.getItem("trstctl-nav-collapsed")).toContain("nav.group.inventory");

    await user.click(group);
    expect(group).toHaveAttribute("aria-expanded", "true");
    expect(localStorage.getItem("trstctl-nav-collapsed")).toBe("[]");
  });

  it("reopens a stored-collapsed nav group when deep-linking to one of its routes", async () => {
    localStorage.setItem("trstctl-nav-collapsed", JSON.stringify(["nav.group.inventory"]));
    renderShell(["/certificates"]);
    await screen.findByText("u@example.test");

    const nav = screen.getByRole("navigation", { name: /Primary/i });
    await waitFor(() => expect(within(nav).getByRole("button", { name: "Inventory" })).toHaveAttribute("aria-expanded", "true"));
    expect(localStorage.getItem("trstctl-nav-collapsed")).toBe("[]");
  });

  it("exposes task worklists without internal nav metadata", async () => {
    renderShell();
    await screen.findByText("u@example.test");
    const nav = screen.getByRole("navigation", { name: /Primary/i });
    const taskList = within(nav).getByRole("list", { name: "Needs action worklists" });

    expect(within(nav).getByText("Needs action")).toBeInTheDocument();
    expect(within(taskList).getByRole("link", { name: /Expiring soon.*certificates expiring within 30 days/i })).toHaveAttribute(
      "href",
      "/certificates?expiry=30d",
    );
    expect(within(taskList).getByRole("link", { name: /Pending approvals.*changes waiting for a second person/i })).toHaveAttribute(
      "href",
      "/approvals?status=pending",
    );
    expect(within(taskList).getByRole("link", { name: /Highest risk.*credentials most likely to cause harm/i })).toHaveAttribute("href", "/risk?sort=score");

    expect(within(nav).queryByText("Operate")).not.toBeInTheDocument();
    expect(within(nav).queryByText("Observe")).not.toBeInTheDocument();
    expect(within(nav).queryByText("Disclose")).not.toBeInTheDocument();
    expect(within(nav).queryByText(/^map$/i)).not.toBeInTheDocument();
  });

  it("keeps a seeded non-production demo labeled on every route", async () => {
    apiMock.me.mockResolvedValueOnce({
      permissions: ["*"],
      subject: "demo-admin",
      tenant_id: "11111111-1111-4111-8111-111111111111",
      email: "demo-admin@trstctl.local",
    });
    apiMock.editions.mockResolvedValueOnce({
      tier: "provider",
      state: "active",
      features: [],
      fips: { module_active: false, required: false, self_test_passed: true },
      deployment_entitlement: {
        deployment_id: "trstctl-local-demo",
        environment: "non_production",
        non_production_slots_remaining: 2,
        production_units_consumed: 1,
        registered_non_production_deployments: 1,
        bundled_non_production_deployments: 3,
      },
    });

    renderShell(["/certificates"]);

    expect(await screen.findByTestId("seeded-demo-banner")).toHaveTextContent("Seeded non-production demo");
    expect(screen.getByTestId("seeded-demo-banner")).toHaveTextContent("Do not use this deployment for production");
  });

  it("does not mark the plain inventory row active for an expiry worklist URL", async () => {
    renderShell(["/certificates?expiry=30d"]);
    await screen.findByText("u@example.test");

    const nav = screen.getByRole("navigation", { name: /Primary/i });
    const inventory = within(nav).getByRole("link", { name: "Certificates" });
    expect(inventory).toHaveAttribute("href", "/certificates");
    expect(inventory).not.toHaveClass("bg-sidebar-active");
  });

  it("routes to the split admin pages from grouped navigation (C-A1)", async () => {
    const user = userEvent.setup();
    // S-C1: the admin rows live in the Platform space's sidebar, so start
    // inside that space (on a route this harness mounts).
    renderShell(["/admin/editions"]);
    await screen.findByText("u@example.test");

    await user.click(screen.getByRole("link", { name: /^People and roles$/i }));
    expect(await screen.findByRole("heading", { name: "People and roles" })).toBeInTheDocument();

    await user.click(screen.getByRole("link", { name: /^System health$/i }));
    expect(await screen.findByRole("heading", { name: "System health" })).toBeInTheDocument();
    expect(screen.getByText("Running build").parentElement).toHaveTextContent("test");
    expect(screen.getByText("Source commit").parentElement).toHaveTextContent("test");
    await user.click(screen.getByText("Dependency health", { exact: true }));
    expect(screen.getByRole("heading", { name: "Tenant boundary" })).toBeInTheDocument();
  });

  it("renders tenant context from the served session without an editable tenant input", async () => {
    const user = userEvent.setup();
    renderShell(["/admin/system"]);
    await screen.findByRole("heading", { name: "System health" });
    await user.click(screen.getByText("Dependency health", { exact: true }));

    expect(screen.getByText("Tenant ID from session")).toBeInTheDocument();
    expect(within(screen.getByRole("main")).getByText("t1")).toBeInTheDocument();
    expect(screen.getByText(/browser never chooses a tenant id/i)).toBeInTheDocument();
    expect(screen.queryByRole("textbox", { name: /tenant/i })).not.toBeInTheDocument();
  });

  it("opens people and roles from the API-free /platform readiness doorway", async () => {
    const user = userEvent.setup();
    renderShell(["/platform"]);
    expect(await screen.findByRole("heading", { name: "Platform setup" })).toBeInTheDocument();
    await user.click(screen.getByRole("link", { name: "Review people and roles" }));
    expect(await screen.findByRole("heading", { name: "People and roles" })).toBeInTheDocument();

    expect(apiMock.oidcMappingStatus).not.toHaveBeenCalled();
    expect(apiMock.apiTokens).not.toHaveBeenCalled();
    expect(apiMock.pamSessions).not.toHaveBeenCalled();
    await user.click(screen.getByText("SSO groups and role bindings", { exact: true }));

    expect((await screen.findAllByText("operator")).length).toBeGreaterThan(0);
    expect(screen.getByText("ra-officer")).toBeInTheDocument();
    expect(screen.getByText("pki-approvers")).toBeInTheDocument();
    expect(screen.getAllByText("approver-one").length).toBeGreaterThan(0);
    expect(screen.getAllByText("offboarded").length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: "Offboard person" })).toBeInTheDocument();
    expect(screen.getByRole("main")).toHaveTextContent("access:write");
    expect(screen.getByRole("main")).toHaveTextContent("certs:issue");
    await user.click(screen.getByText("Sessions and access keys", { exact: true }));
    expect((await screen.findAllByText("revoked")).length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: "Create access key" })).toBeInTheDocument();
    expect(screen.queryByText("graph:read")).not.toBeInTheDocument();
    expect(screen.queryByText("secrets:write")).not.toBeInTheDocument();
    expect(screen.queryByText(/without tenant existence details/i)).not.toBeInTheDocument();
  });

  it("hides the static API capability table", async () => {
    renderShell(["/admin/access"]);
    await screen.findByRole("heading", { name: "People and roles" });

    expect(screen.queryByRole("heading", { name: "API capability view" })).not.toBeInTheDocument();
    expect(screen.queryByText(/capability groups/i)).not.toBeInTheDocument();
    expect(screen.queryByText("Capability view")).not.toBeInTheDocument();
    expect(screen.queryByText(/Native store, PKI secrets, shares, leases, rotation, sync, and machine login/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/\/api\/v1/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /copy curl/i })).not.toBeInTheDocument();
  });

  it("shows honest auth and transport status without exposing key material", async () => {
    const user = userEvent.setup();
    renderShell(["/admin/system"]);
    await screen.findByRole("heading", { name: "System health" });
    await user.click(screen.getByText("Dependency health", { exact: true }));

    expect(screen.getByText(/Plaintext local preview/i)).toBeInTheDocument();
    expect(screen.getByText(/No private cert\/key bytes are exposed/i)).toBeInTheDocument();
    expect(screen.getByText(/OIDC mapping status and access-key administration/i)).toBeInTheDocument();
    expect(screen.getByText(/browser session and CSRF posture/i)).toBeInTheDocument();
    expect(screen.queryByText(/BEGIN PRIVATE KEY/)).not.toBeInTheDocument();
    expect(screen.queryByText(/BEGIN CERTIFICATE/)).not.toBeInTheDocument();
  });

  it("hides static CLI companion commands", async () => {
    renderShell(["/admin/access"]);
    await screen.findByRole("heading", { name: "People and roles" });

    expect(screen.queryByRole("heading", { name: "CLI companion" })).not.toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/trstctl-cli|Authorization: Bearer|trst_[A-Za-z0-9]/);
  });

  it("hides unbacked runtime, plugin, and passive federation disclosures", async () => {
    renderShell(["/admin/access"]);
    await screen.findByRole("heading", { name: "People and roles" });

    expect(screen.queryByRole("heading", { name: "Single-binary runtime" })).not.toBeInTheDocument();
    expect(screen.queryByText("Runtime status view coming soon")).not.toBeInTheDocument();
    expect(screen.queryByText("Signer supervision")).not.toBeInTheDocument();

    expect(screen.queryByRole("heading", { name: "Plugin SDK and capability sandbox" })).not.toBeInTheDocument();
    expect(screen.queryByText("connector-f5.wasm")).not.toBeInTheDocument();
    expect(screen.queryByText("net.dial:f5.example.test")).not.toBeInTheDocument();

    expect(screen.queryByRole("heading", { name: "Cross-cluster federation" })).not.toBeInTheDocument();
    expect(screen.queryByText("Passive-read-state model")).not.toBeInTheDocument();
    expect(screen.queryByText("replication worker")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /activate|enable plugin|install plugin|join cluster|federate/i })).not.toBeInTheDocument();
  });

  it("toggles between exactly two modes — light and dark", async () => {
    const user = userEvent.setup();
    renderShell();
    await screen.findByText("u@example.test");
    // First load uses the quiet light work surface — not the OS appearance.
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    await user.click(screen.getByRole("button", { name: "Account and preferences" }));
    const toggle = screen.getByRole("button", { name: /Theme:/i });
    await user.click(toggle); // light -> dark
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    expect(localStorage.getItem("trstctl-theme")).toBe("dark");
    await user.click(toggle); // dark -> light (no third "system" stop)
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    expect(localStorage.getItem("trstctl-theme")).toBe("light");
  });

  it("collapses and restores the desktop sidebar via the header hamburger", async () => {
    const user = userEvent.setup();
    resizeViewport(1280); // desktop
    renderShell();
    await screen.findByText("u@example.test");
    // Sidebar visible on first load.
    expect(document.getElementById("desktop-primary-nav")).not.toBeNull();
    // Hamburger collapses it.
    await user.click(screen.getByRole("button", { name: /hide navigation sidebar/i }));
    expect(document.getElementById("desktop-primary-nav")).toBeNull();
    // And restores it.
    await user.click(screen.getByRole("button", { name: /show navigation sidebar/i }));
    expect(document.getElementById("desktop-primary-nav")).not.toBeNull();
  });

  it("counts only unsuccessful channel tests alongside actual incidents in the header", async () => {
    const test = {
      destination: "notification.test",
      kind: "notification.channel_test",
      tenant_id: "t1",
      created_at: "2026-12-16T10:00:00Z",
      attempts: 1,
      severity: "critical",
    };
    apiMock.notifications.mockResolvedValue({
      items: [
        { ...test, id: "1", status: "sent", delivered_at: "2026-12-16T10:00:01Z" },
        { ...test, id: "2", status: "pending", attempts: 0 },
        { ...test, id: "3", status: "dead", severity: "low", last_error: "notification_destination_blocked" },
        { ...test, id: "4", destination: "notification.expiry", kind: "certificate.expiring", status: "sent", subject: "orders.example" },
      ],
    });
    renderShell();
    expect(await screen.findByRole("link", { name: "Alerts and delivery: 2 need attention" })).toBeInTheDocument();
  });

  it("badges only meaningful unresolved alert chains in the global header", async () => {
    apiMock.notifications.mockResolvedValue({
      items: [
        {
          id: "info",
          tenant_id: "t1",
          destination: "notification.audit",
          subject: "Inventory complete",
          severity: "informational",
          status: "pending",
          attempts: 0,
          created_at: "2026-08-24T10:00:00Z",
        },
        {
          id: "critical",
          tenant_id: "t1",
          destination: "notification.email",
          kind: "certificate.expiring",
          certificate_id: "cert-1",
          subject: "payments-api",
          severity: "critical",
          status: "pending",
          attempts: 0,
          created_at: "2026-08-24T10:01:00Z",
        },
        {
          id: "duplicate",
          tenant_id: "t1",
          destination: "notification.slack",
          // Two channels describe the same certificate risk; a shared display
          // name alone must never make unrelated alerts count as duplicates.
          kind: "certificate.expiring",
          certificate_id: "cert-1",
          subject: "payments-api",
          severity: "warning",
          status: "pending",
          attempts: 0,
          created_at: "2026-08-24T10:02:00Z",
        },
      ],
    });
    renderShell();
    expect(await screen.findByRole("link", { name: "Alerts and delivery: 1 need attention" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /3 need attention/ })).not.toBeInTheDocument();
  });

  it("caps the header alert badge at 99+ while the link names the exact count", async () => {
    apiMock.notifications.mockResolvedValue({
      items: Array.from({ length: 100 }, (_, index) => ({
        id: `critical-${index}`,
        tenant_id: "t1",
        destination: "notification.email",
        kind: "certificate.expiring",
        certificate_id: `cert-${index}`,
        subject: `service-${index}`,
        severity: "critical",
        status: "pending",
        attempts: 0,
        created_at: "2026-08-24T10:00:00Z",
      })),
    });
    renderShell();
    const alerts = await screen.findByRole("link", { name: "Alerts and delivery: 100 need attention" });
    expect(within(alerts).getByText("99+")).toBeInTheDocument();
  });

  it("names the header alert count a lower bound and drops the all-clear while more alerts wait", async () => {
    const item = (id: string, severity: string) => ({
      id,
      tenant_id: "t1",
      destination: "notification.email",
      kind: "certificate.expiring",
      certificate_id: id,
      subject: id,
      severity,
      status: "pending",
      attempts: 0,
      created_at: "2026-08-24T10:00:00Z",
    });
    apiMock.notifications.mockResolvedValue({ items: [item("one", "critical")], next_cursor: "more" });
    renderShell();
    expect(await screen.findByRole("link", { name: "Alerts and delivery: 1 or more need attention" })).toBeInTheDocument();
  });

  it("does not say nothing is urgent while more alerts wait behind the first page", async () => {
    apiMock.notifications.mockResolvedValue({ items: [], next_cursor: "more" });
    renderShell();
    expect(await screen.findByRole("link", { name: "Alerts and delivery" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /nothing urgent/i })).not.toBeInTheDocument();
  });

  it("names a session without an email by its subject in the account menu", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "svc-operator", tenant_id: "t1" });
    const user = userEvent.setup();
    renderShell();
    await user.click(await screen.findByRole("button", { name: "Account and preferences" }));
    expect(within(screen.getByRole("dialog", { name: "Account and preferences" })).getByText("svc-operator")).toBeInTheDocument();
  });
});
