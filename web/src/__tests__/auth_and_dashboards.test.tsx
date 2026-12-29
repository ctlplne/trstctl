import { describe, it, expect, vi, beforeEach } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AuthProvider, beginKerberosLogin, beginLogin, beginNTLMLogin, beginSAMLLogin, useAuth } from "@/auth/AuthProvider";
import { AppRoutes } from "@/App";
import { ToastProvider } from "@/components/ToastProvider";
import { ApiError, type Me } from "@/lib/api";
import type { CapabilityView, CapabilityViewItem } from "@/lib/api-types.gen";
import { CapabilityFixtureProvider } from "@/lib/capabilities";
import { AppQueryProvider } from "@/lib/query";
import { Dashboard } from "@/pages/Dashboard";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    me: vi.fn(),
    tenantSetupChecklist: vi.fn(),
    authMethods: vi.fn(),
    logout: vi.fn(),
    certificateHealth: vi.fn(),
    homeAttention: vi.fn(),
    certificatePage: vi.fn(),
    getCertificate: vi.fn(),
    ingestCertificate: vi.fn(),
    owners: vi.fn(),
    identities: vi.fn(),
    nhiInventory: vi.fn(),
    auditEvents: vi.fn(),
    auditWindow: vi.fn(),
    riskRanking: vi.fn(),
    contextualRiskPriorities: vi.fn(),
    rotationRuns: vi.fn(),
    connectorDeliveries: vi.fn(),
    secretPage: vi.fn(),
    incidentExecutions: vi.fn(),
    transitionIdentity: vi.fn(),
    previewSelectedRenewal: vi.fn(),
    applySelectedRenewal: vi.fn(),
    endpointVerifications: vi.fn(),
    codeSigningIdentities: vi.fn(),
    discoveryMonitoring: vi.fn(),
    ownershipAttribution: vi.fn(),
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

function renderAt(path: string) {
  return render(
    <ThemeProvider>
      <AuthProvider>
        <ToastProvider>
          <MemoryRouter initialEntries={[path]}>
            <AppRoutes />
          </MemoryRouter>
        </ToastProvider>
      </AuthProvider>
    </ThemeProvider>,
  );
}

const homeUnavailableDetail = "This operation is unavailable because its runtime dependency is not configured.";

function homeCapabilityItem(capabilityId: "F31" | "F63", operationId: string, available: boolean): CapabilityViewItem {
  return {
    capability_id: capabilityId,
    name: `Fixture ${capabilityId}`,
    purpose: "Prove that Home checks exact runtime readiness before an optional overview read.",
    tool: capabilityId === "F31" ? "operations" : "secrets",
    classification: "primary",
    console_route: capabilityId === "F31" ? "/incidents" : "/secrets",
    maturity: "partial_workflow",
    release_blocking: true,
    edition: "core",
    runtime_state: available ? "available" : "unavailable",
    authorization_state: available ? "full" : "none",
    dependency_state: "none",
    dependencies: [],
    stages: [{ name: "observe", completion: available ? "complete" : "blocked", ...(available ? {} : { reason: homeUnavailableDetail }) }],
    actions: {
      allowed: available ? [operationId] : [],
      scoped: [],
      denied: [],
      unavailable: available ? [] : [{ operation_id: operationId, code: "dependency_not_configured", detail: homeUnavailableDetail }],
    },
  };
}

function homeRuntime(available: boolean): CapabilityView {
  return {
    schema_version: 2,
    contract_schema_version: 3,
    enforcement_note: "The server checks every operation again when it executes.",
    license: { tier: "community", state: "community" },
    operations: [],
    items: [homeCapabilityItem("F63", "listSecrets", available), homeCapabilityItem("F31", "listIncidentExecutions", available)],
  };
}

function renderDashboardWithRuntime(view: CapabilityView) {
  return render(
    <ThemeProvider>
      <AuthProvider>
        <CapabilityFixtureProvider view={view}>
          <AppQueryProvider>
            <MemoryRouter>
              <Dashboard />
            </MemoryRouter>
          </AppQueryProvider>
        </CapabilityFixtureProvider>
      </AuthProvider>
    </ThemeProvider>,
  );
}

function AuthProbe() {
  const auth = useAuth();
  if (auth.loading) return <p role="status">loading</p>;
  if (auth.error) return <p role="alert">{auth.error}</p>;
  return <p>{auth.user?.subject ?? "anonymous"}</p>;
}

function PreviewRaceProbe() {
  const auth = useAuth();
  return (
    <>
      <button type="button" onClick={auth.startPreview}>
        Start preview
      </button>
      <p>{auth.user?.subject ?? (auth.loading ? "loading" : "anonymous")}</p>
    </>
  );
}

function sessionForRole(role: "viewer" | "auditor" | "ra-officer"): Me {
  const base = { subject: `${role}-1`, tenant_id: "t1", email: `${role}@example.test`, roles: [role] };
  switch (role) {
    case "viewer":
      return {
        ...base,
        permissions: [
          "owners:read",
          "issuers:read",
          "identities:read",
          "certs:read",
          "privacy:read",
          "graph:read",
          "risk:read",
          "agents:read",
          "discovery:read",
          "nhi:read",
          "notifications:read",
          "connectors:read",
          "lifecycle:read",
          "incidents:read",
          "access:read",
          "profiles:read",
          "secrets:read",
          "keys:read",
        ],
      };
    case "auditor":
      return { ...base, permissions: ["audit:read"] };
    case "ra-officer":
      return { ...base, permissions: ["profiles:read", "profiles:write", "certs:read", "certs:request"] };
  }
}

function contextualRiskFixture(critical: number, high: number) {
  const urgent = critical + high;
  return {
    capability: "CAP-POST-05",
    generated_at: "2026-08-13T15:00:00Z",
    coverage: ["credential_risk_scores", "contextual_priorities"],
    summary: {
      total_analyzed: urgent,
      priorities: urgent,
      critical,
      high,
      medium: 0,
      low: 0,
      high_blast_radius: 0,
      weak_crypto_context: 0,
      orphaned: 0,
      near_expiry: 0,
      recommendations: urgent,
    },
    urgent_summary: {
      status: "complete",
      scope: "All served credential-risk and contextual-priority projections for this tenant; totals deduplicate credential_id.",
      included_projections: ["credential_risk_scores", "contextual_priorities"],
      unique_analyzed: urgent,
      urgent,
      critical,
      high,
      credential_risk: { analyzed: 0, critical: 0, high: 0 },
      contextual_priorities: { analyzed: urgent, critical, high },
    },
    priorities: [
      ...Array.from({ length: critical }, (_, index) => ({
        credential_id: `critical-${index + 1}`,
        subject: `contextual-critical-${index + 1}`,
        severity: "critical",
        contextual_score: 96 - index,
      })),
      ...Array.from({ length: high }, (_, index) => ({
        credential_id: `high-${index + 1}`,
        subject: `contextual-high-${index + 1}`,
        severity: "high",
        contextual_score: 84 - index,
      })),
    ],
  };
}

function dayFromNow(days: number): string {
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
}

/** The server's counts of every certificate, as Home shows them. */
function certificateHealthFixture(summary: Record<string, unknown>, rest: Record<string, unknown> = {}) {
  return {
    generated_at: dayFromNow(0),
    summary: { active: 0, expected_ephemeral: 0, expired: 0, unknown_expiry_count: 0, expiring_7d: 0, expiring_30d: 0, expiring_90d: 0, ...summary },
    expiry_buckets: [],
    source_breakdown: [],
    expiring: [],
    key_algorithms: [],
    recorded_by_day: [],
    expiring_by_day: [],
    renewal: { automatic: 0, manual: 0, manual_expiring_47d: 0, needs_action: 0 },
    ...rest,
  };
}

describe("auth + dashboards", () => {
  beforeEach(() => {
    apiMock.me.mockReset();
    apiMock.tenantSetupChecklist.mockReset().mockResolvedValue({ guide_complete: true });
    apiMock.authMethods.mockReset();
    apiMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
    apiMock.logout.mockReset();
    apiMock.certificateHealth.mockReset();
    apiMock.certificatePage.mockReset();
    apiMock.getCertificate.mockReset();
    apiMock.ingestCertificate.mockReset();
    apiMock.identities.mockReset();
    apiMock.nhiInventory.mockReset();
    apiMock.auditEvents.mockReset();
    apiMock.auditWindow.mockReset();
    apiMock.riskRanking.mockReset();
    apiMock.contextualRiskPriorities.mockReset();
    apiMock.certificateHealth.mockResolvedValue(certificateHealthFixture({}));
    apiMock.homeAttention.mockResolvedValue({ ownership_lapse_stops_renewal: false });
    apiMock.logout.mockResolvedValue(undefined);
    apiMock.certificatePage.mockResolvedValue({ items: [] });
    apiMock.identities.mockResolvedValue([]);
    apiMock.nhiInventory.mockResolvedValue({
      generated_at: dayFromNow(0),
      items: [],
      summary: {},
      coverage: [],
      record_summary: {
        counting_mode: "durable_source_records_not_unique_credentials",
        total_records: 0,
        managed_identity_records: 0,
        certificate_records: 0,
        api_token_records: 0,
        agent_records: 0,
        discovery_finding_records: 0,
      },
    });
    apiMock.auditEvents.mockResolvedValue([]);
    apiMock.auditWindow.mockResolvedValue({ events: [] });
    apiMock.riskRanking.mockResolvedValue({ credentials: [], total: 0, critical: 0, high: 0 });
    apiMock.contextualRiskPriorities.mockResolvedValue(contextualRiskFixture(0, 0));
    apiMock.rotationRuns.mockResolvedValue({ items: [] });
    // D2: nothing observed by default, so the verified tile stays absent.
    apiMock.endpointVerifications.mockReset();
    apiMock.endpointVerifications.mockResolvedValue({
      items: [],
      summary: { endpoints: 0, verified: 0, diverged: 0, unreachable: 0, not_checked: 0, verified_percent: 0 },
      guidance: "",
    });
    apiMock.codeSigningIdentities.mockReset();
    apiMock.codeSigningIdentities.mockResolvedValue({ items: [], total: 0, verified_count: 0, not_published_count: 0 });
    apiMock.discoveryMonitoring.mockReset();
    apiMock.discoveryMonitoring.mockResolvedValue({ summary: { source_count: 0, open_finding_count: 0, failed_run_count: 0 } });
    apiMock.ownershipAttribution.mockReset();
    apiMock.ownershipAttribution.mockResolvedValue({ generated_at: dayFromNow(0), coverage: [], summary: { total: 0, attributed: 0, orphaned: 0 }, items: [] });
    apiMock.connectorDeliveries.mockResolvedValue({ items: [] });
    apiMock.secretPage.mockReset();
    apiMock.secretPage.mockResolvedValue({ items: [] });
    apiMock.incidentExecutions.mockReset();
    apiMock.incidentExecutions.mockResolvedValue({ items: [] });
    apiMock.transitionIdentity.mockReset();
    apiMock.transitionIdentity.mockResolvedValue({ id: "i1", name: "renewed", kind: "x509_certificate", status: "renewing" });
  });

  it.each([
    { permissions: ["decoys:read"], offered: true, narrow: true },
    { permissions: ["decoys:read", "decoys:write"], offered: true, narrow: true },
    { permissions: ["secrets:read"], offered: true, narrow: false },
    { permissions: ["secrets:read", "decoys:read"], offered: true, narrow: false },
    { permissions: ["decoys:write"], offered: false, narrow: false },
    { permissions: ["audit:read"], offered: false, narrow: false },
    { permissions: [], offered: false, narrow: false },
  ])("limited Home offers only permitted secret sources for $permissions", async ({ permissions, offered, narrow }) => {
    apiMock.me.mockResolvedValue({ permissions, subject: "restricted", tenant_id: "t1" });
    const { container } = renderDashboardWithRuntime(homeRuntime(false));
    await screen.findByText(/Open a task available to your account/);
    const sources = container.querySelectorAll('a[href="/secrets/engines"]');
    expect(sources).toHaveLength(offered ? 1 : 0);
    if (narrow) expect(sources[0]).toHaveAccessibleName("AWS IAM decoy keys");
    else expect(screen.queryByRole("link", { name: "AWS IAM decoy keys" })).not.toBeInTheDocument();
    expect(container.querySelector('a[href="/secrets"]')).toBeNull();
    expect(apiMock.certificateHealth).not.toHaveBeenCalled();
    expect(apiMock.riskRanking).not.toHaveBeenCalled();
  });

  it("redirects an unauthenticated visitor to the login page", async () => {
    const { UnauthorizedError } = await import("@/lib/api");
    apiMock.me.mockRejectedValue(new UnauthorizedError());

    renderAt("/");

    await waitFor(() => expect(screen.getByRole("button", { name: /Continue with SSO/i })).toBeInTheDocument());
  });

  it("explains the tenant assignment needed after a rejected SSO login", async () => {
    const { UnauthorizedError } = await import("@/lib/api");
    apiMock.me.mockRejectedValue(new UnauthorizedError());
    renderAt("/login?error=tenant_access_not_configured");
    const notice = await screen.findByRole("alert");
    expect(within(notice).getByText("Your account needs tenant access")).toBeInTheDocument();
    expect(within(notice).getByText(/Ask your administrator to check your tenant mapping and membership/)).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Continue with SSO" })).toBeInTheDocument();
  });

  it("does not render arbitrary login error query text", async () => {
    const { UnauthorizedError } = await import("@/lib/api");
    apiMock.me.mockRejectedValue(new UnauthorizedError());
    renderAt("/login?error=untrusted-query-message");
    expect(await screen.findByRole("button", { name: "Continue with SSO" })).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.queryByText(/untrusted-query-message/)).not.toBeInTheDocument();
  });

  it("does not offer login controls when browser authentication is disabled", async () => {
    const { UnauthorizedError } = await import("@/lib/api");
    apiMock.me.mockRejectedValue(new UnauthorizedError());
    apiMock.authMethods.mockResolvedValue({ oidc: false, saml: false, ldap: false });

    renderAt("/");

    expect(await screen.findByRole("heading", { name: "Browser sign-in is not configured" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Continue with SSO/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Continue with SAML/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Sign in with LDAP/i })).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Directory username")).not.toBeInTheDocument();
    expect(screen.getByText(/control plane is running.*browser sign-in is off/i)).toBeInTheDocument();
    expect(screen.getByText(/scoped API token.*trstctl-cli/i)).toBeInTheDocument();
  });

  it("keeps an authenticated session usable if login capability discovery is temporarily unavailable", async () => {
    apiMock.authMethods.mockRejectedValue(new Error("capability probe offline"));
    apiMock.me.mockResolvedValue({ subject: "operator-1", tenant_id: "t1", permissions: ["*"] });

    render(
      <AuthProvider>
        <AuthProbe />
      </AuthProvider>,
    );

    expect(await screen.findByText("operator-1")).toBeInTheDocument();
    expect(apiMock.me).toHaveBeenCalled();
  });

  it("allows local dev preview without storing an auth token", async () => {
    const { UnauthorizedError } = await import("@/lib/api");
    apiMock.me.mockRejectedValue(new UnauthorizedError());
    const user = userEvent.setup();

    renderAt("/");

    await user.click(await screen.findByRole("button", { name: /Preview UI without backend/i }));

    expect(await screen.findByRole("heading", { name: "Home" })).toBeInTheDocument();
    expect(screen.getByTestId("preview-read-only-banner")).toHaveTextContent(
      "Read-only sample workspace. Changes are disabled and nothing leaves this browser.",
    );
    expect(screen.queryByRole("heading", { name: "Backend-to-GUI coverage" })).not.toBeInTheDocument();
    expect(localStorage.getItem("token")).toBeNull();
    expect(sessionStorage.length).toBe(0);

    await user.click(screen.getByRole("button", { name: "Account and preferences" }));
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("button", { name: /Continue with SSO/i })).toBeInTheDocument();
    expect(apiMock.logout).not.toHaveBeenCalled();
  });

  it("surfaces non-auth session failures and can begin OIDC login", async () => {
    apiMock.me.mockRejectedValue(new Error("backend offline"));

    render(
      <AuthProvider>
        <AuthProbe />
      </AuthProvider>,
    );

    expect(await screen.findByRole("alert")).toHaveTextContent("Error: backend offline");

    const originalLocation = window.location;
    const assign = vi.fn();
    Object.defineProperty(window, "location", {
      configurable: true,
      value: { ...originalLocation, assign },
    });

    try {
      beginLogin();
      expect(assign).toHaveBeenCalledWith("/auth/login");
    } finally {
      Object.defineProperty(window, "location", { configurable: true, value: originalLocation });
    }
  });

  it("starts Kerberos, NTLM and SAML sign-in on their served routes, with and without a return path", () => {
    const originalLocation = window.location;
    const assign = vi.fn();
    Object.defineProperty(window, "location", {
      configurable: true,
      value: { ...originalLocation, assign },
    });

    try {
      beginKerberosLogin();
      beginKerberosLogin("/certificates?tab=expiring");
      beginNTLMLogin();
      beginNTLMLogin("/identities");
      beginSAMLLogin();
      beginSAMLLogin("/secrets");
      expect(assign.mock.calls.map(([url]) => url)).toEqual([
        "/auth/kerberos/login",
        "/auth/kerberos/login?return_to=%2Fcertificates%3Ftab%3Dexpiring",
        "/auth/ntlm/login",
        "/auth/ntlm/login?return_to=%2Fidentities",
        "/auth/saml/login",
        "/auth/saml/login?return_to=%2Fsecrets",
      ]);
    } finally {
      Object.defineProperty(window, "location", { configurable: true, value: originalLocation });
    }
  });

  it("does not let a late session response replace an explicitly started preview", async () => {
    let resolveSession: ((user: Me) => void) | undefined;
    apiMock.me.mockReturnValue(
      new Promise<Me>((resolve) => {
        resolveSession = resolve;
      }),
    );
    const user = userEvent.setup();

    render(
      <AuthProvider>
        <PreviewRaceProbe />
      </AuthProvider>,
    );

    await user.click(screen.getByRole("button", { name: "Start preview" }));
    expect(screen.getByText("dev-preview")).toBeInTheDocument();

    await act(async () => {
      resolveSession?.({ subject: "late-session", tenant_id: "t1", email: "late@example.test" });
      await Promise.resolve();
    });
    expect(screen.getByText("dev-preview")).toBeInTheDocument();
    expect(screen.queryByText("late-session")).not.toBeInTheDocument();
  });

  it("keeps read-only Home actions in scope and shows an expired leaf outside the first page", async () => {
    apiMock.me.mockResolvedValue(sessionForRole("viewer"));
    apiMock.tenantSetupChecklist.mockResolvedValue({ guide_complete: false, key_backup_confirmed: false });
    apiMock.certificateHealth.mockResolvedValue(certificateHealthFixture({ active: 2, expected_ephemeral: 0, expired: 1 }));
    renderAt("/");
    const dash = within(await screen.findByRole("region", { name: "Home" }));
    await waitFor(() => expect(apiMock.tenantSetupChecklist).toHaveBeenCalled());
    expect(dash.queryByRole("link", { name: "Issue credential" })).toBeNull();
    expect(dash.queryByRole("link", { name: "Set up trstctl" })).toBeNull();
    expect(await dash.findByRole("heading", { name: "1 certificate has expired." })).toBeVisible();
    expect(dash.getByRole("link", { name: "Review expired certificates" })).toHaveAttribute("href", "/certificates?expiry=expired");
    expect(dash.getByText("Confirm the control-plane key backup.")).toBeVisible();
    expect(dash.queryByText("No urgent credential risk is reported.")).toBeNull();
    expect(apiMock.certificateHealth).toHaveBeenCalledTimes(1);
    expect(within(dash.getByRole("list", { name: "Tool health" })).getByRole("link", { name: /Certificates.*1 expired/ })).toBeVisible();
  });

  it("does not stay quiet on Home while a host refuses an installation", async () => {
    apiMock.me.mockResolvedValue(sessionForRole("viewer"));
    apiMock.contextualRiskPriorities.mockResolvedValue({
      priorities: [],
      summary: { critical: 0, high: 0 },
      urgent_summary: { status: "complete", urgent: 0, credential_risk: { critical: 0, high: 0 } },
    });
    apiMock.homeAttention.mockResolvedValue({
      ownership_lapse_stops_renewal: false,
      installations_refused: [
        { identity_id: "a", name: "web1", destination: "web1-nginx", renewal: false, detail: "not replaced", at: "2026-12-27T05:00:00Z" },
      ],
    });
    renderAt("/");
    const dash = within(await screen.findByRole("region", { name: "Home" }));
    expect(await dash.findByRole("heading", { name: "1 certificate could not be installed." })).toBeVisible();
    expect(dash.queryByText("No urgent credential risk is reported.")).toBeNull();
  });

  it("keeps known expirations separate from the contextual risk count", async () => {
    seededTenant();
    apiMock.certificateHealth.mockResolvedValue(certificateHealthFixture({ active: 7, expected_ephemeral: 2, expired: 3 }));
    renderAt("/");
    const dash = within(await screen.findByRole("region", { name: "Home" }));
    expect(await dash.findByRole("heading", { name: "1 credential needs attention." })).toBeVisible();
    expect(dash.getByRole("link", { name: "Review top issue" })).toHaveAttribute("href", "/risk?sort=score");
    expect(await dash.findByRole("link", { name: "3 certificates have expired." })).toHaveAttribute("href", "/certificates?expiry=expired");
    expect(dash.queryByText("4 credentials need attention.")).toBeNull();
  });

  it("does not call the attention summary unavailable while its first read is still running", async () => {
    apiMock.me.mockResolvedValue(sessionForRole("viewer"));
    apiMock.contextualRiskPriorities.mockReturnValue(new Promise(() => {}));
    renderAt("/");
    const dash = within(await screen.findByRole("region", { name: "Home" }));
    expect(await dash.findByRole("heading", { name: "Checking what needs attention…" })).toBeVisible();
    expect(dash.queryByRole("heading", { name: "The attention summary is unavailable." })).toBeNull();
  });

  it("still offers the expired inventory if the risk projection cannot be read", async () => {
    apiMock.me.mockResolvedValue(sessionForRole("viewer"));
    apiMock.contextualRiskPriorities.mockRejectedValue(new ApiError(403, "restricted"));
    apiMock.certificateHealth.mockResolvedValue(certificateHealthFixture({ active: 4, expected_ephemeral: 1, expired: 2 }));
    renderAt("/");
    const dash = within(await screen.findByRole("region", { name: "Home" }));
    expect(await dash.findByRole("link", { name: "Review expired certificates" })).toHaveAttribute("href", "/certificates?expiry=expired");
    expect(dash.getByRole("heading", { name: "The attention summary is unavailable." })).toBeVisible();
    expect(dash.getByText("2 certificates have expired.")).toBeVisible();
    expect(dash.queryByText("No urgent credential risk is reported.")).toBeNull();
  });

  it.each([undefined, -1, 0.5, "1", 5])("treats invalid tenant expiry count %j as unknown", async (expired) => {
    apiMock.me.mockResolvedValue(sessionForRole("viewer"));
    apiMock.certificateHealth.mockResolvedValue(certificateHealthFixture({ active: 5, expected_ephemeral: 1, expired }));
    renderAt("/");
    const dash = within(await screen.findByRole("region", { name: "Home" }));
    expect(await dash.findByText("Certificate expiry could not be checked. Open the inventory to review it.")).toBeVisible();
    expect(dash.getByRole("heading", { name: "No high or critical risk scores were reported." })).toBeVisible();
    expect(dash.queryByRole("link", { name: "Review expired certificates" })).toBeNull();
    expect(dash.queryByText("No urgent credential risk is reported.")).toBeNull();
  });

  it("does not fall back to an empty page when the health request fails", async () => {
    apiMock.me.mockResolvedValue(sessionForRole("viewer"));
    apiMock.certificateHealth.mockRejectedValue(new ApiError(403, "private role details"));
    renderAt("/");
    const dash = within(await screen.findByRole("region", { name: "Home" }));
    expect(await dash.findByText("Certificate expiry could not be checked. Open the inventory to review it.")).toBeVisible();
    expect(dash.queryByText(/private role details|No urgent credential risk is reported/)).toBeNull();
  });

  it("keeps scheduled short-lived expiry and replaced or revoked records out of the expired action count", async () => {
    apiMock.me.mockResolvedValue(sessionForRole("viewer"));
    apiMock.certificateHealth.mockResolvedValue(certificateHealthFixture({ active: 1, expected_ephemeral: 1, expired: 0, revoked: 1, superseded: 1 }));
    renderAt("/");
    const dash = within(await screen.findByRole("region", { name: "Home" }));
    expect(await dash.findByText("No urgent credential risk is reported.")).toBeVisible();
    expect(dash.queryByRole("link", { name: "Issue credential" })).toBeNull();
    expect(dash.queryByRole("link", { name: "Review expired certificates" })).toBeNull();
  });

  it("never requests certificate health for an auditor without inventory access", async () => {
    apiMock.me.mockResolvedValue(sessionForRole("auditor"));
    renderAt("/");
    await waitFor(() => expect(apiMock.auditEvents).toHaveBeenCalled());
    expect(apiMock.certificateHealth).not.toHaveBeenCalled();
    expect(screen.queryByText(/certificate has expired/i)).toBeNull();
  });
  it("shows the dashboard once authenticated", async () => {
    apiMock.certificateHealth.mockResolvedValue(certificateHealthFixture({ active: 1, expired: 0, expected_ephemeral: 0 }));
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1", email: "u@example.test" });
    apiMock.identities.mockResolvedValue([
      { id: "req-1", name: "svc-approval", kind: "x509_certificate", status: "requested" },
      { id: "ret-1", name: "svc-retired", kind: "x509_certificate", status: "retired" },
    ]);
    // Nothing is urgent. The list below still names what scores highest.
    apiMock.contextualRiskPriorities.mockResolvedValue({
      ...contextualRiskFixture(0, 0),
      priorities: [
        { credential_id: "c1", subject: "CN=svc", kind: "certificate", severity: "medium", contextual_score: 52, owner_active: false },
        { credential_id: "c2", subject: "CN=worker", kind: "certificate", severity: "low", contextual_score: 14, owner_active: true },
      ],
    });

    renderAt("/");

    await waitFor(() => expect(screen.getByRole("heading", { name: "Home" })).toBeInTheDocument());
    expect(screen.getByText("u@example.test")).toBeInTheDocument(); // the session principal

    const dash = screen.getByRole("region", { name: "Home" });
    expect(within(dash).getByRole("link", { name: /Issue credential/i })).toHaveAttribute("href", "/request");
    const primaryActions = within(dash).getByRole("group", { name: "Do next" });
    expect(within(primaryActions).getAllByRole("link")).toHaveLength(1);
    expect(await within(dash).findByRole("heading", { name: "No urgent credential risk is reported." })).toBeInTheDocument();
    expect(within(dash).getByText("Explore all metrics").closest("details")).not.toHaveAttribute("open");
    expect(within(dash).getByText(/Identities \(NHI\)/)).toBeInTheDocument();
    expect(within(dash).getByText(/Urgent risk/)).toBeInTheDocument();
    // Real mode shows the served daily issuance chart, never the demo monthly trend (S-N0 / DA-01).
    expect(within(dash).getByText(/Issuance rate/)).toBeInTheDocument();
    expect(within(dash).queryByText(/Issuance trend/)).not.toBeInTheDocument();
    expect(within(dash).getByText(/Algorithm mix/)).toBeInTheDocument();
    expect(within(dash).getByText(/Rotate first/)).toBeInTheDocument();
    // Rotate-first uses served risk data (highest score first).
    expect(await within(dash).findByText("CN=svc")).toBeInTheDocument();
    // Home reads the first rows and the counts, never a whole list. It repeats this every half minute.
    expect(apiMock.contextualRiskPriorities).toHaveBeenCalledWith({ limit: 10 });
    expect(apiMock.nhiInventory).toHaveBeenCalledWith({ limit: 0 });
    for (const read of [apiMock.identities, apiMock.certificatePage, apiMock.riskRanking]) expect(read).not.toHaveBeenCalled();
  });

  it("does not call Home quiet while certificates end this week and nothing renews them", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1", email: "u@example.test" });
    apiMock.certificateHealth.mockResolvedValue(certificateHealthFixture({ active: 20, expiring_7d: 11, expiring_7d_renewing: 3 }));
    apiMock.contextualRiskPriorities.mockResolvedValue(contextualRiskFixture(0, 0));
    // A CA exists, although the setup guide was once told to choose one later.
    apiMock.tenantSetupChecklist.mockResolvedValue({ guide_complete: true, ca_configured: true, setup_issuer_source: "deferred" });

    renderAt("/");
    const dash = within(await screen.findByRole("region", { name: "Home" }));

    expect(await dash.findByRole("heading", { name: "8 certificates end within 7 days and do not renew by themselves." })).toBeInTheDocument();
    expect(dash.getByRole("link", { name: "Show these certificates" })).toHaveAttribute("href", "/certificates?expiry=7d");
    expect(dash.queryByText("No urgent credential risk is reported.")).toBeNull();
    expect(dash.queryByText("Choose a certificate authority for workload certificates.")).toBeNull();
  });

  it("signs out through the served logout endpoint and returns to login", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1", email: "u@example.test" });
    const user = userEvent.setup();

    renderAt("/");

    expect(await screen.findByTestId("current-user")).toHaveTextContent("u@example.test");

    await user.click(screen.getByRole("button", { name: "Account and preferences" }));
    await user.click(screen.getByRole("button", { name: "Sign out" }));

    await waitFor(() => expect(apiMock.logout).toHaveBeenCalledTimes(1));
    expect(await screen.findByRole("button", { name: /Continue with SSO/i })).toBeInTheDocument();
    expect(screen.queryByTestId("current-user")).not.toBeInTheDocument();
  });

  it("follows the identity provider's logout service after a SAML sign-out", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1", email: "u@example.test" });
    apiMock.logout.mockResolvedValue({ logout_url: "https://idp.example.test/slo?SAMLRequest=abc" });
    const user = userEvent.setup();

    renderAt("/");
    await user.click(await screen.findByRole("button", { name: "Account and preferences" }));

    const originalLocation = window.location;
    const assign = vi.fn();
    Object.defineProperty(window, "location", {
      configurable: true,
      value: { ...originalLocation, assign },
    });

    try {
      await user.click(await screen.findByRole("button", { name: "Sign out" }));
      // The served logout already revoked the local session; the IdP session
      // ends only when the browser follows its single-logout service.
      await waitFor(() => expect(assign).toHaveBeenCalledWith("https://idp.example.test/slo?SAMLRequest=abc"));
    } finally {
      Object.defineProperty(window, "location", { configurable: true, value: originalLocation });
    }
  });

  it("keeps the authenticated shell mounted and reports a failed served logout", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1", email: "u@example.test" });
    apiMock.logout.mockRejectedValue(new Error("logout offline"));
    const user = userEvent.setup();

    renderAt("/");

    await user.click(await screen.findByRole("button", { name: "Account and preferences" }));
    // An administrator needs the exact ID to give this person a role.
    expect(screen.getByText("User ID, for an administrator who gives you a role")).toHaveTextContent("user-1");
    await user.click(await screen.findByRole("button", { name: "Sign out" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Sign-out failed");
    expect(screen.getByTestId("current-user")).toHaveTextContent("u@example.test");
    expect(screen.getByRole("button", { name: "Sign out" })).toBeEnabled();
  });

  it("tells a signed-in person without a role what to ask for, on every page", async () => {
    apiMock.me.mockResolvedValue({ permissions: [], roles: [], subject: "f1c0-carol", tenant_id: "t1", email: "carol@example.test" });
    for (const path of ["/", "/admin/editions", "/certificates"]) {
      const page = renderAt(path);
      expect(await screen.findByRole("heading", { level: 1, name: "You have no role yet" })).toBeInTheDocument();
      expect(screen.getByText(/You are signed in as carol@example.test/)).toBeInTheDocument();
      expect(screen.getByText("Your user ID")).toHaveTextContent("f1c0-carol");
      expect(screen.getByRole("button", { name: "Check again" })).toBeEnabled();
      expect(screen.queryByRole("heading", { name: "Plan and license" })).not.toBeInTheDocument();
      page.unmount();
    }
  });

  it("sends a fresh, empty tenant to first-run setup instead of demo data", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1", email: "u@example.test" });
    apiMock.tenantSetupChecklist.mockResolvedValue({
      guide_complete: false,
      first_workload_certificate: false,
      agent_seen: false,
      key_backup_confirmed: false,
      ca_configured: true,
      second_administrator: true,
      identity_provider_configured: true,
    });
    // System-issued certificates can exist before the first workload is set up.

    renderAt("/");

    const dash = await screen.findByRole("region", { name: "Home" });
    // First data-dependent read is a findBy (web/DESIGN.md S-C3): react-query
    // delivers results on a macrotask, so the header region appears before the
    // gate settles — awaiting the CTA is the settle point.
    expect(await within(dash).findByText(/Welcome to trstctl/)).toBeInTheDocument();
    expect(within(dash).getByRole("link", { name: /Set up trstctl/ })).toBeInTheDocument();
    expect(within(dash).getByText(/8-step guide/i)).toHaveTextContent(/about ten minutes/i);
    expect(within(dash).getByText(/8-step guide/i)).toHaveTextContent(/optional integration and agent steps/i);
    const remaining = within(dash).getByRole("region", { name: "Remaining setup" });
    expect(within(remaining).getByText("Confirm the control-plane key backup.")).toBeInTheDocument();
    expect(within(remaining).getByText(/first heartbeat/i)).toBeInTheDocument();
    expect(within(remaining).queryByText(/choose a certificate authority/i)).not.toBeInTheDocument();
    // No demo numbers for a real, empty tenant.
    expect(within(dash).queryByText(/Issuance trend/)).not.toBeInTheDocument();
  });

  it("renders the certificate inventory in a table", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1" });
    apiMock.certificatePage.mockResolvedValue({
      items: [
        { id: "c1", subject: "CN=payments.example.com", issuer: "CN=CA", status: "active", fingerprint: "fp1" },
        { id: "c2", subject: "CN=web.example.com", issuer: "CN=CA", status: "active", fingerprint: "fp2" },
      ],
    });

    renderAt("/certificates");

    // The table and the lists beside it name a certificate the same way.
    expect(await screen.findByRole("cell", { name: "payments.example.com" })).toBeInTheDocument();
    expect(screen.getByRole("cell", { name: "web.example.com" })).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Inventoried certificates" })).toBeInTheDocument();
    expect(apiMock.certificatePage).toHaveBeenCalledWith({
      limit: 20,
      cursor: undefined,
      query: undefined,
      signal: expect.any(AbortSignal),
      expiringBefore: undefined,
      order: "expires_asc",
    });
  });

  it("shapes navigation for viewer sessions without advertising privileged actions", async () => {
    apiMock.me.mockResolvedValue(sessionForRole("viewer"));
    apiMock.certificatePage.mockResolvedValue({ items: [] });

    renderAt("/certificates");

    expect(await screen.findByRole("heading", { name: "Certificates" })).toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Primary" });
    expect(within(nav).getByRole("link", { name: /Certificates/i })).toHaveAttribute("href", "/certificates");
    // Discover is its own tool. The tool rail remains visible while
    // permission-gated mutation rows stay hidden.
    const rail = screen.getByRole("navigation", { name: /Tools/i });
    expect(within(rail).getByRole("button", { name: "Operations" })).toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: /Request a certificate/i })).not.toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: /Approvals/i })).not.toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: /^Change history$/i })).not.toBeInTheDocument();
  });

  it("shapes navigation for auditor sessions around audit evidence only", async () => {
    apiMock.me.mockResolvedValue(sessionForRole("auditor"));
    apiMock.auditEvents.mockResolvedValue([]);

    renderAt("/audit");

    expect(await screen.findByRole("heading", { name: "Change history" })).toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Primary" });
    expect(within(nav).getByRole("link", { name: /^Change history$/i })).toHaveAttribute("href", "/audit");
    expect(within(nav).queryByRole("link", { name: /Certificates/i })).not.toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: /unmanaged credentials/i })).not.toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: /Request a certificate/i })).not.toBeInTheDocument();
  });

  it("shapes RA officer navigation and command actions around certificate requests", async () => {
    apiMock.me.mockResolvedValue(sessionForRole("ra-officer"));
    apiMock.certificatePage.mockResolvedValue({ items: [] });
    const user = userEvent.setup();

    renderAt("/certificates");

    expect(await screen.findByRole("heading", { name: "Certificates" })).toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Primary" });
    expect(within(nav).getByRole("link", { name: /Request a certificate/i })).toHaveAttribute("href", "/request");
    expect(within(nav).getByRole("link", { name: /Certificates/i })).toHaveAttribute("href", "/certificates");
    expect(within(nav).queryByRole("link", { name: /unmanaged credentials/i })).not.toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: /^Change history$/i })).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Open task search/i }));
    const dialog = await screen.findByRole("dialog", { name: "What do you need?" });
    expect(within(dialog).getByRole("button", { name: /Issue credential/i })).toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: /Run discovery scan/i })).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: /Connect issuer/i })).not.toBeInTheDocument();
  });

  it("keeps backend 403 handling for direct denied routes", async () => {
    const user = userEvent.setup();
    apiMock.me.mockResolvedValue(sessionForRole("viewer"));
    apiMock.auditWindow.mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "missing audit:read" })));

    renderAt("/audit");

    expect(await screen.findByRole("heading", { name: "Change history is unavailable" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Search activity" }));
    expect(await screen.findByText("Your session cannot read tenant audit evidence.")).toBeInTheDocument();
    expect(apiMock.auditWindow).toHaveBeenCalledWith({ limit: 50, window: "latest" }, expect.any(AbortSignal));
    const nav = screen.getByRole("navigation", { name: "Primary" });
    expect(within(nav).queryByRole("link", { name: /^Change history$/i })).not.toBeInTheDocument();
  });

  // ---------------------------------------------------------------- S-N0 ----
  // Dashboard integrity: no fabricated demo values in real mode; the four
  // action KPIs are wired to served data (02-findings DA-01 / DA-12 / DA-28).

  function seededTenant() {
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1", email: "u@example.test" });
    // An estate of 40,000. One page of the inventory would show 20 of them.
    apiMock.certificateHealth.mockResolvedValue(
      certificateHealthFixture(
        { active: 40_000, expiring_7d: 1204, expiring_30d: 5000, expiring_90d: 21_000 },
        {
          expiring: [{ id: "c1", subject: "CN=soon", not_after: dayFromNow(3) }],
          key_algorithms: [
            { name: "RSA-2048", count: 30_000 },
            { name: "ECDSA P-256", count: 9988 },
            { name: "ML-DSA-65", count: 12 },
          ],
          recorded_by_day: [{ day: dayFromNow(-1).slice(0, 10), count: 411 }],
          expiring_by_day: [{ day: dayFromNow(3).slice(0, 10), count: 1204 }],
          renewal: { automatic: 13_200, manual: 26_800, manual_expiring_47d: 317, needs_action: 0 },
        },
      ),
    );
    apiMock.contextualRiskPriorities.mockResolvedValue(contextualRiskFixture(1, 0));
    apiMock.secretPage.mockResolvedValue({ items: [{ name: "demo/a" }, { name: "demo/b" }] });
    apiMock.incidentExecutions.mockResolvedValue({
      items: [
        { id: "x1", status: "executing", phase: "scope" },
        { id: "x2", status: "completed", phase: "done" },
      ],
    });
    apiMock.auditEvents.mockResolvedValue([{ id: "e1", sequence: 1, tenant_id: "t1", type: "identity.transition", time: dayFromNow(0) }]);
  }

  it("shows an auditor home with signed history and no operational requests", async () => {
    seededTenant();
    apiMock.me.mockResolvedValue(sessionForRole("auditor"));
    renderAt("/");
    const home = await screen.findByRole("region", { name: "Home" });
    expect(await within(home).findByRole("link", { name: "Change history" })).toHaveAttribute("href", "/audit");
    await waitFor(() => expect(apiMock.auditEvents).toHaveBeenCalled());
    for (const read of [
      apiMock.certificateHealth,
      apiMock.identities,
      apiMock.riskRanking,
      apiMock.contextualRiskPriorities,
      apiMock.rotationRuns,
      apiMock.endpointVerifications,
      apiMock.discoveryMonitoring,
      apiMock.ownershipAttribution,
      apiMock.codeSigningIdentities,
      apiMock.tenantSetupChecklist,
    ])
      expect(read).not.toHaveBeenCalled();
  });

  it("lets a registration officer home start a request without audit or risk reads", async () => {
    seededTenant();
    apiMock.me.mockResolvedValue(sessionForRole("ra-officer"));
    renderAt("/");
    const home = await screen.findByRole("region", { name: "Home" });
    expect(await within(home).findByRole("link", { name: "Request a certificate" })).toHaveAttribute("href", "/request");
    expect(await within(home).findByText("40,000 active")).toBeInTheDocument();
    for (const read of [apiMock.auditEvents, apiMock.identities, apiMock.contextualRiskPriorities, apiMock.ownershipAttribution, apiMock.tenantSetupChecklist])
      expect(read).not.toHaveBeenCalled();
  });

  it("preserves viewer home evidence without an audit request or audit link", async () => {
    seededTenant();
    apiMock.me.mockResolvedValue(sessionForRole("viewer"));
    renderAt("/");
    const home = await screen.findByRole("region", { name: "Home" });
    await waitFor(() => expect(apiMock.contextualRiskPriorities).toHaveBeenCalled());
    expect(apiMock.auditEvents).not.toHaveBeenCalled();
    expect(home.querySelector('a[href="/audit"]')).toBeNull();
  });

  it("preflights unavailable Home overview APIs while preserving independent cockpit reads", async () => {
    seededTenant();
    renderDashboardWithRuntime(homeRuntime(false));

    expect(await screen.findByRole("region", { name: "Home" })).toBeInTheDocument();
    await waitFor(() => {
      expect(apiMock.certificateHealth).toHaveBeenCalled();
      expect(apiMock.nhiInventory).toHaveBeenCalled();
      expect(apiMock.contextualRiskPriorities).toHaveBeenCalled();
      expect(apiMock.rotationRuns).toHaveBeenCalled();
      expect(apiMock.endpointVerifications).toHaveBeenCalled();
      expect(apiMock.codeSigningIdentities).toHaveBeenCalled();
      expect(apiMock.discoveryMonitoring).toHaveBeenCalled();
      expect(apiMock.ownershipAttribution).toHaveBeenCalled();
      expect(apiMock.auditEvents).toHaveBeenCalled();
    });
    expect(apiMock.secretPage).not.toHaveBeenCalled();
    expect(apiMock.incidentExecutions).not.toHaveBeenCalled();
    const secrets = kpiTile(screen.getByRole("region", { name: "Home" }), /^Secrets$/);
    expect(secrets).toHaveTextContent("—");
    expect(secrets).toHaveTextContent("Current evidence unavailable");
    expect(secrets).not.toHaveTextContent("Checking current evidence");
    expect(screen.getAllByText(/unavailable/i).length).toBeGreaterThanOrEqual(2);
  });

  it("restores both optional Home overview reads when runtime capabilities allow them", async () => {
    seededTenant();
    renderDashboardWithRuntime(homeRuntime(true));

    await waitFor(() => {
      expect(apiMock.secretPage).toHaveBeenCalledWith({ limit: 100 });
      expect(apiMock.incidentExecutions).toHaveBeenCalledWith({ limit: 100 });
    });
  });

  it("uses the server-owned record denominator and includes X.509 identities in Home machine identity health", async () => {
    seededTenant();
    apiMock.identities.mockResolvedValue([{ id: "i1", name: "payments.example.test", kind: "x509_certificate", status: "issued" }]);
    apiMock.nhiInventory.mockResolvedValue({
      generated_at: dayFromNow(0),
      items: Array.from({ length: 13 }, (_, index) => ({
        id: `record-${index + 1}`,
        tenant_id: "t1",
        kind: "certificate",
        source: "fixture",
        display_name: `record-${index + 1}`,
        status: "active",
        metadata: {},
        created_at: dayFromNow(0),
      })),
      summary: { certificate: 2, token: 2, service_account: 9 },
      coverage: ["certificate", "token", "service_account"],
      record_summary: {
        counting_mode: "durable_source_records_not_unique_credentials",
        total_records: 13,
        managed_identity_records: 1,
        certificate_records: 1,
        api_token_records: 2,
        agent_records: 0,
        discovery_finding_records: 9,
      },
    });

    renderAt("/");
    const dash = await screen.findByRole("region", { name: "Home" });

    expect(await within(dash).findByText("13 non-human identities tracked")).toBeInTheDocument();
    expect(within(dash).getByText("13 indexed records:")).toBeInTheDocument();
    // Each number opens the list of what it counts.
    const counts: [string, string][] = [
      ["managed identities 1", "/identities"],
      ["certificates in use 1", "/certificates?status=active"],
      ["found only by scans 9", "/discovery"],
      ["API access tokens 2", "/admin/access"],
      ["agents 0", "/agents"],
    ];
    for (const [name, href] of counts) expect(within(dash).getByRole("link", { name })).toHaveAttribute("href", href);
    expect(
      within(dash).getByText(
        "Counting rule: one row per durable source record. Related rows can describe the same real-world credential, so this is not a unique-credential total.",
      ),
    ).toBeInTheDocument();
    expect(within(dash).getByText("Agent records")).toBeInTheDocument();
  });

  function kpiTile(dash: HTMLElement, label: RegExp): HTMLElement {
    const labelNode = within(dash)
      .getAllByText(label)
      .find((node) => node.closest(".group"));
    if (!labelNode) throw new Error(`no KPI label for ${label}`);
    const tile = labelNode.closest("a") ?? labelNode.closest("div.group");
    if (!tile) throw new Error(`no KPI tile container for ${label}`);
    return tile as HTMLElement;
  }

  it("wires the four action KPIs to served data in real mode (S-N0)", async () => {
    seededTenant();

    renderAt("/");
    const dash = await screen.findByRole("region", { name: "Home" });
    expect(await within(dash).findByRole("heading", { name: "1 credential needs attention." })).toBeInTheDocument();
    expect(within(dash).getByRole("list", { name: "Highest-priority credentials" })).toHaveTextContent("contextual-critical-1");
    expect(within(dash).getByRole("link", { name: "Review top issue" })).toHaveAttribute("href", "/risk?sort=score");
    expect(within(within(dash).getByRole("group", { name: "Do next" })).getAllByRole("link")).toHaveLength(1);

    // The counts are the server's, of every certificate.
    await waitFor(() => expect(within(kpiTile(dash, /Active certificates/)).getByText("40,000")).toBeInTheDocument());
    const expiring = kpiTile(dash, /Expiring ≤7d/);
    await waitFor(() => expect(within(expiring).getByText("1,204")).toBeInTheDocument());
    expect(expiring).toHaveAttribute("href", "/certificates?expiry=7d");

    // Canonical urgent risk: one deduplicated row across all projections.
    const urgentRisk = kpiTile(dash, /Urgent risk/);
    await waitFor(() => expect(within(urgentRisk).getByText("1")).toBeInTheDocument());

    // Open incidents: one non-completed execution, served.
    const incidents = kpiTile(dash, /Open incidents/);
    await waitFor(() => expect(within(incidents).getByText("1")).toBeInTheDocument());
    expect(incidents).toHaveAttribute("href", "/incidents");

    // Future-ready: the certificates with a PQC-family key algorithm.
    const pqc = kpiTile(dash, /Future-ready/);
    await waitFor(() => expect(within(pqc).getByText("12")).toBeInTheDocument());
    // Expiry bands: what is left of all active ones after each limit.
    expect(within(dash).getByText("19,000 certs")).toBeInTheDocument();

    // Secrets KPI comes from the served secret store, not a stub.
    const secrets = kpiTile(dash, /^Secrets$/);
    await waitFor(() => expect(within(secrets).getByText("2")).toBeInTheDocument());
    expect(apiMock.secretPage).toHaveBeenCalledWith({ limit: 100 });
  });

  it("answers domain, consequence, automation, accountability, and next action in the Home worklist", async () => {
    seededTenant();
    apiMock.contextualRiskPriorities.mockResolvedValue({
      ...contextualRiskFixture(1, 0),
      priorities: [
        {
          credential_id: "cert-payments",
          subject: "payments.example.test",
          kind: "certificate",
          severity: "critical",
          contextual_score: 96,
          expires_at: new Date(Date.now() + 86_400_000).toISOString(),
          owner_active: false,
          priority_reasons: ["near_expiry", "orphaned_owner"],
          recommended_action: "Assign the Payments team, verify the alert route, then renew.",
          base_score: 90,
          blast_radius: 8,
          credential_blast_radius: 3,
          crypto_asset_blast_radius: 0,
          resource_blast_radius: 5,
          workload_blast_radius: 0,
          components: {},
          evidence_refs: [],
          privilege: 2,
          rank: 1,
          sensitivity: 4,
          weak_crypto_context: 0,
        },
      ],
    });
    apiMock.ownershipAttribution.mockResolvedValue({
      generated_at: dayFromNow(0),
      coverage: ["asset_override"],
      summary: { total: 1, attributed: 1, orphaned: 0 },
      items: [
        {
          id: "cert-payments",
          tenant_id: "t1",
          kind: "certificate",
          source: "inventory",
          display_name: "payments.example.test",
          attribution_status: "attributed",
          attribution_source: "asset_override",
          attribution_evidence: ["assignment:owner-payments"],
          created_at: dayFromNow(-30),
          owner: { id: "owner-payments", tenant_id: "t1", kind: "team", name: "Payments team" },
        },
      ],
    });

    renderAt("/");
    const dash = await screen.findByRole("region", { name: "Home" });
    const queue = await within(dash).findByRole("list", { name: "Highest-priority credentials" });
    expect(within(queue).getByText("Certificates")).toBeInTheDocument();
    expect(within(queue).getByText("Machines may lose trust after this credential expires.")).toBeInTheDocument();
    expect(within(queue).getByText("Automation not proven on Home")).toBeInTheDocument();
    expect(await within(queue).findByText("Owned by Payments team")).toBeInTheDocument();
    expect(apiMock.ownershipAttribution).toHaveBeenCalledWith({ match: ["cert-payments", "payments.example.test"] });
    expect(within(queue).queryByText("No accountable owner")).not.toBeInTheDocument();
    expect(within(queue).getByText("Assign the Payments team, verify the alert route, then renew.")).toBeInTheDocument();

    const health = within(dash).getByRole("list", { name: "Tool health" });
    expect(within(health).getByRole("link", { name: /Discover/ })).toHaveAttribute("href", "/discovery");
    expect(within(health).getByRole("link", { name: /Certificates/ })).toHaveAttribute("href", "/certificates");
    expect(within(health).getByRole("link", { name: /Software Trust/ })).toHaveAttribute("href", "/codesign");
    expect(within(health).getByRole("link", { name: /Operations/ })).toHaveAttribute("href", "/trust-operations");
  });

  it("treats the backend zero-time sentinel as an unknown deadline", async () => {
    seededTenant();
    apiMock.contextualRiskPriorities.mockResolvedValue({
      ...contextualRiskFixture(1, 0),
      priorities: [
        {
          credential_id: "cert-no-deadline",
          subject: "old-vpn.example.test",
          kind: "certificate",
          severity: "critical",
          contextual_score: 96,
          expires_at: "0001-01-01T00:00:00Z",
          owner_active: true,
          priority_reasons: ["high_blast_radius"],
          recommended_action: "Confirm the source deadline before acting.",
        },
      ],
    });

    renderAt("/");
    const dash = await screen.findByRole("region", { name: "Home" });
    const queue = await within(dash).findByRole("list", { name: "Highest-priority credentials" });
    expect(within(queue).getByText("Deadline not reported")).toBeInTheDocument();
    expect(within(queue).queryByText("Already expired")).not.toBeInTheDocument();
  });

  it("AUD-67 reports contextual critical work when certificate risk is empty", async () => {
    apiMock.me.mockResolvedValue(sessionForRole("viewer"));
    apiMock.contextualRiskPriorities.mockResolvedValue(contextualRiskFixture(3, 0));

    renderAt("/");
    const dash = await screen.findByRole("region", { name: "Home" });
    await waitFor(() => expect(apiMock.contextualRiskPriorities).toHaveBeenCalledTimes(1));
    const urgent = kpiTile(dash, /Urgent risk/);
    await waitFor(() => expect(within(urgent).getByText("3")).toBeInTheDocument());
    expect(within(urgent).getByText(/all risk projections/i)).toBeInTheDocument();
  });

  it("AUD-67 reports an unavailable urgent summary instead of a safe zero", async () => {
    apiMock.me.mockResolvedValue(sessionForRole("viewer"));
    apiMock.contextualRiskPriorities.mockRejectedValue(new Error("contextual projection failed"));

    renderAt("/");
    const dash = await screen.findByRole("region", { name: "Home" });
    const urgent = kpiTile(dash, /Urgent risk/);
    await waitFor(() => expect(within(urgent).getByText(/summary unavailable/i)).toBeInTheDocument(), { timeout: 3_000 });
    expect(within(urgent).getByText("—")).toBeInTheDocument();
    expect(within(urgent).queryByText("0")).not.toBeInTheDocument();
  });

  it("renders no fabricated demo markers in real mode (S-N0)", async () => {
    seededTenant();

    renderAt("/");
    const dash = await screen.findByRole("region", { name: "Home" });
    await within(dash).findByText(/Algorithm mix/);

    // Demo-dataset fingerprints from lib/demoData must not appear for a live tenant.
    expect(within(dash).queryByText(/97 this month/)).not.toBeInTheDocument();
    expect(within(dash).queryByText(/crt_8f21/)).not.toBeInTheDocument();
    expect(within(dash).queryByText(/1,033/)).not.toBeInTheDocument();
    expect(within(dash).queryByText(/Issuance trend/)).not.toBeInTheDocument();

    // Recent activity is the served audit stream.
    expect(await within(dash).findByText("identity.transition")).toBeInTheDocument();
    expect(apiMock.auditEvents).toHaveBeenCalledWith({ limit: 6 });
  });

  it("keeps the algorithm-mix donut internally consistent in real mode (S-N0)", async () => {
    seededTenant();

    renderAt("/");
    const dash = await screen.findByRole("region", { name: "Home" });
    await within(dash).findByText(/Algorithm mix/);

    // Legend entries and the center count come from the server's counts of all certificates.
    expect(await within(dash).findByText("RSA-2048")).toBeInTheDocument();
    expect(within(dash).getByText("ECDSA P-256")).toBeInTheDocument();
    expect(within(dash).getByText("ML-DSA-65")).toBeInTheDocument();
    expect(within(within(dash).getByRole("img", { name: "Algorithm mix by key type" })).getByText("40,000")).toBeInTheDocument();
    // The demo legend's fabricated totals must be gone.
    expect(within(dash).queryByText("742")).not.toBeInTheDocument();
    expect(within(dash).queryByText("368")).not.toBeInTheDocument();
  });

  it("renders preview through the same populated read-model panels as a tenant (S-N0)", async () => {
    const { UnauthorizedError } = await import("@/lib/api");
    seededTenant();
    apiMock.me.mockRejectedValue(new UnauthorizedError());
    const user = userEvent.setup();

    renderAt("/");
    await user.click(await screen.findByRole("button", { name: /Preview UI without backend/i }));

    const dash = await screen.findByRole("region", { name: "Home" });
    expect(await within(dash).findByText(/Non-human identity inventory/)).toBeInTheDocument();
    expect(within(dash).getByText(/Algorithm mix/)).toBeInTheDocument();
    expect(within(dash).queryByText(/Issuance trend/)).not.toBeInTheDocument();
  });

  // ---------------------------------------------------------------- C-D1 ----
  // 47-day readiness on the global home (07-closeout plan): the panel renders
  // from the certs + rotation runs the dashboard already fetches, and its
  // at-risk number is a door into the Certificates renewal-readiness tab.

  it("keeps authorization failures visible and stops optional Home polling", async () => {
    seededTenant();
    const denied = [
      apiMock.certificateHealth,
      apiMock.rotationRuns,
      apiMock.auditEvents,
      apiMock.codeSigningIdentities,
      apiMock.discoveryMonitoring,
      apiMock.secretPage,
      apiMock.incidentExecutions,
    ];
    for (const read of denied) read.mockClear().mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "This account no longer has access." })));
    vi.useFakeTimers();
    const view = renderDashboardWithRuntime(homeRuntime(true));
    try {
      // Start the polling clock after the account resolves and the first reads run.
      for (const read of denied) expect(read).not.toHaveBeenCalled();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1);
      });
      for (const read of denied) expect(read).toHaveBeenCalledTimes(1);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(90_000);
      });
      for (const read of denied) expect(read).toHaveBeenCalledTimes(1);
      expect(screen.queryByText(/of certificates auto-renew/i)).not.toBeInTheDocument();
      expect(screen.queryByText("No audit events yet.")).not.toBeInTheDocument();
      expect(screen.getAllByText(/This account no longer has access/).length).toBeGreaterThanOrEqual(2);
    } finally {
      view.unmount();
      vi.useRealTimers();
    }
  });

  it("does not present denied expanded dashboard reads as healthy zeros", async () => {
    seededTenant();
    const denied = [
      apiMock.certificateHealth,
      apiMock.riskRanking,
      apiMock.contextualRiskPriorities,
      apiMock.nhiInventory,
      apiMock.rotationRuns,
      apiMock.secretPage,
      apiMock.incidentExecutions,
    ];
    for (const read of denied) read.mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "This account no longer has access." })));
    renderDashboardWithRuntime(homeRuntime(true));
    await screen.findAllByText(/This account no longer has access/);
    const metrics = screen.getByText("Explore all metrics").closest("details")!;
    for (const label of ["Active certificates", "Identities (NHI)", "Secrets", "Expiring ≤7d", "Open incidents", "Future-ready"]) {
      expect(within(metrics).getByText(label).closest("a")).toHaveTextContent("—");
    }
    expect(within(metrics).queryByText(/No active alerts/)).not.toBeInTheDocument();
    expect(within(metrics).queryByRole("img", { name: "Certificate issuance rate by day" })).not.toBeInTheDocument();
    expect(within(metrics).queryByRole("img", { name: "Algorithm mix by key type" })).not.toBeInTheDocument();
    // A separately permitted audit feed remains readable.
    expect(await within(metrics).findByText("identity.transition")).toBeInTheDocument();
  });

  it("shows loading instead of zero and preserves independent expanded metrics", async () => {
    seededTenant();
    apiMock.certificateHealth.mockImplementation(() => new Promise(() => {}));
    renderDashboardWithRuntime(homeRuntime(true));
    await screen.findByText("identity.transition");
    const metrics = screen.getByText("Explore all metrics").closest("details")!;
    const certTile = within(metrics).getByText("Active certificates").closest("a")!;
    expect(certTile).toHaveTextContent("—");
    expect(certTile).toHaveTextContent("Checking current evidence…");
    expect(within(metrics).getByText("Secrets").closest("a")).toHaveTextContent("2");
    expect(within(metrics).queryByText(/No active alerts/)).not.toBeInTheDocument();
    expect(within(metrics).queryByRole("img", { name: "Algorithm mix by key type" })).not.toBeInTheDocument();
  });

  it("recovers expanded certificate evidence on an explicit refresh", async () => {
    seededTenant();
    apiMock.certificateHealth.mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "Certificate feed denied." })));
    const user = userEvent.setup();
    renderDashboardWithRuntime(homeRuntime(true));
    await screen.findAllByText("Certificate feed denied. (HTTP 403)");
    await user.click(screen.getByText("Explore all metrics"));
    const card = screen.getByRole("heading", { name: /^Algorithm mix/ }).parentElement!.parentElement!;
    expect(within(card).queryByRole("img", { name: "Algorithm mix by key type" })).not.toBeInTheDocument();
    apiMock.certificateHealth.mockResolvedValue(certificateHealthFixture({ active: 1 }, { key_algorithms: [{ name: "RSA-2048", count: 1 }] }));
    await user.click(within(card).getByRole("button", { name: "Check again" }));
    expect(await within(card).findByRole("img", { name: "Algorithm mix by key type" })).toBeInTheDocument();
    expect(within(card).queryByText("Certificate feed denied. (HTTP 403)")).not.toBeInTheDocument();
    const metrics = screen.getByText("Explore all metrics").closest("details")!;
    expect(within(metrics).getByText("Active certificates").closest("a")).toHaveTextContent("1");
  });

  it("does not show renewal readiness while its counts are still loading", async () => {
    seededTenant();
    apiMock.certificateHealth.mockImplementation(() => new Promise(() => {}));
    renderDashboardWithRuntime(homeRuntime(true));
    await waitFor(() => expect(apiMock.certificateHealth).toHaveBeenCalled());
    expect(screen.queryByText(/of certificates auto-renew/i)).not.toBeInTheDocument();
    expect(screen.getByText("47-day renewal readiness")).toBeInTheDocument();
  });

  it("renders the 47-day readiness panel from served data on the global home (C-D1)", async () => {
    seededTenant();
    renderAt("/");
    const dash = await screen.findByRole("region", { name: "Home" });

    await waitFor(() => expect(within(dash).getByText("33%")).toBeInTheDocument());
    expect(within(dash).getByText("47-day renewal readiness")).toBeInTheDocument();
    expect(within(dash).getByText(/317 manual certs expiring within 47 days/)).toBeInTheDocument();
    for (const label of ["Current state", "200-day model", "100-day model", "47-day target"]) {
      expect(within(dash).getByText(label)).toBeInTheDocument();
    }
    // The panel links into the certificates readiness tab (numbers are doors).
    const link = within(dash).getByRole("link", { name: /View in Certificates/ });
    expect(link).toHaveAttribute("href", "/certificates?tab=renewal");
  });

  it("renders served-shape readiness evidence in preview (C-D1)", async () => {
    const { UnauthorizedError } = await import("@/lib/api");
    seededTenant();
    apiMock.me.mockRejectedValue(new UnauthorizedError());
    const user = userEvent.setup();

    renderAt("/");
    await user.click(await screen.findByRole("button", { name: /Preview UI without backend/i }));

    const dash = await screen.findByRole("region", { name: "Home" });
    expect(await within(dash).findByText("47-day renewal readiness")).toBeInTheDocument();
  });

  // ---------------------------------------------------------------- S-N1 ----
  // The expiring worklist must not dead-end: the calm default table carries one
  // state-aware row action, then the detail drawer exposes Renew for managed
  // identities while unmanaged rows degrade honestly
  // (02-findings DA-05, upgraded to Blocker in the 2026-07-13 live pass).

  it("offers Renew from managed certificate details and starts the identity renewal (S-N1)", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1" });
    apiMock.certificatePage.mockResolvedValue({
      items: [
        { id: "c1", identity_ids: ["id-1"], tenant_id: "t1", subject: "CN=payments-api.example.test", issuer: "CN=CA", status: "active", fingerprint: "f1" },
        { id: "c2", tenant_id: "t1", subject: "CN=orphan.example.test", issuer: "CN=orphan.example.test", status: "active", fingerprint: "f2" },
        { id: "c3", tenant_id: "t1", subject: "CN=gone.example.test", issuer: "CN=CA", status: "revoked", fingerprint: "f3" },
      ],
    });
    const identity = { id: "id-1", name: "payments-api.example.test", kind: "x509_certificate", status: "deployed", owner_id: "o1", target_id: "t" };
    apiMock.identities.mockResolvedValue([identity]);
    const plan = {
      ready: true,
      identity_id: identity.id,
      expected_version: 9,
      request_fingerprint: "review-1",
      selected_renewal: { certificate_id: "c1", fingerprint: "f1", issuer_id: "Corporate CA", target_id: identity.target_id, approval_required: false },
    };
    apiMock.previewSelectedRenewal.mockReset().mockResolvedValue(plan);
    apiMock.applySelectedRenewal.mockReset().mockResolvedValue({ ...identity, status: "renewing" });
    apiMock.getCertificate.mockImplementation(async (id: string) => {
      const certificate = {
        c1: {
          id: "c1",
          identity_ids: ["id-1"],
          tenant_id: "t1",
          subject: "CN=payments-api.example.test",
          issuer: "CN=CA",
          status: "active",
          fingerprint: "f1",
        },
        c2: { id: "c2", tenant_id: "t1", subject: "CN=orphan.example.test", issuer: "CN=orphan.example.test", status: "active", fingerprint: "f2" },
        c3: { id: "c3", tenant_id: "t1", subject: "CN=gone.example.test", issuer: "CN=CA", status: "revoked", fingerprint: "f3" },
      }[id];
      if (!certificate) throw new Error(`unexpected certificate ${id}`);
      return certificate;
    });
    const user = userEvent.setup();

    renderAt("/certificates");
    await screen.findByRole("cell", { name: "payments-api.example.test" });

    // The default row stays quiet. Its one review action opens the exact record,
    // where Renew opens the review for that certificate and identity.
    const managedRow = screen.getByRole("cell", { name: "payments-api.example.test" }).closest("tr");
    expect(managedRow).not.toBeNull();
    await user.click(within(managedRow!).getByRole("button", { name: /view|review/i }));
    const managedDialog = await screen.findByRole("dialog", { name: /certificate details/i });
    const renew = await within(managedDialog).findByRole("button", { name: /Renew payments-api\.example\.test/i });
    await user.click(renew);
    const review = await screen.findByRole("dialog", { name: "Review renewal and deployment" });
    await within(review).findByText("f1");
    const account = expect.objectContaining({ tenant_id: "t1", subject: "user-1" });
    expect(apiMock.previewSelectedRenewal).toHaveBeenCalledExactlyOnceWith(identity.id, "c1", account, expect.any(AbortSignal));
    expect(apiMock.applySelectedRenewal).not.toHaveBeenCalled();
    expect(apiMock.transitionIdentity).not.toHaveBeenCalled();
    await user.click(within(review).getByRole("button", { name: "Submit reviewed renewals" }));
    expect(await within(review).findByRole("link", { name: /Renewal accepted/ })).toHaveAttribute("href", "/identities?identity=id-1");
    expect(apiMock.applySelectedRenewal).toHaveBeenCalledExactlyOnceWith(plan, account, expect.any(AbortSignal), undefined);
    await user.click(within(review).getByRole("button", { name: "Close" }));

    // An unmanaged active record degrades honestly to a replace path, not silence.
    const orphanRow = screen.getByRole("cell", { name: "orphan.example.test" }).closest("tr");
    expect(orphanRow).not.toBeNull();
    await user.click(within(orphanRow!).getByRole("button", { name: /view|review/i }));
    const orphanDialog = await screen.findByRole("dialog", { name: /certificate details/i });
    expect(within(orphanDialog).getByRole("link", { name: /Found, not managed: replace it/ })).toHaveAttribute(
      "href",
      expect.stringMatching(/^\/request\?replaces=c/),
    );
    await user.click(within(orphanDialog).getByRole("button", { name: "Close" }));

    // Revoked records get no lifecycle affordance in their detail drawer.
    const revokedRow = screen.getByRole("cell", { name: "gone.example.test" }).closest("tr");
    expect(revokedRow).not.toBeNull();
    await user.click(within(revokedRow!).getByRole("button", { name: /view|review/i }));
    const revokedDialog = await screen.findByRole("dialog", { name: /certificate details/i });
    expect(within(revokedDialog).queryByRole("button", { name: /Renew gone\.example\.test/i })).not.toBeInTheDocument();
    expect(within(revokedDialog).queryByRole("link", { name: /Replace via request/i })).not.toBeInTheDocument();
  });

  it("lands the certificate inventory on an expiry-filtered worklist from the URL", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1" });
    apiMock.certificatePage.mockResolvedValue({
      items: [{ id: "c1", tenant_id: "t1", subject: "CN=soon.example.com", issuer: "CN=CA", status: "active", fingerprint: "fp1" }],
    });

    renderAt("/certificates?expiry=30d");

    await waitFor(() =>
      expect(apiMock.certificatePage).toHaveBeenCalledWith({
        limit: 20,
        cursor: undefined,
        query: undefined,
        signal: expect.any(AbortSignal),
        expiringBefore: expect.any(String),
        expiringFrom: expect.any(String),
        order: "expires_asc",
      }),
    );
    expect(await screen.findByRole("cell", { name: "soon.example.com" })).toBeInTheDocument();
  });

  // The verified tile is a percentage of OBSERVED endpoints, and it does not
  // appear at all until something has been observed (epic D2).
  //
  // "100%" over zero endpoints is the most misleading number this page could
  // show — an all-clear that nothing earned — and an estate nobody has probed
  // is exactly the estate most likely to have a listener quietly serving last
  // year's certificate.
  it("hides the verified tile until endpoints have actually been observed", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1" });
    renderAt("/");
    const dash = await screen.findByRole("region", { name: "Home" });
    await waitFor(() => expect(apiMock.endpointVerifications).toHaveBeenCalled());
    expect(within(dash).queryByText(/endpoints verified/i)).toBeNull();
  });

  it("labels the verified percentage as the last recorded check and leads with divergence", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1" });
    // A non-empty tenant, so the dashboard renders its KPI row rather than the
    // first-run wizard.
    apiMock.endpointVerifications.mockResolvedValue({
      items: [],
      summary: { endpoints: 4, verified: 3, diverged: 1, unreachable: 0, not_checked: 0, verified_percent: 75 },
      guidance: "",
    });
    renderAt("/");
    const dash = await screen.findByRole("region", { name: "Home" });

    expect(await within(dash).findByText(/endpoint matches at last check/i)).toBeInTheDocument();
    expect(within(dash).getByText("75")).toBeInTheDocument();
    // The divergence count is the subtitle, because one endpoint serving the
    // wrong certificate is the thing to act on — not the 75%.
    expect(within(dash).getByText(/1 diverged · oldest check time unavailable/)).toBeInTheDocument();
  });

  it("names a predecessor relay check as awaiting recheck", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1" });
    apiMock.endpointVerifications.mockResolvedValue({
      items: [],
      summary: { endpoints: 2, verified: 1, diverged: 0, unreachable: 0, not_checked: 1, verified_percent: 50 },
      guidance: "",
    });
    renderAt("/");
    const dash = await screen.findByRole("region", { name: "Home" });
    expect(await within(dash).findByText(/1 awaiting relay recheck/)).toBeInTheDocument();
    expect(within(dash).getByText("50")).toBeInTheDocument();
  });
});
