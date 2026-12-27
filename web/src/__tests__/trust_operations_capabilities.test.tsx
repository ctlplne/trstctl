import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import type { CapabilityView, CapabilityViewItem } from "@/lib/api-types.gen";
import { CapabilityFixtureProvider } from "@/lib/capabilities";
import { AuthProvider } from "@/auth/AuthProvider";
import { AppQueryProvider } from "@/lib/query";
import { TrustOperations } from "@/pages/TrustOperations";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    me: vi.fn(),
    authMethods: vi.fn(),
    contextualRiskPriorities: vi.fn(),
    incidentExecutions: vi.fn(),
    notifications: vi.fn(),
    notificationChannels: vi.fn(),
    notificationRoutingPolicies: vi.fn(),
    ownershipAttribution: vi.fn(),
    bulkheadStats: vi.fn(),
    auditEvents: vi.fn(),
    connectorDeliveries: vi.fn(),
    agentJobPosture: vi.fn(),
    platformSystem: vi.fn(),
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

beforeEach(() => {
  for (const mock of Object.values(apiMock)) mock.mockReset();
  apiMock.authMethods.mockResolvedValue({});
  apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "admin", tenant_id: "tenant-1" });
  apiMock.contextualRiskPriorities.mockResolvedValue({ priorities: [] });
  apiMock.incidentExecutions.mockResolvedValue({ items: [] });
  apiMock.notifications.mockResolvedValue({ items: [] });
  apiMock.notificationChannels.mockResolvedValue({ items: [] });
  apiMock.notificationRoutingPolicies.mockResolvedValue({ items: [] });
  apiMock.ownershipAttribution.mockResolvedValue({ summary: {} });
  apiMock.bulkheadStats.mockResolvedValue({ served: true, pools: [] });
  apiMock.auditEvents.mockResolvedValue([]);
  apiMock.connectorDeliveries.mockResolvedValue({ items: [] });
  apiMock.agentJobPosture.mockResolvedValue({ served: true, queues: [], receipts: { rejected: 0 } });
  apiMock.platformSystem.mockResolvedValue({ signer_mode: "isolated", dependencies: [{ name: "signer", ready: true }] });
});

function incidentCapability(available: boolean): CapabilityViewItem {
  const detail = "Automated response is turned off in this deployment.";
  return {
    capability_id: "F31",
    name: "Credential compromise workflow",
    purpose: "Prove that Operations checks exact incident-read readiness.",
    tool: "operations",
    classification: "primary",
    console_route: "/incidents",
    maturity: "partial_workflow",
    release_blocking: true,
    edition: "core",
    runtime_state: available ? "available" : "unavailable",
    authorization_state: available ? "full" : "none",
    dependency_state: "none",
    dependencies: [],
    stages: [{ name: "observe", completion: available ? "complete" : "blocked", ...(available ? {} : { reason: detail }) }],
    actions: {
      allowed: available ? ["listIncidentExecutions"] : [],
      scoped: [],
      denied: [],
      unavailable: available ? [] : [{ operation_id: "listIncidentExecutions", code: "dependency_not_configured", detail }],
    },
  };
}

function incidentRuntime(available: boolean): CapabilityView {
  return {
    schema_version: 2,
    contract_schema_version: 3,
    enforcement_note: "The server checks every operation again when it executes.",
    license: { tier: "community", state: "community" },
    operations: [],
    items: [incidentCapability(available)],
  };
}

function renderPage(available: boolean) {
  return render(
    <CapabilityFixtureProvider view={incidentRuntime(available)}>
      <AppQueryProvider>
        <MemoryRouter>
          <AuthProvider>
            <TrustOperations />
          </AuthProvider>
        </MemoryRouter>
      </AppQueryProvider>
    </CapabilityFixtureProvider>,
  );
}

describe("Operations cockpit capability preflight", () => {
  it("lets an operator without audit access read other evidence without claiming a clean audit check", async () => {
    apiMock.me.mockResolvedValue({
      subject: "operator",
      tenant_id: "tenant-1",
      permissions: ["access:read", "risk:read", "nhi:read", "connectors:read", "notifications:read", "incidents:read", "agents:read", "owners:read"],
    });
    const view = renderPage(true);
    await waitFor(() => expect(apiMock.incidentExecutions).toHaveBeenCalled());
    expect(apiMock.auditEvents).not.toHaveBeenCalled();
    expect(view.container.querySelector('a[href="/audit"]')).toBeNull();
    expect(await screen.findByText(/only the checks your account can read/i)).toBeVisible();
  });
  it("renders auditor operations with just the audit read", async () => {
    apiMock.me.mockResolvedValue({ subject: "auditor", tenant_id: "tenant-1", permissions: ["audit:read"] });
    const view = renderPage(true);
    await waitFor(() => expect(apiMock.auditEvents).toHaveBeenCalled());
    for (const read of [
      apiMock.incidentExecutions,
      apiMock.notifications,
      apiMock.contextualRiskPriorities,
      apiMock.notificationChannels,
      apiMock.notificationRoutingPolicies,
      apiMock.ownershipAttribution,
      apiMock.bulkheadStats,
      apiMock.connectorDeliveries,
      apiMock.agentJobPosture,
      apiMock.platformSystem,
    ])
      expect(read).not.toHaveBeenCalled();
    await waitFor(() => expect(view.container.querySelector('a[href="/audit"]')).not.toBeNull());
    expect(view.container.querySelector('a[href="/notifications"]')).toBeNull();
  });

  it("skips unavailable incident evidence while preserving independent operational reads", async () => {
    renderPage(false);

    await waitFor(() => {
      expect(apiMock.contextualRiskPriorities).toHaveBeenCalled();
      expect(apiMock.notifications).toHaveBeenCalled();
      expect(apiMock.notificationChannels).toHaveBeenCalled();
      expect(apiMock.notificationRoutingPolicies).toHaveBeenCalled();
      expect(apiMock.ownershipAttribution).toHaveBeenCalled();
      expect(apiMock.bulkheadStats).toHaveBeenCalled();
      expect(apiMock.auditEvents).toHaveBeenCalled();
      expect(apiMock.connectorDeliveries).toHaveBeenCalled();
      expect(apiMock.agentJobPosture).toHaveBeenCalled();
      expect(apiMock.platformSystem).toHaveBeenCalled();
    });
    expect(apiMock.incidentExecutions).not.toHaveBeenCalled();
    expect((await screen.findAllByText(/incident evidence.*unavailable/i)).length).toBeGreaterThan(0);
  });

  it("restores the incident evidence read when the exact runtime operation is available", async () => {
    renderPage(true);

    await waitFor(() => expect(apiMock.incidentExecutions).toHaveBeenCalledWith({ limit: 100 }));
  });

  it("counts open incidents and failed alerts on every page and failed deliveries from the server", async () => {
    apiMock.incidentExecutions.mockImplementation(async ({ cursor }: { cursor?: string }) =>
      cursor ? { items: [{ status: "running" }] } : { items: [{ status: "completed" }], next_cursor: "p2" },
    );
    // One given up and one still being tried: both are failed deliveries on Alerts and delivery.
    apiMock.notifications.mockImplementation(async ({ cursor }: { cursor?: string }) =>
      cursor
        ? { items: [{ status: "dead" }, { status: "pending", last_error: "notification_mail_refused" }, { status: "sent" }] }
        : { items: [], next_cursor: "p2" },
    );
    apiMock.connectorDeliveries.mockResolvedValue({ items: [], total: 1, failed: 1 });
    renderPage(true);

    expect(await screen.findByText("1 open incident")).toBeInTheDocument();
    expect(await screen.findByText("2 failed alert deliveries")).toBeInTheDocument();
    expect(await screen.findByText("1 connector delivery failed")).toBeInTheDocument();
  });
});
