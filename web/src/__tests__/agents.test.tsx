import { describe, it, expect, vi, beforeEach } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { axe } from "vitest-axe";
import { Agents } from "@/pages/Agents";
import { ToastProvider } from "@/components/ToastProvider";
import { IntlProvider } from "@/i18n/I18nProvider";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    agents: vi.fn(),
    previewEnrollmentPlan: vi.fn(),
    createEnrollmentToken: vi.fn(),
    agentUpgradeCampaign: vi.fn(),
    agentJobPosture: vi.fn(),
    revokeAgentCert: vi.fn(),
    grantAgentRoles: vi.fn(),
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

function renderAgents(path = "/agents") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <ToastProvider>
        <Agents />
      </ToastProvider>
    </MemoryRouter>,
  );
}

describe("agent fleet surface", () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    vi.restoreAllMocks();
    apiMock.previewEnrollmentPlan.mockReset().mockResolvedValue({
      ready: true,
      side_effects: false,
      allowed_identity: "edge-01",
      roles: ["host"],
      required_permissions: ["agents:write"],
      enroll_path: "/enroll/bootstrap",
      agent_server: "localhost:19443",
      agent_server_name: "localhost",
      renewal_ready: true,
      renewal_path: "/enroll/renewal",
      renewal_authentication: "Current verified agent certificate over mTLS",
      data_handling: "The preview contains configuration only. No one-time token exists yet.",
      blocked_reasons: [],
    });
    apiMock.createEnrollmentToken.mockReset().mockResolvedValue({
      token: "BOOT-TOKEN-XYZ",
      enroll_path: "/enroll/bootstrap",
      agent_server: "localhost:19443",
      agent_server_name: "localhost",
      roles: ["host"],
    });
    apiMock.agentUpgradeCampaign.mockReset().mockResolvedValue({
      active: false,
      rings: {},
      versions: { "0.4.0": 1, "0.3.8": 1 },
      guidance: "No rollout is active.",
    });
    apiMock.agentJobPosture.mockReset().mockResolvedValue({
      served: true,
      claimable_kinds: ["endpoint.renew"],
      generated_at: "2026-08-21T10:00:00Z",
      queues: [{ kind: "endpoint.renew", enabled: true, pending: 2, claimed: 1 }],
      redemptions: { total: 3, live: 1 },
      receipts: { verified: 8, rejected: 0 },
    });
    apiMock.revokeAgentCert.mockReset().mockResolvedValue({
      agent_id: "ag-1",
      agent: "edge-01",
      serial: "a17e",
      reason: "keyCompromise",
      revoked_at: "2026-10-14T10:00:00Z",
    });
    apiMock.agents.mockReset().mockResolvedValue([
      {
        id: "ag-1",
        name: "edge-01",
        status: "active",
        version: "0.4.0",
        last_seen_at: "2999-01-01T00:00:00Z",
        presence: {
          state: "online",
          online: true,
          evaluated_at: "2026-08-26T06:30:00Z",
          fresh_until: "2999-01-01T00:01:00Z",
          detail: "A heartbeat arrived within two expected heartbeat intervals, so this agent is online.",
        },
        roles: ["host"],
        role_source: "certificate",
        workload_api: {
          state: "serving",
          detail: "Serving the local Workload API socket.",
          svids_issued: 4,
          reported_at: "2999-01-01T00:00:00Z",
        },
        enrollment_proxy: {
          state: "serving",
          detail: "Forwarding enrollment requests to healthy upstreams.",
          healthy_upstreams: 2,
          unhealthy_upstreams: 0,
          unknown_upstreams: 0,
          upstream_failures: 0,
          forwarded_requests: 12,
          refused_requests: 0,
          reported_at: "2999-01-01T00:00:00Z",
        },
        inventory_report_path: "agent.mtls.ReportInventory",
        discovery_capabilities: [
          {
            source_kind: "filesystem",
            label: "Filesystem certificates",
            reported_over: "agent.mtls.ReportInventory",
            metadata_only: true,
            private_key_bytes: false,
          },
          { source_kind: "trust-store", label: "Trust stores", reported_over: "agent.mtls.ReportInventory", metadata_only: true, private_key_bytes: false },
          {
            source_kind: "private-key",
            label: "Private-key material",
            reported_over: "agent.mtls.ReportInventory",
            metadata_only: true,
            private_key_bytes: false,
          },
        ],
      },
      {
        id: "ag-2",
        name: "branch-02",
        status: "degraded",
        version: "0.3.8",
        last_seen_at: "2000-01-01T00:00:00Z",
        presence: {
          state: "stale",
          online: false,
          evaluated_at: "2026-08-26T06:30:00Z",
          fresh_until: "2000-01-01T00:01:00Z",
          detail: "This agent has a stale heartbeat: the last report is older than two expected heartbeat intervals, so it is offline until it reports again.",
        },
      },
      {
        id: "ag-3",
        name: "lab-03",
        status: "offline",
        presence: {
          state: "unreported",
          online: false,
          evaluated_at: "2026-08-26T06:30:00Z",
          detail: "No heartbeat has been recorded, so trstctl cannot call this agent online.",
        },
      },
    ]);
  });

  it("opens with one fleet answer, one Add agent action, and closed expert disclosures", async () => {
    apiMock.agents.mockResolvedValueOnce([]);
    renderAgents();

    expect(await screen.findByRole("heading", { name: "Agents" })).toBeInTheDocument();
    expect(screen.getByText("Which in-network workers are online, trusted, and current.")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "No agents are enrolled" })).toBeInTheDocument();
    expect(screen.getByText(/add one before trstctl can deploy or rotate credentials inside your network/i)).toBeInTheDocument();
    expect(screen.getAllByRole("button").map((button) => button.textContent?.trim())).toEqual(["Add agent"]);
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
    expect(screen.queryByText("Host")).not.toBeInTheDocument();
    expect(screen.getByText("Fleet status and safe actions").closest("details")).not.toHaveAttribute("open");
    expect(screen.getByText("Enrollment and trust evidence").closest("details")).not.toHaveAttribute("open");
    expect(screen.getByText("Versions, queues, and diagnostics").closest("details")).not.toHaveAttribute("open");

    fireEvent.click(screen.getByRole("button", { name: "Add agent" }));
    expect(screen.getByRole("dialog", { name: "Add agent" })).toBeInTheDocument();
    expect(screen.getByLabelText(/agent identity/i)).toBeInTheDocument();
    expect(screen.getByText("Host")).toBeInTheDocument();
  });

  it("answers online, certificate trust, and current evidence from served fleet fields", async () => {
    renderAgents();

    expect(await screen.findByRole("heading", { name: "1 of 3 active agents is online with a fresh heartbeat" })).toBeInTheDocument();
    expect(screen.getByText("1 of 3 active agents reports certificate-bound role evidence.")).toBeInTheDocument();
    expect(screen.getByText("1 of 3 active agents reports both a fresh heartbeat and version.")).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();

    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    expect(await screen.findByRole("table", { name: "Registered in-network agents" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Refresh fleet" })).toBeInTheDocument();
  });

  it("revokes everything a lost host had, or one exact certificate", async () => {
    renderAgents();
    await screen.findByRole("heading", { name: /1 of 3 active agents/i });
    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    await screen.findByRole("table", { name: "Registered in-network agents" });
    const open = () => {
      fireEvent.click(screen.getAllByRole("button", { name: "Revoke certificate" })[0]);
      const dialog = screen.getByRole("alertdialog", { name: "Revoke certificate for edge-01" });
      const submit = within(dialog).getByRole("button", { name: "Revoke certificate" });
      expect(submit).toBeDisabled();
      fireEvent.click(within(dialog).getByRole("checkbox", { name: /i understand this revocation cannot be undone/i }));
      return { dialog, submit };
    };

    const all = open();
    expect(all.dialog).toHaveTextContent(/next agent request/i);
    expect(all.dialog).not.toHaveTextContent(/once crl and ocsp propagate/i);
    expect(within(all.dialog).queryByLabelText(/serial/i)).not.toBeInTheDocument();
    fireEvent.click(all.submit);
    await waitFor(() => expect(apiMock.revokeAgentCert).toHaveBeenCalledWith("ag-1", { reason: "keyCompromise", all: true }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());

    const one = open();
    fireEvent.change(within(one.dialog).getByRole("combobox", { name: "What to revoke" }), { target: { value: "one" } });
    expect(one.submit).toBeDisabled();
    expect(one.dialog).toHaveTextContent("openssl x509 -in agent.crt");
    fireEvent.change(within(one.dialog).getByLabelText(/serial/i), { target: { value: "a17e" } });
    expect(one.submit).toBeEnabled();
    fireEvent.click(one.submit);
    await waitFor(() => expect(apiMock.revokeAgentCert).toHaveBeenLastCalledWith("ag-1", { reason: "keyCompromise", serial: "a17e", fingerprint: undefined }));
  });

  it("records a role change and shows it as what the next renewal signs, not as the agent's roles", async () => {
    apiMock.grantAgentRoles.mockReset().mockImplementation(async (id: string, input: { roles: string[] }) => ({
      ...(await apiMock.agents())[0],
      id,
      role_grant: {
        roles: input.roles,
        state: "pending",
        granted_at: "2026-10-27T10:00:00Z",
        event_id: "ev-191",
        detail: "The agent's next certificate renewal signs these roles.",
      },
    }));
    renderAgents();
    await screen.findByRole("heading", { name: /1 of 3 active agents/i });
    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    await screen.findByRole("table", { name: "Registered in-network agents" });
    fireEvent.click(screen.getAllByRole("button", { name: "Change roles" })[0]);
    const dialog = screen.getByRole("dialog", { name: "Change roles for edge-01" });
    expect(dialog).toHaveTextContent(/next certificate renewal signs them/i);
    expect(dialog).toHaveTextContent(/agents:relay\.grant/);
    // A role's name begins with its label; its help follows (the gateway's
    // mentions a host), so each query is anchored to the label.
    const network = within(dialog).getByRole("checkbox", { name: /^network/i });
    expect(within(dialog).getByRole("checkbox", { name: /^host/i })).toBeChecked();
    expect(network).not.toBeChecked();
    fireEvent.click(network);
    fireEvent.change(within(dialog).getByLabelText(/reason/i), { target: { value: "front the plant 7 appliances" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Record role change" }));
    await waitFor(() => expect(apiMock.grantAgentRoles).toHaveBeenCalledWith("ag-1", { roles: ["host", "network"], reason: "front the plant 7 appliances" }));
    expect(await screen.findByText(/role change recorded for edge-01/i)).toHaveTextContent(/next certificate renewal signs these roles/i);
    const row = screen.getByRole("row", { name: /edge-01/ });
    expect(row).toHaveTextContent(/next renewal: host, network/i);
  });

  it("offers the session-observer role, says what it reads and who may grant it, and records it", async () => {
    apiMock.grantAgentRoles.mockReset().mockImplementation(async (id: string, input: { roles: string[] }) => ({
      ...(await apiMock.agents())[0],
      id,
      role_grant: {
        roles: input.roles,
        state: "pending",
        granted_at: "2026-11-08T04:00:00Z",
        event_id: "ev-x5",
        detail: "The agent's next certificate renewal signs these roles.",
      },
    }));
    renderAgents();
    await screen.findByRole("heading", { name: /1 of 3 active agents/i });
    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    await screen.findByRole("table", { name: "Registered in-network agents" });
    fireEvent.click(screen.getAllByRole("button", { name: "Change roles" })[0]);
    const dialog = screen.getByRole("dialog", { name: "Change roles for edge-01" });
    const sessionObserver = within(dialog).getByRole("checkbox", { name: /^session observer/i });
    expect(sessionObserver).not.toBeChecked();
    expect(dialog).toHaveTextContent(/never reads application data/i);
    expect(dialog).toHaveTextContent(/TLS 1\.3 encrypts on the wire/i);
    fireEvent.click(sessionObserver);
    fireEvent.change(within(dialog).getByLabelText(/reason/i), { target: { value: "see which TLS this host's services use" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Record role change" }));
    await waitFor(() =>
      expect(apiMock.grantAgentRoles).toHaveBeenCalledWith("ag-1", { roles: ["host", "session-observer"], reason: "see which TLS this host's services use" }),
    );
    expect(await screen.findByText(/role change recorded for edge-01/i)).toBeInTheDocument();
    const row = screen.getByRole("row", { name: /edge-01/ });
    expect(row).toHaveTextContent(/next renewal: host, session observer/i);
  });

  it("counts, finds and orders the agents of a fleet that is longer than one screen", async () => {
    const [edge] = await apiMock.agents();
    const fleet = Array.from({ length: 110 }, (_, n) => ({
      ...edge,
      id: `fleet-${n}`,
      name: `host-${n}`,
      version: n === 7 ? "0.3.1" : "0.4.0",
      ...(n === 109 ? { role_source: "legacy_default" } : {}),
    }));
    apiMock.agents.mockResolvedValue(fleet);
    renderAgents();
    expect(await screen.findByText("110 of 110 active agents are online with a fresh heartbeat")).toBeInTheDocument();

    await userEvent.click(screen.getByText("Fleet status and safe actions"));
    expect(await screen.findByText("110 of 110 agents")).toBeInTheDocument();
    fireEvent.change(screen.getByRole("searchbox", { name: "Search agents" }), { target: { value: "0.3.1" } });
    expect(screen.getByText("1 of 110 agents")).toBeInTheDocument();
    expect(within(screen.getByRole("table", { name: "Registered in-network agents" })).getByText("host-7")).toBeInTheDocument();
    fireEvent.change(screen.getByRole("searchbox", { name: "Search agents" }), { target: { value: "no such host" } });
    expect(screen.getByText("No agent matches")).toBeInTheDocument();

    await userEvent.click(screen.getByText("Enrollment and trust evidence"));
    expect(await screen.findByText("The first 100 of 110 agents, those without evidence before the others.")).toBeInTheDocument();
    expect(screen.getByText("host-109")).toBeInTheDocument();
  }, 20_000);

  it("opens the agent a link names, as the graph's host agent node does (G1-L3)", async () => {
    renderAgents("/agents?agent=ag-2");
    expect(await screen.findByRole("heading", { level: 2, name: "branch-02" })).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Registered in-network agents" })).toBeInTheDocument();
  });

  it("names an agent whose clock is past the skew threshold in the table and its details", async () => {
    const [first] = await apiMock.agents();
    apiMock.agents.mockResolvedValueOnce([
      {
        ...first,
        clock_skew: {
          state: "warning",
          skew_seconds: 432,
          threshold_seconds: 120,
          observed_at: "2999-01-01T00:00:00Z",
          detail: "This agent's clock is 7m12s ahead of the control plane's, past the 2m0s warning threshold.",
        },
      },
    ]);
    renderAgents();
    fireEvent.click(await screen.findByText("Fleet status and safe actions"));
    const row = await screen.findByRole("row", { name: /edge-01/ });
    expect(row).toHaveTextContent("Clock 7m 12s ahead of the control plane");
    fireEvent.click(within(row).getByRole("button", { name: "View details" }));
    expect(await screen.findByText(/past the 2m0s warning threshold/)).toBeInTheDocument();
  });

  it("shows a host agent's served job capabilities and distinguishes them from completed work", async () => {
    apiMock.agents.mockResolvedValueOnce([
      {
        id: "host-agent-1",
        name: "apache-host",
        status: "active",
        roles: ["host"],
        role_source: "certificate",
        presence: { state: "online", online: true, evaluated_at: "2026-10-06T07:00:00Z", detail: "Fresh heartbeat." },
        relay_capabilities: [
          { kind: "endpoint.contain", connectors: [], enable_flags: ["--relay-claim", "--host-exec-profile"] },
          { kind: "connector.deploy", connectors: ["apache"], enable_flags: ["--relay-claim", "--host-exec-profile"] },
        ],
      },
    ]);
    renderAgents();

    await screen.findByRole("heading", { name: /1 of 1 active agents/i });
    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    const detail = await screen.findByRole("heading", { name: "apache-host" });
    expect(detail.closest("section")?.textContent).toContain("Agent job capabilities");
    expect(screen.getByText("endpoint.contain")).toBeInTheDocument();
    expect(screen.getByText("apache")).toBeInTheDocument();
    expect(screen.getByText(/Queue status and completed receipts are separate evidence/i)).toBeInTheDocument();
    expect(screen.queryByText("discovery.run")).not.toBeInTheDocument();
  });

  it("shows the executor census the enrolled binary reported beside the server census", async () => {
    apiMock.agents.mockResolvedValueOnce([
      {
        id: "relay-agent-1",
        name: "segment-relay",
        status: "active",
        version: "relay-0.9.1",
        roles: ["network"],
        role_source: "certificate",
        presence: { state: "online", online: true, evaluated_at: "2026-10-06T07:00:00Z", detail: "Fresh heartbeat." },
        relay_capabilities: [{ kind: "connector.deploy", connectors: ["f5", "kemp"], enable_flags: ["--relay-claim"] }],
        capability_source: "reported",
        capabilities_reported_at: "2026-10-06T06:59:00Z",
        reported_executor_version: "relay-0.9.1",
        reported_capabilities: [
          { kind: "connector.deploy", connectors: ["f5", "kemp", "future-appliance"], missing_flags: ["--relay-claim"], enabled: false },
          { kind: "revocation.probe", connectors: [], missing_flags: [], enabled: true },
        ],
      },
    ]);
    renderAgents();

    await screen.findByRole("heading", { name: /1 of 1 active agents/i });
    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    await screen.findByRole("heading", { name: "segment-relay" });
    expect(screen.getByText("Executors reported by the enrolled binary")).toBeInTheDocument();
    expect(screen.getByText(/Reported by agent build relay-0\.9\.1/)).toBeInTheDocument();
    expect(screen.getByText("future-appliance", { exact: false })).toBeInTheDocument();
    expect(screen.getByText("not enabled on this process")).toBeInTheDocument();
    expect(screen.getByText("enabled on this process")).toBeInTheDocument();
    // The flag appears once as a missing flag in the reported list and once
    // as a required flag in the server census below it.
    expect(screen.getAllByText("--relay-claim", { exact: false, selector: ".font-mono" }).length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("Agent job capabilities")).toBeInTheDocument();
  });

  // A190-L1: the relay's own account of what its job connections may reach.
  it("says what a relay's job connections may reach from its reported egress allowlist", async () => {
    apiMock.agents.mockResolvedValueOnce([
      {
        id: "relay-agent-2",
        name: "dmz-relay",
        status: "active",
        version: "relay-1.0.0",
        roles: ["network"],
        role_source: "certificate",
        presence: { state: "online", online: true, evaluated_at: "2026-11-11T07:00:00Z", detail: "Fresh heartbeat." },
        relay_capabilities: [{ kind: "connector.deploy", connectors: ["f5"], enable_flags: ["--relay-claim"] }],
        capability_source: "reported",
        capabilities_reported_at: "2026-11-11T06:59:00Z",
        reported_executor_version: "relay-1.0.0",
        reported_capabilities: [{ kind: "connector.deploy", connectors: ["f5"], missing_flags: [], enabled: true }],
        reported_relay_egress: { restricted: true, allow: ["10.20.0.0/16", "192.0.2.7", "198.51.100.9:8443"], truncated: true },
      },
    ]);
    renderAgents();

    await screen.findByRole("heading", { name: /1 of 1 active agents/i });
    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    await screen.findByRole("heading", { name: "dmz-relay" });
    expect(screen.getByText(/Relay job connections may reach only: 10\.20\.0\.0\/16, 192\.0\.2\.7, 198\.51\.100\.9:8443\./)).toBeInTheDocument();
    expect(screen.getByText(/This list is cut short/)).toBeInTheDocument();
    expect(screen.queryByText(/No relay egress allowlist/)).not.toBeInTheDocument();
  });

  it("warns when a relay reports no egress allowlist", async () => {
    apiMock.agents.mockResolvedValueOnce([
      {
        id: "relay-agent-3",
        name: "open-relay",
        status: "active",
        version: "relay-1.0.0",
        roles: ["network"],
        role_source: "certificate",
        presence: { state: "online", online: true, evaluated_at: "2026-11-11T07:00:00Z", detail: "Fresh heartbeat." },
        relay_capabilities: [{ kind: "connector.deploy", connectors: ["f5"], enable_flags: ["--relay-claim"] }],
        capability_source: "reported",
        capabilities_reported_at: "2026-11-11T06:59:00Z",
        reported_executor_version: "relay-1.0.0",
        reported_capabilities: [{ kind: "connector.deploy", connectors: ["f5"], missing_flags: [], enabled: true }],
        reported_relay_egress: { restricted: false, allow: [] },
      },
    ]);
    renderAgents();

    await screen.findByRole("heading", { name: /1 of 1 active agents/i });
    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    await screen.findByRole("heading", { name: "open-relay" });
    const warning = screen.getByText(/No relay egress allowlist/);
    expect(warning).toHaveTextContent("Set --relay-egress-allow to restrict them.");
    expect(warning).toHaveClass("text-status-warning");
    expect(screen.queryByText(/Relay job connections may reach only/)).not.toBeInTheDocument();
  });

  it("says why an agent claims no work: paused claims or an unloadable host profile", async () => {
    apiMock.agents.mockResolvedValueOnce([
      {
        id: "host-agent-9",
        name: "rebuilt-host",
        status: "active",
        version: "host-0.9.2",
        roles: ["host"],
        role_source: "certificate",
        presence: { state: "online", online: true, evaluated_at: "2026-10-25T00:00:00Z", detail: "Fresh heartbeat." },
        relay_capabilities: [{ kind: "connector.deploy", connectors: ["nginx"], enable_flags: ["--relay-claim"] }],
        capability_source: "reported",
        capabilities_reported_at: "2026-10-25T00:00:00Z",
        reported_executor_version: "host-0.9.2",
        reported_capabilities: [{ kind: "connector.deploy", connectors: ["nginx"], missing_flags: [], enabled: true }],
        reported_pending_report_error:
          "reportstate: pending report cannot be opened under this registration and sealing key: cipher: message authentication failed. Restore those settings to send it, or stop the agent and run it once with --set-aside-pending-report to move it aside unsent; job claims stay paused until then",
        reported_host_profile_error: "relay: invalid tls_probe_openssl: pin the resolved path",
      },
    ]);
    renderAgents();

    await screen.findByRole("heading", { name: /1 of 1 active agents/i });
    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    await screen.findByRole("heading", { name: "rebuilt-host" });
    expect(screen.getByText(/Job claims paused:/)).toBeInTheDocument();
    expect(screen.getByText(/--set-aside-pending-report/)).toBeInTheDocument();
    expect(screen.getByText(/Host execution profile not loaded, so this agent installs nothing:/)).toBeInTheDocument();
  });

  it("says when an agent has not reported its own executors", async () => {
    apiMock.agents.mockResolvedValueOnce([
      {
        id: "old-agent-1",
        name: "old-host",
        status: "active",
        roles: ["host"],
        role_source: "certificate",
        presence: { state: "online", online: true, evaluated_at: "2026-10-06T07:00:00Z", detail: "Fresh heartbeat." },
        relay_capabilities: [{ kind: "connector.deploy", connectors: ["nginx"], enable_flags: ["--relay-claim", "--host-exec-profile"] }],
        capability_source: "server_census",
      },
    ]);
    renderAgents();

    await screen.findByRole("heading", { name: /1 of 1 active agents/i });
    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    await screen.findByRole("heading", { name: "old-host" });
    expect(screen.getByText(/has not reported its own executors/)).toBeInTheDocument();
  });

  it("attributes each live claim to its agent and shows the per-agent quota", async () => {
    apiMock.agents.mockResolvedValueOnce([
      {
        id: "relay-agent-2",
        name: "busy-relay",
        status: "active",
        roles: ["network"],
        role_source: "certificate",
        presence: { state: "online", online: true, evaluated_at: "2026-10-06T07:00:00Z", detail: "Fresh heartbeat." },
        relay_capabilities: [{ kind: "revocation.probe", connectors: [], enable_flags: ["--relay-claim"] }],
        capability_source: "server_census",
        live_claims: [
          { job_id: 41, kind: "revocation.probe", attempt: 1, lease_expires_at: "2026-10-06T07:02:00Z" },
          { job_id: 42, kind: "connector.deploy", attempt: 2, lease_expires_at: "2026-10-06T07:03:00Z" },
        ],
        claim_quota: 2,
        claim_quota_reached: true,
      },
    ]);
    renderAgents();

    await screen.findByRole("heading", { name: /1 of 1 active agents/i });
    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    await screen.findByRole("heading", { name: "busy-relay" });
    expect(screen.getByText("Live claims")).toBeInTheDocument();
    expect(screen.getByText(/job 41, attempt 1, lease until/)).toBeInTheDocument();
    expect(screen.getByText(/job 42, attempt 2, lease until/)).toBeInTheDocument();
    expect(screen.getByText(/Holding 2 of 2 allowed at once/)).toBeInTheDocument();
    expect(screen.getByText(/At quota: new claims are withheld/)).toBeInTheDocument();
  });

  it("says when no per-agent quota is configured and nothing is leased", async () => {
    apiMock.agents.mockResolvedValueOnce([
      {
        id: "relay-agent-3",
        name: "idle-relay",
        status: "active",
        roles: ["network"],
        role_source: "certificate",
        presence: { state: "online", online: true, evaluated_at: "2026-10-06T07:00:00Z", detail: "Fresh heartbeat." },
        relay_capabilities: [],
        capability_source: "server_census",
        live_claims: [],
        claim_quota: 0,
        claim_quota_reached: false,
      },
    ]);
    renderAgents();

    await screen.findByRole("heading", { name: /1 of 1 active agents/i });
    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    await screen.findByRole("heading", { name: "idle-relay" });
    expect(screen.getByText("No job is leased to this agent right now.")).toBeInTheDocument();
    expect(screen.getByText(/No per-agent quota is configured/)).toBeInTheDocument();
  });

  it("renders heartbeat, service, and queue evidence in the selected console time zone", async () => {
    apiMock.agents.mockResolvedValueOnce([
      {
        id: "ag-time-zone",
        name: "edge-time-zone",
        status: "active",
        version: "0.4.0",
        last_seen_at: "2026-10-01T09:34:31Z",
        presence: { state: "online", online: true, evaluated_at: "2026-10-01T09:34:35Z", detail: "Fresh heartbeat." },
        workload_api: { state: "serving", detail: "Serving", svids_issued: 1, reported_at: "2026-10-01T09:34:31Z" },
        enrollment_proxy: { state: "serving", detail: "Serving", reported_at: "2026-10-01T09:34:31Z" },
      },
    ]);
    apiMock.agentJobPosture.mockResolvedValueOnce({
      served: true,
      claimable_kinds: [],
      generated_at: "2026-10-01T09:34:31Z",
      queues: [],
      redemptions: { total: 0, live: 0 },
      receipts: { verified: 0, rejected: 0 },
    });
    render(
      <IntlProvider initialTimeZone="America/New_York">
        <MemoryRouter>
          <ToastProvider>
            <Agents />
          </ToastProvider>
        </MemoryRouter>
      </IntlProvider>,
    );

    await screen.findByRole("heading", { name: /1 of 1 active agents/i });
    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    await screen.findByRole("table", { name: "Registered in-network agents" });
    expect(screen.getAllByText(/^Oct 1, 2026, 5:34 AM \S+$/)).toHaveLength(2);
    expect(screen.getAllByText(/^Reported Oct 1, 2026, 5:34 AM \S+$/)).toHaveLength(2);
    expect(screen.queryByText(/^Oct 1, 2026, 9:34 AM \S+$/)).not.toBeInTheDocument();

    fireEvent.click(screen.getByText("Versions, queues, and diagnostics"));
    expect(await screen.findByText(/^Measured Oct 1, 2026, 5:34 AM \S+$/)).toBeInTheDocument();
  });

  it("derives online presence from the served active lifecycle and a fresh heartbeat", async () => {
    apiMock.agents.mockResolvedValueOnce([
      {
        id: "ag-active-fresh",
        name: "network-relay-01",
        status: "active",
        version: "dev",
        last_seen_at: "2999-01-01T00:00:00Z",
        presence: {
          state: "online",
          online: true,
          evaluated_at: "2026-08-26T06:30:00Z",
          fresh_until: "2999-01-01T00:01:00Z",
          detail: "A heartbeat arrived within two expected heartbeat intervals, so this agent is online.",
        },
        roles: ["network"],
        role_source: "certificate",
      },
    ]);

    renderAgents();

    expect(await screen.findByRole("heading", { name: "1 of 1 active agents is online with a fresh heartbeat" })).toBeInTheDocument();
    expect(screen.getByText("1 of 1 active agents reports both a fresh heartbeat and version.")).toBeInTheDocument();
  });

  it("fails missing server presence evidence closed instead of rebuilding it in the browser", async () => {
    apiMock.agents.mockResolvedValueOnce([
      {
        id: "ag-missing-presence",
        name: "legacy-looking-agent",
        status: "active",
        version: "dev",
        last_seen_at: "2999-01-01T00:00:00Z",
        roles: ["network"],
        role_source: "certificate",
      },
    ]);

    renderAgents();

    expect(await screen.findByRole("heading", { name: "0 of 1 active agents are online with a fresh heartbeat" })).toBeInTheDocument();
    expect(screen.getByText("0 of 1 active agents reports both a fresh heartbeat and version.")).toBeInTheDocument();
  });

  it("loads version and queue evidence only when its disclosure opens", async () => {
    renderAgents();
    await screen.findByText("Fleet status and safe actions");

    expect(apiMock.agentUpgradeCampaign).not.toHaveBeenCalled();
    expect(apiMock.agentJobPosture).not.toHaveBeenCalled();

    fireEvent.click(screen.getByText("Versions, queues, and diagnostics"));

    await waitFor(() => expect(apiMock.agentUpgradeCampaign).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(apiMock.agentJobPosture).toHaveBeenCalledTimes(1));
    expect((await screen.findAllByText("endpoint.renew")).length).toBeGreaterThan(0);
    expect(screen.getByText(/2 pending/i)).toBeInTheDocument();
    expect(screen.getAllByText(/No rollout is active/i).length).toBeGreaterThan(0);
  });

  it("refreshes queue and receipt evidence without reloading the fleet page", async () => {
    renderAgents();
    await screen.findByText("Fleet status and safe actions");
    fireEvent.click(screen.getByText("Versions, queues, and diagnostics"));
    expect(await screen.findByText(/Receipts: 8 verified/i)).toBeInTheDocument();
    expect(apiMock.agentJobPosture).toHaveBeenCalledTimes(1);

    apiMock.agentJobPosture.mockResolvedValueOnce({
      served: true,
      claimable_kinds: ["endpoint.renew"],
      generated_at: "2026-08-21T10:05:00Z",
      queues: [{ kind: "endpoint.renew", enabled: true, pending: 0, claimed: 0 }],
      redemptions: { total: 3, live: 1 },
      receipts: { verified: 9, rejected: 0 },
    });
    fireEvent.click(screen.getByRole("button", { name: "Refresh diagnostics" }));

    expect(await screen.findByText(/Receipts: 9 verified/i)).toBeInTheDocument();
    expect(screen.getByText(/0 pending/i)).toBeInTheDocument();
    expect(apiMock.agentJobPosture).toHaveBeenCalledTimes(2);
    expect(apiMock.agentUpgradeCampaign).toHaveBeenCalledTimes(2);
  });

  it("keeps the calm default and Add agent dialog free of automated accessibility violations", async () => {
    apiMock.agents.mockResolvedValueOnce([]);
    const view = renderAgents();
    await screen.findByRole("heading", { name: "No agents are enrolled" });

    expect(await axe(view.container)).toHaveNoViolations();

    fireEvent.click(screen.getByRole("button", { name: "Add agent" }));
    await screen.findByRole("dialog", { name: "Add agent" });
    expect(await axe(document.body)).toHaveNoViolations();
  });

  it("keeps all three expert evidence disclosures free of automated accessibility violations", async () => {
    const view = renderAgents();
    await screen.findByRole("heading", { name: /1 of 3 active agents/i });

    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    fireEvent.click(screen.getByText("Enrollment and trust evidence"));
    fireEvent.click(screen.getByText("Versions, queues, and diagnostics"));
    await screen.findByRole("heading", { name: "Agent work queues" });

    expect(await axe(view.container)).toHaveNoViolations();
  });

  it("renders agents with status chips and stale-heartbeat warnings", async () => {
    renderAgents();

    expect(await screen.findByRole("heading", { name: "Agents" })).toBeInTheDocument();
    expect(apiMock.agents).toHaveBeenCalledTimes(1);
    await screen.findByRole("heading", { name: /1 of 3 active agents/i });
    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    expect((await screen.findAllByText("edge-01")).length).toBeGreaterThan(0);
    expect(await screen.findByText("branch-02")).toBeInTheDocument();
    expect(await screen.findByText("lab-03")).toBeInTheDocument();
    expect(screen.getAllByText("active").length).toBeGreaterThan(0);
    expect(screen.getByText("degraded")).toBeInTheDocument();
    expect(screen.getByText("offline")).toBeInTheDocument();
    expect(screen.getByText(/stale heartbeat/i)).toBeInTheDocument();
  });

  it("keeps an active enrollment visibly offline in both views until a fresh fleet read", async () => {
    const [fresh, stale] = await apiMock.agents();
    const enrolled = { ...fresh, last_seen_at: stale.last_seen_at, presence: stale.presence };
    apiMock.agents.mockResolvedValueOnce([enrolled]).mockResolvedValueOnce([fresh]);
    renderAgents("/agents?agent=ag-1");

    await screen.findByRole("heading", { name: "0 of 1 active agents are online with a fresh heartbeat" });
    const row = () => screen.getByRole("row", { name: /edge-01/ });
    const panel = () => screen.getByRole("region", { name: "edge-01" });
    expect(screen.getByRole("columnheader", { name: "Connection" })).toBeVisible();
    expect(screen.getByRole("columnheader", { name: "Enrollment" })).toBeVisible();
    expect(within(row()).getByText("Offline")).toBeVisible();
    expect(within(row()).getByText("Active")).toBeVisible();
    const diagnostic = within(row()).getByText(stale.presence.detail);
    expect(diagnostic.closest("details")).not.toHaveAttribute("open");
    fireEvent.click(within(row()).getByText("Last seen"));
    expect(diagnostic).toBeVisible();
    expect(within(panel()).getByText("Enrollment").nextElementSibling).toHaveTextContent("active");
    expect(within(panel()).getByText("Connection").nextElementSibling).toHaveTextContent("Offline");
    expect(within(panel()).getByText(stale.presence.detail)).toBeVisible();
    expect(within(row()).getByRole("button", { name: "View details" })).toBeEnabled();
    expect(within(row()).getByRole("button", { name: "Offboard" })).toBeEnabled();

    fireEvent.click(screen.getByRole("button", { name: "Refresh fleet" }));
    await screen.findByRole("heading", { name: "1 of 1 active agents is online with a fresh heartbeat" });
    expect(within(row()).getByText("Online")).toBeVisible();
    expect(within(panel()).getByText("Online")).toBeVisible();
    expect(within(panel()).getByText("Enrollment").nextElementSibling).toHaveTextContent("active");
    expect(screen.queryByText(stale.presence.detail)).not.toBeInTheDocument();
  });

  it.each([
    ["unreported", false, "Unknown", "No heartbeat has been recorded."],
    ["clock_skew", false, "Offline", "The last heartbeat is ahead of the control plane."],
    ["online", false, "Unknown", "Contradictory positive report."],
    ["stale", true, "Unknown", "Contradictory stale report."],
  ] as const)("separates enrollment from %s heartbeat evidence with online=%s", async (state, online, label, detail) => {
    const [agent] = await apiMock.agents();
    apiMock.agents.mockResolvedValueOnce([{ ...agent, presence: { state, online, detail, evaluated_at: "2026-12-20T10:00:00Z" } }]);
    renderAgents("/agents?agent=ag-1");
    await screen.findByRole("heading", { name: "0 of 1 active agents are online with a fresh heartbeat" });
    const row = screen.getByRole("row", { name: /edge-01/ });
    const panel = screen.getByRole("region", { name: "edge-01" });
    expect(within(row).getByText(label)).toBeVisible();
    expect(within(panel).getByText("Connection").nextElementSibling).toHaveTextContent(label);
    expect(within(panel).getByText("Enrollment").nextElementSibling).toHaveTextContent("active");
    if (state === "unreported" || state === "clock_skew") {
      expect(within(panel).getByText(detail)).toBeVisible();
    } else {
      expect(screen.queryByText(detail)).not.toBeInTheDocument();
      expect(within(panel).getByText(/reliable heartbeat assessment/)).toBeVisible();
    }
    if (label === "Unknown") expect(within(panel).queryByText(/this agent is not online/i)).not.toBeInTheDocument();
  });

  it("does not use a last-seen timestamp to guess connectivity when the server supplied no presence", async () => {
    apiMock.agents.mockResolvedValueOnce([{ id: "ag-1", name: "edge-01", status: "active", last_seen_at: "2999-01-01T00:00:00Z" }]);
    renderAgents("/agents?agent=ag-1");
    const row = await screen.findByRole("row", { name: /edge-01/ });
    expect(within(row).getByText("Unknown")).toBeVisible();
    const panel = screen.getByRole("region", { name: "edge-01" });
    expect(within(panel).getByText(/reliable heartbeat assessment/)).toBeVisible();
    expect(screen.queryByText("Online")).not.toBeInTheDocument();
    expect(screen.queryByText("Offline")).not.toBeInTheDocument();
  });

  it.each([
    { status: "offboarded" },
    { offboarded_at: "2026-12-20T11:00:00Z" },
    { presence: { state: "offboarded", online: false, detail: "No more work.", evaluated_at: "2026-12-20T11:00:00Z" } },
  ])("keeps offboarding terminal despite older active evidence (%o)", async (terminal) => {
    const [agent] = await apiMock.agents();
    apiMock.agents.mockResolvedValueOnce([{ ...agent, ...terminal, offboard_reason: "Retired test host" }]);
    renderAgents("/agents?agent=ag-1");
    await screen.findByRole("heading", { name: "No active agents remain" });
    const row = screen.getByRole("row", { name: /edge-01/ });
    expect(within(row).getByText("Not applicable")).toBeVisible();
    expect(within(row).getByText("offboarded")).toBeVisible();
    expect(within(row).queryByRole("button", { name: "Change roles" })).not.toBeInTheDocument();
    expect(within(row).queryByRole("button", { name: "Offboard" })).not.toBeInTheDocument();
    expect(within(row).queryByRole("button", { name: "Revoke certificate" })).not.toBeInTheDocument();
    const panel = screen.getByRole("region", { name: "edge-01" });
    expect(within(panel).getByText("Connection").nextElementSibling).toHaveTextContent("Not applicable");
    expect(within(panel).getByText("Enrollment").nextElementSibling).toHaveTextContent("offboarded");
    expect(within(panel).getByText("Retired test host")).toBeVisible();
    expect(screen.queryByText("Online")).not.toBeInTheDocument();
  });

  it("shows empty-fleet guidance when no agents are enrolled", async () => {
    apiMock.agents.mockResolvedValueOnce([]);

    renderAgents();

    expect(await screen.findByRole("heading", { name: "No agents are enrolled" })).toBeInTheDocument();
    expect(screen.getByText(/add one before trstctl can deploy or rotate credentials/i)).toBeInTheDocument();
  });

  it("mints a one-time enrollment token without storing it in browser storage", async () => {
    const user = userEvent.setup();
    const storageSpy = vi.spyOn(Storage.prototype, "setItem");
    renderAgents();
    await screen.findByRole("heading", { name: /1 of 3 active agents/i });
    // As long as a real token: it is shown once, so all of it must be readable.
    const oneTimeToken = "BOOT-TOKEN-XYZ-" + "0123456789abcdef".repeat(4);
    apiMock.createEnrollmentToken.mockResolvedValue({
      token: oneTimeToken,
      enroll_path: "/enroll/bootstrap",
      agent_server: "localhost:19443",
      agent_server_name: "localhost",
      roles: ["host"],
    });
    fireEvent.click(screen.getByRole("button", { name: "Add agent" }));

    fireEvent.change(screen.getByLabelText(/agent identity/i), { target: { value: "edge-01" } });
    fireEvent.click(screen.getByRole("button", { name: /review exact enrollment plan/i }));

    await waitFor(() => expect(apiMock.previewEnrollmentPlan).toHaveBeenCalledWith({ allowed_identity: "edge-01", roles: ["host"] }));
    expect(apiMock.createEnrollmentToken).not.toHaveBeenCalled();
    expect(await screen.findByRole("region", { name: "Agent enrollment plan" })).toHaveTextContent("No one-time token exists yet");
    expect(screen.getByRole("region", { name: "Agent enrollment plan" })).toHaveTextContent("/enroll/renewal");
    expect(screen.getByRole("region", { name: "Agent enrollment plan" })).toHaveTextContent(/current verified agent certificate over mtls/i);
    expect(screen.getByText("Agent certificate renewal")).toBeVisible();
    expect(screen.getByText("Host-generated keys need endpoint.renew")).toBeVisible();
    expect(apiMock.agentJobPosture).not.toHaveBeenCalled();
    // The question comes before the token, and "yes" is its first choice.
    expect(screen.getByRole("radio", { name: /Yes, install and renew certificates here/ })).toBeChecked();
    fireEvent.click(screen.getByRole("radio", { name: /No, only list what is on this host/ }));
    fireEvent.click(screen.getByRole("button", { name: /mint one-time token/i }));

    await waitFor(() => expect(apiMock.createEnrollmentToken).toHaveBeenCalledTimes(1));
    // A2: the mint carries the capability grant the operator selected. Host is
    // the default because it is what an agent with no grant already is — the
    // form cannot offer "no capability", because no such agent exists.
    expect(apiMock.createEnrollmentToken).toHaveBeenCalledWith({ allowed_identity: "edge-01", roles: ["host"] });
    expect(await screen.findByText(oneTimeToken)).toBeInTheDocument();
    expect(screen.getByText(/shown once/i)).toBeInTheDocument();
    expect(screen.queryByText(/no one-time token exists yet/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/no token minted and no agent contacted/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/a one-time token is not minted or returned/i)).not.toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Agent enrollment plan" })).toHaveTextContent("/enroll/renewal");
    const command = screen.getByText(/trstctl-agent --enroll-url/i).textContent ?? "";
    expect(command).toContain("--enroll-url http://localhost");
    expect(command).toContain("--allow-insecure-loopback-enrollment");
    expect(command).toContain("--server localhost:19443");
    expect(command).toContain("--server-name localhost");
    expect(command).toContain("--name edge-01");
    expect(command).not.toContain("/enroll/bootstrap");
    expect(command).not.toContain("<control-plane");
    const clipboard = vi.spyOn(navigator.clipboard, "writeText").mockRejectedValueOnce(new Error("clipboard denied"));
    const copy = screen.getByRole("button", { name: "Copy command" });
    await user.click(copy);
    expect(await screen.findByText(/copy failed/i)).toBeInTheDocument();
    expect(screen.queryByText(/copied once/i)).not.toBeInTheDocument();
    await user.click(copy);
    expect(await screen.findByText(/copied once/i)).toBeInTheDocument();
    expect(await navigator.clipboard.readText()).toBe(command);
    expect(clipboard).toHaveBeenLastCalledWith(command);
    expect(command).not.toContain("BOOT-TOKEN-XYZ");
    expect(command).not.toContain("--host-exec-profile");
    expect(screen.queryByRole("checkbox", { name: "Deploy certificates on this host" })).not.toBeInTheDocument();
    expect(screen.queryByLabelText("NGINX host profile")).not.toBeInTheDocument();
    expect(apiMock.createEnrollmentToken).toHaveBeenCalledTimes(1);
    expect(storageSpy).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("gives a host that deploys certificates the command that takes deployment work", async () => {
    const user = userEvent.setup();
    apiMock.createEnrollmentToken.mockResolvedValueOnce({
      token: "BOOT-TOKEN-XYZ",
      enroll_path: "/enroll/bootstrap",
      agent_server: "localhost:19443",
      agent_server_name: "localhost",
      roles: ["host"],
    });
    renderAgents();
    await screen.findByRole("heading", { name: /1 of 3 active agents/i });
    fireEvent.click(screen.getByRole("button", { name: "Add agent" }));
    fireEvent.change(screen.getByLabelText(/agent identity/i), { target: { value: "edge-01" } });
    fireEvent.click(screen.getByRole("button", { name: /review exact enrollment plan/i }));
    await screen.findByRole("region", { name: "Agent enrollment plan" });
    fireEvent.click(screen.getByRole("button", { name: /mint one-time token/i }));
    await waitFor(() => expect(apiMock.createEnrollmentToken).toHaveBeenCalledTimes(1));
    const deployCommand = (await screen.findByLabelText("Runnable Linux agent command")).textContent ?? "";
    expect(deployCommand).toContain("--relay-claim --host-exec-profile ./trstctl-host.json");
    const profile = JSON.parse(screen.getByLabelText("NGINX host profile").textContent ?? "");
    expect(profile.allowed_roots).toEqual(["/etc/nginx/tls"]);
    await user.click(screen.getByRole("button", { name: "Copy command" }));
    expect(await navigator.clipboard.readText()).toBe(deployCommand);
  });

  it("turns a network-role token into a relay-capable command", async () => {
    apiMock.createEnrollmentToken.mockResolvedValueOnce({
      token: "BOOT-TOKEN-XYZ",
      enroll_path: "/enroll/bootstrap",
      agent_server: "localhost:61943",
      agent_server_name: "localhost",
      roles: ["network"],
    });
    renderAgents();
    await screen.findByRole("heading", { name: /1 of 3 active agents/i });
    fireEvent.click(screen.getByRole("button", { name: "Add agent" }));
    fireEvent.click(screen.getByLabelText(/network relay/i));
    apiMock.previewEnrollmentPlan.mockResolvedValueOnce({
      ready: true,
      side_effects: false,
      roles: ["host", "network"],
      required_permissions: ["agents:write", "agents:relay.grant"],
      enroll_path: "/enroll/bootstrap",
      agent_server: "localhost:61943",
      agent_server_name: "localhost",
      data_handling: "The preview contains configuration only. No one-time token exists yet.",
      blocked_reasons: [],
    });
    fireEvent.click(screen.getByRole("button", { name: /review exact enrollment plan/i }));
    await screen.findByRole("region", { name: "Agent enrollment plan" });
    fireEvent.click(screen.getByRole("button", { name: /mint one-time token/i }));

    await waitFor(() => expect(apiMock.createEnrollmentToken).toHaveBeenCalledWith({ roles: ["host", "network"] }));
    expect(screen.getByText(/trstctl-agent --enroll-url/i)).toHaveTextContent("--server localhost:61943");
    expect(screen.getByText(/trstctl-agent --enroll-url/i)).toHaveTextContent("--relay-claim");
    expect(screen.queryByRole("checkbox", { name: "Deploy certificates on this host" })).not.toBeInTheDocument();
    expect(screen.queryByText("Host-generated keys need endpoint.renew")).not.toBeInTheDocument();
  });

  it("opens an agent detail panel with served endpoint discovery coverage", async () => {
    renderAgents();
    await screen.findByRole("heading", { name: /1 of 3 active agents/i });
    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    await screen.findByText("branch-02");

    const row = screen.getByRole("row", { name: /edge-01/i });
    fireEvent.click(within(row).getByRole("button", { name: /view details/i }));

    expect(screen.getByRole("heading", { name: "edge-01" })).toBeInTheDocument();
    expect(screen.getByText("ag-1")).toBeInTheDocument();
    expect(screen.getAllByText("0.4.0").length).toBeGreaterThan(0);
    expect(screen.getByText("Endpoint discovery")).toBeInTheDocument();
    expect(screen.getByText("agent.mtls.ReportInventory")).toBeInTheDocument();
    expect(screen.getByText("filesystem")).toBeInTheDocument();
    expect(screen.getByText("trust-store")).toBeInTheDocument();
    expect(screen.getByText("private-key")).toBeInTheDocument();
    expect(screen.getAllByText(/metadata-only/i).length).toBeGreaterThan(0);
    expect(screen.queryByText("Agent telemetry is limited for now")).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Workload and enrollment services" })).toBeInTheDocument();
    expect(screen.getByText("Serving the local Workload API socket.")).toBeInTheDocument();
    expect(screen.getByText("Forwarding enrollment requests to healthy upstreams.")).toBeInTheDocument();
    expect(screen.getByText(/2 healthy, 0 unhealthy, 0 unknown/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /view discovery runs/i })).toHaveAttribute("href", "/discovery?tab=runs");
    expect(screen.getByRole("link", { name: /view discovery findings/i })).toHaveAttribute("href", "/discovery");
  });

  it("brings an offline agent back under its own name and roles", async () => {
    apiMock.agents.mockResolvedValue([
      { id: "ag-1", name: "edge-01", status: "active", presence: { state: "online", online: true, detail: "" }, roles: ["host"], role_source: "certificate" },
      {
        id: "ag-2",
        name: "branch-02",
        status: "active",
        presence: { state: "stale", online: false, detail: "" },
        roles: ["host", "network"],
        role_source: "certificate",
      },
    ]);
    renderAgents();
    await screen.findByRole("heading", { name: /1 of 2 active agents/i });
    fireEvent.click(screen.getByText("Fleet status and safe actions"));
    const fleet = await screen.findByRole("table", { name: "Registered in-network agents" });
    const row = (name: string) => within(within(fleet).getByText(name).closest("tr") as HTMLElement);
    expect(row("edge-01").queryByRole("button", { name: "Enroll again" })).toBeNull();

    fireEvent.click(row("branch-02").getByRole("button", { name: "Enroll again" }));
    const dialog = await screen.findByRole("dialog", { name: "Enroll branch-02 again" });
    const identity = within(dialog).getByLabelText(/agent identity/i);
    expect(identity).toHaveValue("branch-02");
    expect(identity).toBeDisabled();
    expect(dialog).toHaveTextContent(/after the old certificate has ended or was revoked/i);
    fireEvent.click(within(dialog).getByRole("button", { name: /review exact enrollment plan/i }));
    await waitFor(() => expect(apiMock.previewEnrollmentPlan).toHaveBeenCalledWith({ allowed_identity: "branch-02", roles: ["host", "network"] }));

    // The next agent added starts from an empty form.
    fireEvent.click(within(dialog).getByRole("button", { name: /^cancel$/i }));
    fireEvent.click(screen.getByRole("button", { name: "Add agent" }));
    const fresh = await screen.findByRole("dialog", { name: "Add agent" });
    expect(within(fresh).getByLabelText(/agent identity/i)).toHaveValue("");
    expect(within(fresh).getByLabelText(/agent identity/i)).toBeEnabled();
  });

  it("fails closed when the exact enrollment plan is unavailable or blocked", async () => {
    apiMock.previewEnrollmentPlan.mockRejectedValueOnce(new Error("enrollment planner unavailable"));
    renderAgents();
    await screen.findByRole("heading", { name: /1 of 3 active agents/i });
    fireEvent.click(screen.getByRole("button", { name: "Add agent" }));
    fireEvent.change(screen.getByLabelText(/agent identity/i), { target: { value: "edge-blocked" } });
    fireEvent.click(screen.getByRole("button", { name: /review exact enrollment plan/i }));

    expect(await screen.findByText("enrollment planner unavailable")).toBeInTheDocument();
    expect(apiMock.createEnrollmentToken).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: /mint one-time token/i })).not.toBeInTheDocument();
  });

  it("offers local channel recovery on a blank host without issuing an enrollment token", async () => {
    apiMock.previewEnrollmentPlan.mockResolvedValueOnce({
      ready: false,
      side_effects: false,
      allowed_identity: "edge-local",
      roles: ["host"],
      required_permissions: ["agents:write"],
      enroll_path: "/enroll/bootstrap",
      agent_server: "",
      agent_server_name: "",
      renewal_ready: false,
      renewal_path: "/enroll/renewal",
      renewal_authentication: "Current verified agent certificate over mTLS",
      data_handling: "No one-time token exists yet.",
      blocked_reasons: ["Advertised address, verified name and renewal listener missing."],
    });
    renderAgents();
    await screen.findByRole("heading", { name: /1 of 3 active agents/i });
    fireEvent.click(screen.getByRole("button", { name: "Add agent" }));
    fireEvent.change(screen.getByLabelText(/agent identity/i), { target: { value: "edge-local" } });
    fireEvent.click(screen.getByRole("button", { name: /review exact enrollment plan/i }));
    const plan = await screen.findByRole("region", { name: "Agent enrollment plan" });
    const setup = within(plan).getByRole("button", { name: "Set up a local agent channel" });
    expect(within(plan).queryByRole("textbox")).toBeNull();
    fireEvent.click(setup);
    const check = within(plan).getByLabelText("Check the local agent settings") as HTMLTextAreaElement;
    expect(check.readOnly).toBe(true);
    expect(check.value).toContain("TRSTCTL_AGENT_CHANNEL_ENABLED=true");
    expect(check.value).toContain("TRSTCTL_AGENT_CHANNEL_ADDR=127.0.0.1:19443");
    expect(check.value).toContain("TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS=localhost:19443");
    expect(check.value).toContain("TRSTCTL_AGENT_CHANNEL_SERVER_NAME=localhost");
    expect(check.value).toContain("TRSTCTL_AGENT_CHANNEL_HTTP_RENEWAL_ADDR=127.0.0.1:19444");
    expect(check.value).toContain("trstctl --check-config");
    expect(check.value).not.toMatch(/exec |edge-local|0\.0\.0\.0|INSECURE|CLAIMABLE|token/i);
    expect(within(plan).queryByLabelText("Start with the local agent channel")).toBeNull();
    fireEvent.click(within(plan).getByLabelText(/I checked these settings/));
    const restart = within(plan).getByLabelText("Start with the local agent channel") as HTMLTextAreaElement;
    expect(restart.value).toContain("exec ../bin/trstctl-eval");
    expect(restart.value).toContain("trstctl --check-config");
    expect(apiMock.createEnrollmentToken).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: /mint one-time token/i })).toBeNull();
    fireEvent.change(screen.getByLabelText(/agent identity/i), { target: { value: "changed" } });
    expect(screen.queryByLabelText("Start with the local agent channel")).toBeNull();
  });

  it("explains and blocks a lifecycle whose verified-mTLS renewal listener is unavailable", async () => {
    apiMock.previewEnrollmentPlan.mockResolvedValueOnce({
      ready: false,
      side_effects: false,
      allowed_identity: "edge-no-renewal",
      roles: ["host"],
      required_permissions: ["agents:write"],
      enroll_path: "/enroll/bootstrap",
      agent_server: "localhost:19443",
      agent_server_name: "localhost",
      renewal_ready: false,
      renewal_path: "/enroll/renewal",
      renewal_authentication: "Current verified agent certificate over mTLS",
      data_handling: "No one-time token exists yet.",
      blocked_reasons: ["Enable the verified-mTLS renewal listener before minting a token."],
    });
    renderAgents();
    await screen.findByRole("heading", { name: /1 of 3 active agents/i });
    fireEvent.click(screen.getByRole("button", { name: "Add agent" }));
    fireEvent.change(screen.getByLabelText(/agent identity/i), { target: { value: "edge-no-renewal" } });
    fireEvent.click(screen.getByRole("button", { name: /review exact enrollment plan/i }));

    const plan = await screen.findByRole("region", { name: "Agent enrollment plan" });
    expect(plan).toHaveTextContent(/renewal is unavailable/i);
    expect(within(plan).queryByRole("button", { name: "Set up a local agent channel" })).toBeNull();
    expect(plan).toHaveTextContent(/enable the verified-mtls renewal listener/i);
    expect(screen.queryByRole("button", { name: /mint one-time token/i })).not.toBeInTheDocument();
    expect(apiMock.createEnrollmentToken).not.toHaveBeenCalled();
  });

  it("invalidates the enrollment plan when identity or role changes", async () => {
    renderAgents();
    await screen.findByRole("heading", { name: /1 of 3 active agents/i });
    fireEvent.click(screen.getByRole("button", { name: "Add agent" }));
    const identity = screen.getByLabelText(/agent identity/i);
    fireEvent.change(identity, { target: { value: "edge-before" } });
    fireEvent.click(screen.getByRole("button", { name: /review exact enrollment plan/i }));
    expect(await screen.findByRole("button", { name: /mint one-time token/i })).toBeInTheDocument();

    fireEvent.change(identity, { target: { value: "edge-after" } });
    expect(screen.queryByRole("region", { name: "Agent enrollment plan" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /mint one-time token/i })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /review exact enrollment plan/i })).toBeInTheDocument();
    expect(apiMock.createEnrollmentToken).not.toHaveBeenCalled();
  });
});
