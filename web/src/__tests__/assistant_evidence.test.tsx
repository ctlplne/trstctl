import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AssistantTools } from "@/pages/AssistantTools";
import { evidenceArgs, initialEvidence } from "@/pages/AssistantEvidence";

const { callMCPTool, session } = vi.hoisted(() => ({
  callMCPTool: vi.fn(),
  session: { subject: "reader", tenant_id: "tenant", permissions: ["identities:read"] },
}));
vi.mock("@/lib/api", async (orig) => ({ ...(await orig<typeof import("@/lib/api")>()), api: { callMCPTool } }));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user: session }) }));
const owner = "6176eeeb-d8b2-4e2e-86a8-c6c2c95868ea";
const identity = "7020e78a-4eb1-45ec-9201-3657f7563310";
const cert = "31f62db6-aded-4bcb-83a4-a43676b85960";
const estate = "rest_get_application_estate";
const actions = "rest_list_owner_remediation_actions";
const approvals = "rest_list_approval_requests";
const health = "rest_get_certificate_health";
const crls = "rest_list_crl_distributions";
const project = "rest_get_secret_project";
const revoked = "rest_get_identity_revocation_report";
const attributed = "rest_list_ownership_attribution";

const form = (tool: string, runnable = true, readOnly = true) => (
  <MemoryRouter>
    <AssistantTools catalog={{ read_only: readOnly, tools: [tool] }} runnable={runnable} recheck={vi.fn()} />
  </MemoryRouter>
);
function start(tool: string) {
  const user = userEvent.setup();
  const view = render(form(tool));
  expect(screen.queryByLabelText("Subject")).toBeNull();
  return { view, user, invoke: screen.getByRole("button", { name: "Invoke" }) };
}
function finding(kind: string, fields: Record<string, unknown>) {
  return {
    finding_id: kind,
    kind,
    summary: "Status only.",
    attributes: { ...fields, requester: "do not show", private_key: "do not show", path: "do not show" },
  };
}
const fill = (name: string, value: string) => fireEvent.change(screen.getByLabelText(name), { target: { value } });
const datum = (value: string) => screen.findByText(value, { selector: "dd" });

describe("Evidence reads in Product help", () => {
  beforeEach(() => {
    callMCPTool.mockReset();
    session.permissions = ["identities:read"];
    session.subject = "reader";
    session.tenant_id = "tenant";
  });
  it("presents the server heartbeat verdict and clears the page when an exact name is entered", async () => {
    const tool = "rest_list_agents";
    const { user, invoke } = start(tool);
    const observed_at = "2026-10-11T12:13:14.123456Z";
    callMCPTool.mockResolvedValue({
      tool,
      text: "This page lists one agent.",
      next_cursor: "page-two",
      findings: [{ ...finding("agent_presence", { agent_id: identity, state: "stale", observed_at: "do not show" }), observed_at }],
    });
    await user.click(invoke);
    expect(await datum("Offline · stale heartbeat")).toBeVisible();
    expect(await datum(observed_at)).toBeVisible();
    expect(await datum(identity)).toBeVisible();
    expect(screen.queryByText(/do not show/)).toBeNull();
    await user.click(screen.getByRole("button", { name: "Next page" }));
    expect(callMCPTool).toHaveBeenLastCalledWith(tool, { query: { limit: "20", cursor: "page-two" } });
    fill("Exact agent name (optional)", " ");
    expect(invoke).toBeDisabled();
    expect(screen.queryByText(identity)).toBeNull();
    fill("Exact agent name (optional)", "Host-A");
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenLastCalledWith(tool, { query: { limit: "20", name: "Host-A" } });
    expect(screen.queryByRole("button", { name: "Next page" })).toBeNull();
    expect(evidenceArgs(tool, { ...initialEvidence, value: "Host-A" }, "stale")).toBeNull();
  });

  it("binds review history to the exact event types and sequence without rounding large sequence numbers", async () => {
    const tool = "rest_search_audit";
    const { user, invoke } = start(tool);
    const sequence = "18446744073709551615";
    const observed_at = "2026-11-28T10:00:00Z";
    const type = "approval.decision.recorded,certificate.revoked";
    callMCPTool.mockResolvedValue({
      tool,
      text: "Events.",
      findings: [{ ...finding("audit_event", { sequence, event_type: "approval.decision.recorded", actor: "do not show" }), observed_at }],
    });
    fill("Event types (optional)", "approval.requested,,certificate.revoked");
    expect(invoke).toBeDisabled();
    fill("Event types (optional)", type);
    for (const invalid of ["0", "05", "-4", "5.3", "18446744073709551616"]) {
      fill("Through sequence (optional)", invalid);
      expect(invoke).toBeDisabled();
    }
    fill("Through sequence (optional)", sequence);
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(tool, { query: { type, window: "latest", limit: "50", as_of: sequence } });
    for (const v of ["approval.decision.recorded", sequence, observed_at]) expect(await datum(v)).toBeVisible();
    expect(screen.queryByText(/do not show/)).toBeNull();
    fill("Through sequence (optional)", "");
    expect(screen.queryByText(sequence)).toBeNull();
    expect(evidenceArgs(tool, initialEvidence)).toEqual({ query: { limit: "50", window: "latest" } });
  });

  it.each([
    ["rest_search_audit", "audit_event", { event_type: "do not show", sequence: "1e8" }],
    ["rest_list_agents", "agent_presence", { agent_id: "do not show", state: "compromised" }],
  ] as const)("keeps malformed or missing %s evidence unknown", async (tool, kind, attributes) => {
    const { user, invoke } = start(tool);
    callMCPTool.mockResolvedValue({ tool, text: "Partial.", findings: [finding(kind, attributes)] });
    await user.click(invoke);
    expect(await screen.findAllByText("Unknown", { selector: "dd" })).toHaveLength(3);
    expect(screen.queryByText(/do not show|1e8|compromised/)).toBeNull();
  });
  it("pages saved deployment targets and keeps configuration and arbitrary metadata out of view", async () => {
    const tool = "rest_list_connector_targets";
    const { user, invoke } = start(tool);
    callMCPTool
      .mockResolvedValueOnce({
        tool,
        text: "First page.",
        next_cursor: "next-page",
        truncated: true,
        sufficient: false,
        findings: [finding("deployment_target", { target_id: identity, connector: "nginx", enabled: "false", config: "do not show" })],
      })
      .mockResolvedValueOnce({
        tool,
        text: "Last page.",
        sufficient: true,
        findings: [finding("deployment_target", { target_id: cert, connector: "iis", enabled: "true" })],
      });
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenNthCalledWith(1, tool, { query: { limit: "20" } });
    expect(await datum(identity)).toBeVisible();
    expect(await datum("nginx")).toBeVisible();
    expect(await datum("No")).toBeVisible();
    expect(screen.queryByText(/do not show/)).toBeNull();
    await user.click(screen.getByRole("button", { name: /next page/i }));
    expect(callMCPTool).toHaveBeenNthCalledWith(2, tool, { query: { limit: "20", cursor: "next-page" } });
    expect(await datum(cert)).toBeVisible();
    expect(await datum("iis")).toBeVisible();
    expect(screen.queryByText(identity)).toBeNull();
  });

  it("separates target enablement, rollback prerequisites and paused renewals", async () => {
    const tool = "rest_get_connector_target";
    const { user, invoke } = start(tool);
    expect(invoke).toBeDisabled();
    fill("Deployment target ID", "00000000-0000-0000-0000-000000000000");
    expect(invoke).toBeDisabled();
    fill("Deployment target ID", identity);
    callMCPTool.mockResolvedValue({
      tool,
      text: "Check the listener separately.",
      sufficient: true,
      findings: [
        finding("deployment_target", {
          target_id: identity,
          connector: "nginx",
          enabled: "true",
          rollback_model: "host",
          rollback_ready: "false",
          paused_identities: "2",
          config: "do not show",
          reason: "do not show",
        }),
      ],
    });
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(tool, { path_params: { id: identity } });
    expect(await datum("Yes")).toBeVisible();
    expect(await datum("No")).toBeVisible();
    expect(await datum("Host agent")).toBeVisible();
    expect(await datum("2")).toBeVisible();
    expect(screen.queryByText(/do not show/)).toBeNull();
  });
  it("distinguishes a saved target address from suggestions and from a verified rollout", async () => {
    const tool = "rest_list_verification_address_suggestions";
    const { user, invoke } = start(tool);
    expect(invoke).toBeDisabled();
    fill("Deployment target ID", "00000000-0000-0000-0000-000000000000");
    expect(invoke).toBeDisabled();
    fill("Deployment target ID", identity);
    callMCPTool.mockResolvedValue({
      tool,
      text: "Check the live listener separately.",
      sufficient: false,
      findings: [finding("target_verification", { target_id: identity, configured: "true", suggestion_count: "0", address: "do not show" })],
    });
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(tool, { path_params: { id: identity } });
    expect(await datum("Yes")).toBeVisible();
    expect(await datum("0")).toBeVisible();
    expect(screen.queryByText(/do not show/)).toBeNull();
  });
  it("compares a named historical application review with the current rollout, retaining its active review ID", async () => {
    const { user, invoke } = start(estate);
    callMCPTool.mockResolvedValue({
      tool: estate,
      text: "Observed.",
      findings: [
        finding("application_estate", {
          identities: "1",
          catalog_state: "open",
          review_id: "event-before",
          active_review_id: "event-now",
          expected_services: "1",
          covered_services: "0",
          gaps: "1",
        }),
        finding("application_member", {
          identity_id: identity,
          owner_id: owner,
          backend_state: "open",
          backend_verified: "2",
          backend_expected: "3",
          backend_direction: "replace",
          expected_fingerprint: "do not show",
        }),
      ],
    });
    expect(invoke).toBeDisabled();
    fill("Application ID", "Retail and payments");
    fill("Saved review ID", "event-before");
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(estate, { query: { application_id: "Retail and payments", review_id: "event-before" } });
    for (const value of ["event-before", "event-now", "0", "2", "3", "Replace certificate", owner]) expect(await datum(value)).toBeVisible();
    expect(await screen.findByRole("link", { name: "Open this identity" })).toHaveAttribute("href", "/identities?identity=" + identity);
    expect(screen.queryByText(/do not show/)).toBeNull();
    fill("Saved review ID", "");
    expect(screen.queryByText("event-now")).toBeNull();
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenLastCalledWith(estate, { query: { application_id: "Retail and payments" } });
  });
  it("distinguishes unavailable service totals from a measured zero and withholds the identity link without a grant", async () => {
    session.permissions = [];
    const { user, invoke } = start(estate);
    callMCPTool.mockResolvedValue({
      tool: estate,
      text: "Incomplete.",
      sufficient: false,
      findings: [
        finding("application_estate", { identities: "0", catalog_state: "unreviewed" }),
        finding("application_member", { identity_id: identity, backend_state: "unreviewed" }),
      ],
    });
    fill("Application ID", "pilot");
    await user.click(invoke);
    expect(await datum("Unknown")).toBeVisible();
    expect(await datum("0")).toBeVisible();
    expect(screen.queryByRole("link", { name: "Open this identity" })).toBeNull();
  });
  it("bounds both application selectors by UTF-8 bytes and rejects surrounding whitespace", () => {
    const args = (value: string, review: string) => evidenceArgs(estate, { ...initialEvidence, value, review });
    expect(args("é".repeat(256), "r".repeat(128))).not.toBeNull();
    for (const [value, review] of [
      ["é".repeat(257), ""],
      ["a", "é".repeat(65)],
      ["a", " a"],
      ["x\ny", ""],
      ["x", "r\u0000s"],
    ]) {
      expect(args(value, review)).toBeNull();
    }
  });
  it("reads full CRL metadata without selectors and keeps links and certificate details out of the answer", async () => {
    session.permissions = ["certs:read"];
    const { user, invoke } = start(crls);
    callMCPTool.mockResolvedValue({
      tool: crls,
      text: "Inspect the signed list.",
      findings: [
        finding("crl_distribution", {
          ca_id: identity,
          full_number: "16",
          this_update: "2026-08-01T11:59:03.123456Z",
          next_update: "2026-08-02T11:59:03.123456Z",
          revoked_count: "0",
          shard_count: "1",
          full_url: "do not show",
          serial: "do not show",
          certificate_id: cert,
        }),
      ],
    });
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(crls, {});
    for (const value of [identity, "16", "2026-08-01T11:59:03.123456Z", "2026-08-02T11:59:03.123456Z", "0", "1"]) {
      expect(await datum(value)).toBeVisible();
    }
    expect(screen.getByText("Revoked serials on this full list")).toBeVisible();
    expect(screen.queryByText(/do not show/)).toBeNull();
    expect(screen.queryByText(cert)).toBeNull();
    expect(screen.queryByRole("button", { name: "Next page" })).toBeNull();
  });
  it("keeps invalid issuer fields and absent counts unknown, and never reuses another tool’s answer", async () => {
    const { user, invoke } = start(crls);
    callMCPTool.mockResolvedValue({
      tool: crls,
      text: "Incomplete.",
      findings: [
        finding("crl_distribution", { ca_id: "do not show", full_number: "0", this_update: "do not show", next_update: "0", shard_count: "-4" }),
        finding("certificate_health", { revoked: "908" }),
      ],
    });
    await user.click(invoke);
    expect(await screen.findByText("Revoked serials on this full list")).toBeVisible();
    expect(screen.getAllByText("Unknown", { selector: "dd" })).toHaveLength(6);
    expect(screen.queryByText(/do not show|908/)).toBeNull();
    expect(screen.queryByText("0", { selector: "dd" })).toBeNull();
  });
  it("keeps active and expired counts separate and discards unrelated fields", async () => {
    const { user, invoke } = start(health);
    callMCPTool.mockResolvedValue({
      tool: health,
      text: "Observed.",
      findings: [
        finding("certificate_health", {
          active: "15",
          expired: "4",
          unknown_expiry_count: "1",
          expected_ephemeral: "0",
          health: "critical",
          expiring_7d: "8",
          expiring_30d: "12",
          status: "do not show",
          owner_id: owner,
        }),
        finding("operation_approval", { approval_count: "58" }),
      ],
    });
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(health, {});
    expect(await screen.findByText("Active records, including expired")).toBeVisible();
    for (const value of ["15", "4", "1", "0", "Critical", "8", "12"]) expect(await datum(value)).toBeVisible();
    expect(screen.queryByText("58")).toBeNull();
    expect(screen.queryByText(owner)).toBeNull();
    expect(screen.queryByText(/do not show/)).toBeNull();
  });
  it("retains four independent revocation outcomes and omits unreviewed provider details", async () => {
    const { user, invoke } = start(revoked);
    callMCPTool.mockResolvedValue({
      tool: revoked,
      text: "Observed.",
      findings: [
        finding("revoked_certificate", {
          identity_id: identity,
          certificate_id: cert,
          ca_status: "confirmed",
          ca_status_at: "2026-03-03T04:05:06.100000001Z",
          deployed_material: "failed",
          new_connections: "pending",
          existing_sessions: "not_observed",
          provider: "do not show",
        }),
      ],
    });
    fill("Identity ID", "incomplete");
    expect(invoke).toBeDisabled();
    fill("Identity ID", identity.toUpperCase());
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(revoked, { path_params: { id: identity } });
    expect(await screen.findByText("Checked endpoints stopped presenting it")).toBeVisible();
    for (const value of [cert, "Confirmed", "Failed", "Pending", "No observation", "2026-03-03T04:05:06.100000001Z"]) expect(await datum(value)).toBeVisible();
    expect(screen.queryByText(/do not show/)).toBeNull();
  });
  it("shows visible project totals and labels hidden or capped environments", async () => {
    const { user, invoke } = start(project);
    callMCPTool.mockResolvedValue({
      tool: project,
      text: "Partial.",
      sufficient: false,
      truncated: true,
      findings: [
        finding("secret_project_summary", {
          environments: "5",
          hidden_environments: "2",
          visible_secrets: "21",
          visible_without_owner: "4",
          capped_environments: "1",
          secret_name: "do not show",
        }),
      ],
    });
    for (const slug of ["missing/value", "A", "a".repeat(64)]) {
      fill("Project slug", slug);
      expect(invoke).toBeDisabled();
    }
    fill("Project slug", "demo-1");
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(project, { path_params: { project: "demo-1" } });
    for (const value of ["5", "2", "21", "4", "1"]) expect(await datum(value)).toBeVisible();
    expect(screen.queryByText(/do not show/)).toBeNull();
  });
  it("keeps metadata matches distinct from actual contacts", async () => {
    const { user, invoke } = start(attributed);
    callMCPTool.mockResolvedValue({
      tool: attributed,
      text: "Summary.",
      findings: [
        finding("ownership_attribution", {
          total: "43",
          attributed: "36",
          orphaned: "7",
          unresolved_references: "6",
          human_owner: "22",
          team: "8",
          from_metadata: "9",
        }),
      ],
    });
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(attributed, {});
    for (const value of ["43", "36", "7", "6", "22", "8", "9"]) expect(await datum(value)).toBeVisible();
  });
  it("binds the optional remediation filter, resets stale results, and preserves zero open actions", async () => {
    const { user, invoke } = start(actions);
    callMCPTool.mockResolvedValue({
      tool: actions,
      text: "Summary.",
      findings: [finding("owner_remediation", { owner_id: owner, total: "8", open: "0", accepted: "7", critical: "2", open_critical: "do not show" })],
    });
    fill("Owner ID", "not-an-id");
    expect(invoke).toBeDisabled();
    fill("Owner ID", "00000000-0000-0000-0000-000000000000");
    expect(invoke).toBeDisabled();
    fill("Owner ID", owner);
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(actions, { query: { owner_id: owner } });
    for (const value of [owner, "8", "0", "7", "2", "Unknown"]) expect(await datum(value)).toBeVisible();
    expect(screen.queryByText(/do not show/)).toBeNull();
    fill("Owner ID", "");
    expect(screen.queryByText(owner)).toBeNull();
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenLastCalledWith(actions, {});
  });
  it("retains status while paging, stops at a repeated cursor, and clears the previous page on a filter change", async () => {
    const { user, invoke } = start(approvals);
    callMCPTool.mockResolvedValue({
      tool: approvals,
      text: "Queue.",
      next_cursor: "review-2",
      findings: [
        finding("operation_approval", {
          request_id: identity,
          status: "pending",
          approval_count: "0",
          required_approvals: "2",
          resource_kind: "identity",
          action: "revoke",
          intent_digest: "do not show",
        }),
      ],
    });
    await user.selectOptions(screen.getByLabelText("Approval status"), "pending");
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(approvals, { query: { limit: "20", status: "pending" } });
    for (const value of [identity, "Pending", "0", "2", "identity", "revoke"]) expect(await datum(value)).toBeVisible();
    expect(screen.queryByText(/do not show/)).toBeNull();
    await user.click(screen.getByRole("button", { name: "Next page" }));
    expect(callMCPTool).toHaveBeenLastCalledWith(approvals, { query: { limit: "20", status: "pending", cursor: "review-2" } });
    expect(await screen.findByText(/repeated a page reference/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Next page" })).toBeNull();
    await user.selectOptions(screen.getByLabelText("Approval status"), "");
    expect(screen.queryByRole("button", { name: "Previous page" })).toBeNull();
    expect(screen.queryByText(identity)).toBeNull();
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenLastCalledWith(approvals, { query: { limit: "20" } });
  });
  it.each(["permissions", "tenant", "subject"])("drops a pending result when the %s context changes", async (change) => {
    let finish!: (value: unknown) => void;
    callMCPTool.mockReturnValue(
      new Promise((resolve) => {
        finish = resolve;
      }),
    );
    const { view, user, invoke } = start(health);
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledOnce();
    if (change === "permissions") session.permissions = [];
    if (change === "tenant") session.tenant_id = "neighbor";
    if (change === "subject") session.subject = "other";
    view.rerender(form(health));
    await act(async () => {
      finish({ tool: health, text: "Previous context.", findings: [finding("certificate_health", { active: "987" })] });
    });
    expect(screen.queryByText("Previous context.")).toBeNull();
    expect(screen.queryByText("987")).toBeNull();
    expect(screen.getByRole("button", { name: "Invoke" })).toBeEnabled();
  });
  it("retains the read-only catalog requirement and the service availability check", () => {
    const view = render(form(health, true, false));
    expect(screen.queryByRole("button", { name: "Invoke" })).toBeNull();
    view.rerender(form(health, false));
    expect(screen.getByRole("button", { name: "Invoke" })).toBeDisabled();
    expect(callMCPTool).not.toHaveBeenCalled();
  });
});
