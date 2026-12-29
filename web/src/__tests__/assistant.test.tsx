import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, renderHook, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AuthProvider } from "@/auth/AuthProvider";
import * as auth from "@/auth/AuthProvider";
import { Assistant } from "@/pages/Assistant";
import { AppRoutes } from "@/App";
import { ApiError } from "@/lib/api";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    me: vi.fn(),
    authMethods: vi.fn().mockResolvedValue({ oidc: true, saml: false, ldap: false }),
    aiStatus: vi.fn(),
    enterpriseSupportStatus: vi.fn(),
    aiQuery: vi.fn(),
    aiRCA: vi.fn(),
    mcpTools: vi.fn(),
    callMCPTool: vi.fn(),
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

function renderAssistant() {
  return render(
    <ThemeProvider>
      <AuthProvider>
        <MemoryRouter initialEntries={["/assistant"]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    </ThemeProvider>,
  );
}

async function openProductHelp(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole("button", { name: "Ask a question" }));
  await screen.findByRole("heading", { name: "Ask Product help" });
}

describe("assistant console workflow", () => {
  beforeEach(() => {
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "user-1", tenant_id: "t1", email: "u@example.test" });
    apiMock.aiStatus.mockResolvedValue({
      enabled: true,
      model_configured: false,
      model_mode: "off",
      egress: "none",
      redaction: "default-redactor",
      residual_refusal_gate: true,
      rate_max: 60,
      rate_window_seconds: 60,
    });
    apiMock.enterpriseSupportStatus.mockResolvedValue({
      served: true,
      capability: "enterprise-support",
      tier: "community",
      license_state: "community",
      support_mode: "off",
      license_feature: "ha_support",
      contract_boundary: "Named contacts live in the commercial agreement.",
      support_tiers: [],
      sla_targets: [],
      professional_services: [],
      evidence_refs: [],
    });
    apiMock.mcpTools.mockResolvedValue({
      identity: "spiffe://example.org/mcp-server",
      read_only: true,
      tools: ["credential.lookup", "audit.tail"],
    });
  });

  async function openRead(tool: string) {
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: [tool] });
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    const invoke = await screen.findByRole("button", { name: "Invoke" });
    return { user, invoke };
  }

  it("keeps CBOM page controls separate from the optional native search and distinguishes scan, key and unverified records", async () => {
    const tool = "rest_list_cbom_assets";
    const rows = [
      {
        kind: "certificate_key",
        finding_id: "key:one",
        summary: "Retained leaf",
        attributes: {
          certificate_id: "leaf-one",
          evidence: "verified_leaf",
          algorithm: "ECDSA",
          key_bits: "256",
          library: "unexpected library",
          private_field: "hidden-input",
        },
      },
      {
        kind: "certificate_key",
        finding_id: "key:two",
        summary: "Older metadata",
        attributes: { certificate_id: "leaf-two", evidence: "metadata_only", algorithm: "unverified value", key_bits: "4444" },
      },
      {
        kind: "crypto_asset",
        finding_id: "asset:one",
        summary: "Observed TLS",
        attributes: { algorithm: "TLS", library: "Example Library", location: "service.example.test", out_of_policy: "false", migration_target: "new suite" },
      },
    ];
    apiMock.callMCPTool
      .mockResolvedValueOnce({ tool, text: "First page", findings: rows, next_cursor: "next-page", truncated: true })
      .mockResolvedValueOnce({ tool, text: "Second page", findings: [], next_cursor: "next-page", truncated: true })
      .mockResolvedValueOnce({ tool, text: "First page again", findings: rows, next_cursor: "next-page" });
    const { user, invoke } = await openRead(tool);
    expect(screen.queryByLabelText("Subject")).toBeNull();
    await user.click(invoke);
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tool, { query: { limit: "20" } });
    for (const text of ["ECDSA", "256", "Verified certificate", "Metadata only", "TLS", "Example Library", "service.example.test", "new suite"])
      expect(await screen.findByText(text)).toBeVisible();
    expect(screen.queryByText(/unverified value|4444|unexpected library|hidden-input/)).toBeNull();
    await user.click(screen.getByRole("button", { name: "Next page" }));
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tool, { query: { limit: "20", cursor: "next-page" } });
    expect(await screen.findByText(/The service repeated a page reference/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Next page" })).toBeNull();
    expect(screen.queryByText("ECDSA")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Previous page" }));
    expect(await screen.findByText("First page again")).toBeVisible();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tool, { query: { limit: "20" } });
  });

  it("retains the native cryptography subject across pages and starts over after an edit", async () => {
    const tool = "crypto_inventory";
    apiMock.callMCPTool
      .mockResolvedValueOnce({ tool, text: "No matching entries on this page", findings: [], next_cursor: "more" })
      .mockResolvedValue({ tool, text: "Filtered result", findings: [] });
    const { user, invoke } = await openRead(tool);
    const input = screen.getByLabelText("Search cryptography");
    await user.type(input, "library-a");
    await user.click(invoke);
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tool, { subject: "library-a", query: { limit: "20" } });
    await user.click(await screen.findByRole("button", { name: "Next page" }));
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tool, { subject: "library-a", query: { cursor: "more", limit: "20" } });
    await user.clear(input);
    expect(screen.queryByText("Filtered result")).toBeNull();
    await user.click(invoke);
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tool, { query: { limit: "20" } });
  });

  it("shows the eight returned setup statements without making claims about a missing field", async () => {
    const tool = "rest_get_tenant_setup_checklist";
    apiMock.callMCPTool
      .mockResolvedValueOnce({
        tool,
        text: "Statement",
        findings: [
          {
            kind: "tenant_setup",
            summary: "Trial result",
            finding_id: "setup:one",
            attributes: {
              organization_named: "true",
              guide_complete: "true",
              first_workload_certificate: "false",
              key_backup_confirmed: "false",
              agent_seen: "true",
              ca_configured: "true",
              second_administrator: "false",
              identity_provider_configured: "true",
              private_detail: "not for display",
            },
          },
        ],
      })
      .mockResolvedValueOnce({
        tool,
        text: "Legacy response",
        findings: [{ kind: "tenant_setup", summary: "Trial result", finding_id: "setup:one", attributes: { guide_complete: "false" } }],
      });
    const { user, invoke } = await openRead(tool);
    expect(screen.queryByLabelText("Subject")).toBeNull();
    await user.click(invoke);
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tool, {});
    for (const label of [
      "Organization named",
      "Guide completed",
      "First workload certificate issued",
      "Key backup confirmed by operator",
      "Agent seen",
      "Certificate authority configured",
      "Second administrator present",
      "Identity provider configured",
    ])
      expect(await screen.findByText(label)).toBeVisible();
    expect(screen.getAllByText("Yes")).toHaveLength(5);
    expect(screen.getAllByText("No")).toHaveLength(3);
    expect(screen.queryByText("not for display")).toBeNull();
    await user.click(invoke);
    await screen.findByText("Legacy response");
    expect(screen.getAllByText("No")).toHaveLength(1);
    expect(screen.queryByText("First workload certificate issued")).toBeNull();
  });

  it.each([
    "rest_get_control_plane_keygen",
    "rest_get_single_operator",
    "rest_list_issuance_request_issuers",
    "rest_list_ca_authorities",
    "rest_list_issuer_capabilities",
    "rest_get_expiry_coverage",
    "rest_list_rehearsal_scenarios",
  ])("omits unsupported subject input from %s", async (tool) => {
    apiMock.callMCPTool.mockResolvedValue({ tool, text: "Read", findings: [] });
    const { user, invoke } = await openRead(tool);
    expect(screen.queryByLabelText("Subject")).toBeNull();
    await user.click(invoke);
    expect(apiMock.callMCPTool).toHaveBeenCalledWith(tool, {});
  });

  it.each([
    ["rest_get_issuer", "Issuer ID"],
    ["rest_get_access_change_request", "Access change request ID"],
    ["rest_get_rehearsal_scenario", "Scenario ID"],
    ["rest_list_rehearsal_runs", "Scenario ID"],
    ["rest_get_rehearsal_run", "Rehearsal run ID"],
  ])("requires a named identifier for %s", async (tool, label) => {
    apiMock.callMCPTool.mockResolvedValue({ tool, text: "Result", findings: [] });
    const { user, invoke } = await openRead(tool);
    expect(invoke).toBeDisabled();
    await user.type(screen.getByLabelText(label), "  example-key  ");
    await user.click(invoke);
    expect(apiMock.callMCPTool).toHaveBeenCalledWith(tool, { path_params: { id: "example-key" } });
  });

  it.each(["rest_list_access_change_requests", "rest_list_issuers"])("continues scoped inventory pages in %s", async (tool) => {
    apiMock.callMCPTool
      .mockResolvedValueOnce({ tool, text: "Record one", findings: [], next_cursor: "after-first" })
      .mockResolvedValueOnce({ tool, text: "Second page", findings: [] });
    const { user, invoke } = await openRead(tool);
    expect(screen.queryByLabelText("Subject")).toBeNull();
    await user.click(invoke);
    expect(apiMock.callMCPTool).toHaveBeenCalledWith(tool, { query: { limit: "20" } });
    await user.click(await screen.findByRole("button", { name: "Next page" }));
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tool, { query: { limit: "20", cursor: "after-first" } });
  });

  it.each([
    ["rest_get_expiry_coverage", "expiry_coverage", "responder_id", "Interim responder ID"],
    ["rest_get_control_plane_keygen", "key_generation", "control_plane_identities", "Identities using centrally generated keys"],
    ["rest_get_single_operator", "single_operator", "sole_operator_standing", "Sole operator standing"],
    ["rest_list_rehearsal_runs", "rehearsal_run", "scenario_revision", "Scenario revision"],
    ["rest_list_access_change_requests", "access_change", "requested_action", "Requested change"],
    ["rest_list_issuer_capabilities", "issuer_capability", "validation", "Validation method"],
  ])("shows the exact evidence for %s without adding unrelated labels", async (tool, kind, attribute, label) => {
    apiMock.callMCPTool.mockResolvedValue({
      tool,
      text: "Read",
      findings: [
        {
          kind,
          summary: "Detail",
          finding_id: kind + ":one",
          attributes: { [attribute]: "one", algorithm: "private-algorithm", pending_keys: "private-keys" },
        },
      ],
    });
    const { user, invoke } = await openRead(tool);
    if (tool === "rest_list_rehearsal_runs") await user.type(screen.getByLabelText("Scenario ID"), "test");
    await user.click(invoke);
    expect(await screen.findByText(label)).toBeVisible();
    expect(screen.queryByText(/private-algorithm|private-keys/)).toBeNull();
  });

  it("keeps the direct tools action hidden without any domain grant", () => {
    const state = { ...renderHook(auth.useAuth).result.current, loading: false };
    const identity = { tenant_id: "t1", subject: "reader", permissions: ["mcp:tools", "approvals:review"] };
    const session = vi.spyOn(auth, "useAuth").mockReturnValue({ ...state, user: identity });
    try {
      render(
        <MemoryRouter>
          <Assistant />
        </MemoryRouter>,
      );
      expect(screen.getByRole("heading", { name: "Product help" })).toBeVisible();
      expect(screen.queryByRole("button", { name: "Use read-only tools" })).not.toBeInTheDocument();
      expect(apiMock.mcpTools).not.toHaveBeenCalled();
      expect(apiMock.callMCPTool).not.toHaveBeenCalled();
      expect(apiMock.aiStatus).not.toHaveBeenCalled();
    } finally {
      session.mockRestore();
    }
  });

  it("lets a graph reader request the scoped tool list without invoking any tool", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["graph:read"], subject: "reader", tenant_id: "t1" });
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: [] });
    const user = userEvent.setup();
    renderAssistant();
    await screen.findByRole("button", { name: "Ask a question" });
    expect(apiMock.mcpTools).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    expect(apiMock.mcpTools).toHaveBeenCalledTimes(1);
    expect(apiMock.callMCPTool).not.toHaveBeenCalled();
    expect(apiMock.aiQuery).not.toHaveBeenCalled();
    expect(apiMock.enterpriseSupportStatus).not.toHaveBeenCalled();
  });

  it("opens read-only tools directly from the graph-enabled landing page without a model query", async () => {
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: ["rest_list_agents"] });
    const user = userEvent.setup();
    renderAssistant();
    await screen.findByRole("button", { name: "Ask a question" });
    expect(apiMock.mcpTools).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    expect(await screen.findByLabelText("Exact agent name (optional)")).toBeVisible();
    expect(screen.getByRole("button", { name: "Use read-only tools" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.queryByLabelText("Question")).not.toBeInTheDocument();
    expect(apiMock.mcpTools).toHaveBeenCalledTimes(1);
    expect(apiMock.callMCPTool).not.toHaveBeenCalled();
    expect(apiMock.aiQuery).not.toHaveBeenCalled();
    expect(apiMock.aiRCA).not.toHaveBeenCalled();
  });

  it("checks availability before showing the calm Product help action", async () => {
    const user = userEvent.setup();
    renderAssistant();

    expect(await screen.findByRole("heading", { name: "Product help" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Product help" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByText("Check certificate expiry and tenant evidence without changes.")).toBeInTheDocument();
    expect(screen.getByText("Sources, permissions, privacy boundary, exact references.")).toBeInTheDocument();
    const askButton = await screen.findByRole("button", { name: "Ask a question" });
    expect(askButton).toBeInTheDocument();
    expect(screen.queryByLabelText("Question")).not.toBeInTheDocument();
    expect(screen.queryByText("Read-only tools are unavailable")).not.toBeInTheDocument();
    expect(apiMock.aiStatus).toHaveBeenCalledTimes(1);
    expect(apiMock.enterpriseSupportStatus).toHaveBeenCalledTimes(1);
    expect(apiMock.mcpTools).not.toHaveBeenCalled();

    await user.click(askButton);

    expect(await screen.findByRole("heading", { name: "Ask Product help" })).toHaveFocus();
    expect(screen.getByLabelText("Question")).toBeInTheDocument();
    expect(screen.getByText(/reads evidence your role can access/i)).toBeInTheDocument();
    expect(apiMock.aiStatus).toHaveBeenCalledTimes(1);
    expect(apiMock.mcpTools).not.toHaveBeenCalled();
  });

  it("reuses the availability check when runtime details open and loads tools only on demand", async () => {
    const user = userEvent.setup();
    renderAssistant();

    await user.click(await screen.findByRole("button", { name: "Ask a question" }));
    expect(apiMock.aiStatus).toHaveBeenCalledTimes(1);
    expect(apiMock.mcpTools).not.toHaveBeenCalled();

    await user.click(screen.getByText("Runtime and privacy details"));
    expect(await screen.findByRole("heading", { name: "AI runtime boundary" })).toBeInTheDocument();
    expect(apiMock.aiStatus).toHaveBeenCalledTimes(1);
    expect(apiMock.mcpTools).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    expect(await screen.findByRole("heading", { name: /Read-only tool boundary/ })).toBeInTheDocument();
    expect(apiMock.mcpTools).toHaveBeenCalledTimes(1);
  });

  it("discloses a disabled backend before input and provides safe support handoffs", async () => {
    apiMock.aiStatus.mockResolvedValue({
      enabled: false,
      model_configured: false,
      model_mode: "off",
      egress: "none",
      pii_egress: "redact",
      redaction: "default-redactor",
      residual_refusal_gate: true,
    });
    renderAssistant();

    expect(await screen.findByRole("heading", { name: "Product help is not available on this server" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Use read-only tools" })).not.toBeInTheDocument();
    expect(screen.getByText("No question was sent.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Ask a question" })).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Question")).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Troubleshoot the deployment" })).toHaveAttribute(
      "href",
      "https://github.com/ctlplne/trstctl/blob/main/docs/troubleshooting.md",
    );
    expect(screen.getByRole("link", { name: "Report an ordinary product defect" })).toHaveAttribute(
      "href",
      "https://github.com/ctlplne/trstctl/issues/new/choose",
    );
    expect(screen.getByRole("link", { name: "Report a possible security vulnerability privately" })).toHaveAttribute(
      "href",
      "https://github.com/ctlplne/trstctl/security/advisories/new",
    );
    expect(screen.getByText(/Review a support bundle before sharing it/i)).toBeInTheDocument();
    expect(screen.getByText(/use the named design-partner channel/i)).toBeInTheDocument();
    expect(apiMock.aiQuery).not.toHaveBeenCalled();
  });

  it("shows the contract-owned support handoff for a licensed deployment", async () => {
    apiMock.aiStatus.mockResolvedValue({
      enabled: false,
      model_configured: false,
      model_mode: "off",
      egress: "none",
      pii_egress: "redact",
      redaction: "default-redactor",
      residual_refusal_gate: true,
    });
    apiMock.enterpriseSupportStatus.mockResolvedValue({
      served: true,
      capability: "enterprise-support",
      tier: "enterprise",
      license_state: "active",
      support_mode: "enabled",
      license_feature: "ha_support",
      contract_boundary: "Named contacts live in the commercial agreement.",
      support_tiers: [],
      sla_targets: [],
      professional_services: [],
      evidence_refs: [],
    });
    renderAssistant();

    expect(await screen.findByRole("heading", { name: "Licensed support" })).toBeInTheDocument();
    expect(screen.getByText(/Use the named email or portal in your support order/i)).toBeInTheDocument();
    expect(screen.getByText(/The signed license proves entitlement, not the contact address/i)).toBeInTheDocument();
  });

  it("routes operators to a grounded query workflow with cited evidence", async () => {
    apiMock.aiQuery.mockResolvedValue({
      text: "Active certificates expiring within 30 days: [certificates#cert-1] not_after=2026-10-20T00:00:00Z",
      citations: ["certificates#cert-1"],
      sufficient: true,
      grounded: true,
    });
    const user = userEvent.setup();
    renderAssistant();

    expect(await screen.findByRole("heading", { name: "Product help" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Product help" })).toHaveAttribute("aria-current", "page");
    expect(screen.queryByRole("heading", { name: "AI runtime boundary" })).not.toBeInTheDocument();
    await openProductHelp(user);
    await user.click(screen.getByText("Runtime and privacy details"));
    expect(await screen.findByRole("heading", { name: "AI runtime boundary" })).toBeInTheDocument();
    expect(await screen.findByText("not configured")).toBeInTheDocument();
    expect(screen.getByText(/Redaction boundary: default-redactor/)).toBeInTheDocument();
    expect(screen.getByText("Structured query preview")).toBeInTheDocument();
    expect(screen.getByText(/Surfaces: certificates, owners, graph/)).toBeInTheDocument();
    expect(screen.getByPlaceholderText("Which certificates expire within 30 days?")).toBeInTheDocument();
    expect(screen.getByLabelText("Question")).toHaveAccessibleDescription(/Who owns api\.example\.com\?.*select Owners for ownership questions/);
    expect(screen.getByText(/Each answer states how the question was read/)).toBeInTheDocument();

    await user.type(screen.getByLabelText("Question"), "Which certificates expire within 30 days?");
    await user.click(screen.getByRole("button", { name: /^Ask$/i }));

    expect(await screen.findByText(/Active certificates expiring within 30 days/)).toBeInTheDocument();
    expect(screen.getByText("certificates#cert-1")).toBeInTheDocument();
    expect(apiMock.aiQuery).toHaveBeenCalledWith(
      expect.objectContaining({
        question: "Which certificates expire within 30 days?",
        surfaces: expect.arrayContaining(["certificates", "owners", "graph"]),
        limit: 25,
      }),
    );
  });

  it("shows the exact supported wording when the server refuses an ambiguous expiry question", async () => {
    apiMock.aiQuery.mockRejectedValue(
      new ApiError(422, JSON.stringify({ detail: "For a certificate expiry window, ask 'Which certificates expire within 30 days?' (1 to 365 days)." })),
    );
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.type(screen.getByLabelText("Question"), "Which certificates do not expire within 30 days?");
    await user.click(screen.getByRole("button", { name: /^Ask$/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Which certificates expire within 30 days?");
  });

  it("shows served AI model mode, endpoint host, and egress posture", async () => {
    apiMock.aiStatus.mockResolvedValue({
      enabled: true,
      model_configured: true,
      model_mode: "local",
      model_name: "llama3.1",
      runtime: "ollama",
      endpoint_host: "127.0.0.1:11434",
      egress: "local-endpoint",
      redaction: "default-redactor",
      residual_refusal_gate: true,
      rate_max: 3,
      rate_window_seconds: 60,
    });
    const user = userEvent.setup();
    renderAssistant();

    await openProductHelp(user);
    await user.click(screen.getByText("Runtime and privacy details"));
    expect(await screen.findByText("local: llama3.1")).toBeInTheDocument();
    expect(screen.getByText("local-endpoint")).toBeInTheDocument();
    expect(screen.getByText("127.0.0.1:11434")).toBeInTheDocument();
    expect(screen.getByText(/residual refusal gate: active/i)).toBeInTheDocument();
    expect(apiMock.aiStatus).toHaveBeenCalledTimes(1);
  });

  it("fails closed before input when runtime readiness is unknown and recovers only after a successful retry", async () => {
    apiMock.aiStatus.mockRejectedValueOnce(new Error("model endpoint included a private token"));
    const user = userEvent.setup();
    renderAssistant();

    expect(await screen.findByRole("heading", { name: "Product help readiness is unknown" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Use read-only tools" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Ask a question" })).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Question")).not.toBeInTheDocument();
    expect(screen.queryByText("not configured")).not.toBeInTheDocument();
    expect(screen.queryByText(/Redaction boundary:/)).not.toBeInTheDocument();
    expect(screen.queryByText(/private token/)).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Check again" }));

    expect(await screen.findByRole("button", { name: "Ask a question" })).toBeInTheDocument();
    expect(apiMock.aiStatus).toHaveBeenCalledTimes(2);
  });

  it.each([
    ["redact", "Redacted before model egress", "Personal data is removed before prompts leave the control plane."],
    ["block", "Blocked on detection", "Prompts with personal data are refused before model egress."],
    ["allow", "Allowed by policy", "Personal data may leave only under explicit operator policy."],
  ])("renders the %s personal-data egress posture without raw PII", async (piiEgress, label, detail) => {
    apiMock.aiStatus.mockResolvedValue({
      enabled: true,
      model_configured: true,
      model_mode: "cloud",
      model_name: "gpt-policy",
      runtime: "openai-compatible",
      provider: "ada.lovelace@example.test",
      endpoint_host: "models.example.test",
      egress: "cloud",
      pii_egress: piiEgress,
      redaction: "default-redactor",
      residual_refusal_gate: true,
      rate_max: 3,
      rate_window_seconds: 60,
    });
    const user = userEvent.setup();
    renderAssistant();

    await openProductHelp(user);
    await user.click(screen.getByText("Runtime and privacy details"));
    expect(await screen.findByText("Personal data")).toBeInTheDocument();
    expect(screen.getByText(label)).toBeInTheDocument();
    expect(screen.getByText(detail)).toBeInTheDocument();
    expect(screen.queryByText("ada.lovelace@example.test")).not.toBeInTheDocument();
  });

  it("explains which Subject filters apply before a question is submitted and preserves the exact request", async () => {
    const user = userEvent.setup();
    apiMock.aiQuery.mockResolvedValue({ text: "Checked one serial.", citations: [] });
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByText("Evidence and request details"));
    const field = screen.getByLabelText("Subject");
    expect(field).toHaveAccessibleDescription(/interpreted question.*ignores this field/i);
    expect(field).toHaveAccessibleDescription(/Certificates match an exact serial number/);
    expect(field).toHaveAccessibleDescription(/Owners match an exact name/);
    expect(field).toHaveAccessibleDescription(/Graph matches a node kind/);
    expect(field).not.toHaveAccessibleDescription(/Audit events|CBOM/);
    await user.click(screen.getByRole("checkbox", { name: "Owners" }));
    await user.click(screen.getByRole("checkbox", { name: "Graph" }));
    await user.click(screen.getByRole("checkbox", { name: "Audit log" }));
    await user.click(screen.getByRole("checkbox", { name: /CBOM/ }));
    expect(field).toHaveAccessibleDescription(/Audit events ignore this filter/);
    expect(field).toHaveAccessibleDescription(/CBOM matches an algorithm/);
    expect(field).not.toHaveAccessibleDescription(/Owners|Graph/);
    await user.click(screen.getByRole("checkbox", { name: "Audit log" }));
    await user.click(screen.getByRole("checkbox", { name: /CBOM/ }));
    await user.type(field, " 123456 ");
    await user.type(screen.getByLabelText("Question"), "Show evidence.");
    await user.click(screen.getByRole("button", { name: "Ask" }));
    expect(await screen.findByText("Checked one serial.")).toBeVisible();
    expect(apiMock.aiQuery).toHaveBeenCalledExactlyOnceWith({ question: "Show evidence.", subject: "123456", surfaces: ["certificates"], limit: 25 });
  });

  it.each(["question", "subject", "scope", "cause", "cause subject"])("removes prior citations on %s edits", async (field) => {
    const user = userEvent.setup();
    const cause = field.startsWith("cause");
    const mock = cause ? apiMock.aiRCA : apiMock.aiQuery;
    mock.mockResolvedValue({ text: "Prior evidence.", citations: ["leaf:old"], grounded: true, sufficient: true });
    renderAssistant();
    await openProductHelp(user);
    if (cause) await user.click(screen.getByRole("button", { name: "Investigate a cause" }));
    else await user.click(screen.getByText("Evidence and request details"));
    await user.type(screen.getByLabelText("Question"), "Search");
    await user.click(screen.getByRole("button", { name: cause ? "Analyze" : "Ask" }));
    expect(await screen.findByText("Prior evidence.")).toBeVisible();
    if (field === "scope") await user.click(screen.getByRole("checkbox", { name: "Graph" }));
    else await user.type(screen.getByLabelText(field.endsWith("subject") ? "Subject" : "Question"), "B");
    expect(screen.queryByText("Prior evidence.")).toBeNull();
    expect(screen.queryByText("leaf:old")).toBeNull();
    expect(mock).toHaveBeenCalledTimes(1);
  });

  it.each(["query", "cause"])("ignores late %s replies after resubmission with a different subject", async (mode) => {
    const user = userEvent.setup();
    const cause = mode === "cause";
    const mock = cause ? apiMock.aiRCA : apiMock.aiQuery;
    let finish!: (value: unknown) => void;
    mock
      .mockReturnValueOnce(
        new Promise((resolve) => {
          finish = resolve;
        }),
      )
      .mockResolvedValueOnce({ text: "New answer.", citations: [] });
    renderAssistant();
    await openProductHelp(user);
    if (cause) await user.click(screen.getByRole("button", { name: "Investigate a cause" }));
    else await user.click(screen.getByText("Evidence and request details"));
    await user.type(screen.getByLabelText("Question"), "Search");
    const submit = screen.getByRole("button", { name: cause ? "Analyze" : "Ask" });
    await user.click(submit);
    expect(mock).toHaveBeenCalledTimes(1);
    await user.type(screen.getByLabelText("Subject"), "B");
    expect(submit).toBeEnabled();
    await user.click(submit);
    expect(await screen.findByText("New answer.")).toBeVisible();
    await act(async () => finish({ text: "Old answer.", citations: [] }));
    expect(screen.queryByText("Old answer.")).toBeNull();
    expect(screen.getByText("New answer.")).toBeVisible();
  });

  it("ignores a late query failure after an investigation replaces it", async () => {
    const user = userEvent.setup();
    let fail!: (reason: unknown) => void;
    apiMock.aiQuery.mockReturnValueOnce(
      new Promise((_, reject) => {
        fail = reject;
      }),
    );
    apiMock.aiRCA.mockResolvedValue({ text: "Cause evidence.", citations: [] });
    renderAssistant();
    await openProductHelp(user);
    await user.type(screen.getByLabelText("Question"), "Search");
    await user.click(screen.getByRole("button", { name: "Ask" }));
    expect(apiMock.aiQuery).toHaveBeenCalledTimes(1);
    await user.click(screen.getByRole("button", { name: "Investigate a cause" }));
    await user.type(screen.getByLabelText("Question"), "Why?");
    await user.click(screen.getByRole("button", { name: "Analyze" }));
    expect(await screen.findByText("Cause evidence.")).toBeVisible();
    await act(async () => fail(new ApiError(503, '{"detail":"internal context"}')));
    expect(screen.getByText("Cause evidence.")).toBeVisible();
    expect(screen.queryByText(/internal context/)).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it.each([
    ["tenant", { tenant_id: "second" }],
    ["operator", { subject: "another" }],
    ["role", { permissions: ["graph:read"] }],
    ["sign-in", { signed_in_at: "2026-11-02T12:00:00Z" }],
  ] as const)("drops previous answers and inputs after a %s change", async (_kind, delta) => {
    const user = userEvent.setup();
    const state = { ...renderHook(auth.useAuth).result.current, loading: false };
    const identity = { tenant_id: "first", subject: "trial", permissions: ["*"], signed_in_at: "2026-10-02T12:00:00Z" };
    const session = vi.spyOn(auth, "useAuth").mockReturnValue({ ...state, user: identity });
    try {
      const page = () => (
        <MemoryRouter>
          <Assistant />
        </MemoryRouter>
      );
      apiMock.aiQuery.mockResolvedValue({ text: "Private answer.", citations: ["first:leaf"] });
      const view = render(page());
      await openProductHelp(user);
      await user.type(screen.getByLabelText("Question"), "First query");
      await user.click(screen.getByRole("button", { name: "Ask" }));
      expect(await screen.findByText("Private answer.")).toBeVisible();
      const next = { ...identity, ...delta };
      session.mockReturnValue({ ...state, user: { ...next, permissions: [...next.permissions] } });
      view.rerender(page());
      expect(screen.queryByText("Private answer.")).toBeNull();
      expect(screen.queryByText("first:leaf")).toBeNull();
      expect(screen.queryByDisplayValue("First query")).toBeNull();
      expect(apiMock.aiQuery).toHaveBeenCalledTimes(1);
    } finally {
      session.mockRestore();
    }
  });

  it("renders RCA redaction and no-evidence state instead of hiding the answer", async () => {
    apiMock.aiRCA.mockResolvedValue({
      text: "No causal chain was proven. Residual secret material: [redacted].",
      citations: [],
      sufficient: false,
      grounded: false,
    });
    const user = userEvent.setup();
    renderAssistant();

    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Investigate a cause" }));
    expect(screen.getByText("RCA evidence workspace")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Question"), "Why is the service high risk?");
    await user.click(screen.getByRole("button", { name: /^Analyze$/i }));

    expect(await screen.findByText(/Residual secret material: \[redacted\]/)).toBeInTheDocument();
    expect(screen.getByText("No cited evidence")).toBeInTheDocument();
    expect(screen.getByText("Insufficient")).toBeInTheDocument();
    expect(screen.getByText("No exact references were returned.")).toBeInTheDocument();
  });

  it("says when a configured model wrote no summary, so records alone are not taken for its words", async () => {
    apiMock.aiStatus.mockResolvedValue({ enabled: true, model_configured: true, model_mode: "local", egress: "local-endpoint", redaction: "r" });
    apiMock.aiRCA.mockResolvedValue({
      text: "Evidence:\n- [log#1] CA unreachable",
      citations: ["log#1"],
      sufficient: true,
      grounded: true,
      model_generated: false,
    });
    const user = userEvent.setup();
    renderAssistant();

    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Investigate a cause" }));
    await user.type(screen.getByLabelText("Question"), "Why did the renewal fail?");
    await user.click(screen.getByRole("button", { name: /^Analyze$/i }));

    expect(await screen.findByText(/The model did not write a summary this time/)).toBeInTheDocument();
  });

  it("shows permission errors without leaking backend problem details", async () => {
    const { ApiError } = await import("@/lib/api");
    apiMock.aiQuery.mockRejectedValue(new ApiError(403, '{"detail":"tenant t2 exists"}'));
    const user = userEvent.setup();
    renderAssistant();

    await openProductHelp(user);
    await user.type(screen.getByLabelText("Question"), "Show another tenant.");
    await user.click(screen.getByRole("button", { name: /^Ask$/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Permission denied for this evidence scope.");
    expect(screen.queryByText(/tenant t2 exists/)).not.toBeInTheDocument();
  });

  it("falls back to the same support handoff if readiness changes after the initial check", async () => {
    const { ApiError } = await import("@/lib/api");
    apiMock.aiQuery.mockRejectedValue(new ApiError(503, JSON.stringify({ detail: "ai.enable_api disabled" })));
    const user = userEvent.setup();
    renderAssistant();

    await openProductHelp(user);
    await user.click(screen.getByText("Runtime and privacy details"));
    await user.type(screen.getByLabelText("Question"), "Can you answer?");
    await user.click(screen.getByRole("button", { name: /^Ask$/i }));

    expect(await screen.findByRole("heading", { name: "Product help is not available on this server" })).toBeInTheDocument();
    expect(screen.queryByLabelText("Question")).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Troubleshoot the deployment" })).toBeInTheDocument();
  });

  it("shows an empty state when no MCP tools are exposed", async () => {
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: [] });
    const user = userEvent.setup();
    renderAssistant();

    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));

    expect(screen.getByRole("heading", { name: /Read-only tool boundary/ })).toBeInTheDocument();
    expect(await screen.findByText("No MCP tools are available for this tenant.")).toBeInTheDocument();
  });

  it("explains when the MCP tool surface is not enabled", async () => {
    const { ApiError } = await import("@/lib/api");
    apiMock.mcpTools.mockRejectedValue(new ApiError(503, JSON.stringify({ title: "Service Unavailable", status: 503, detail: "AI surface is not enabled" })));
    const user = userEvent.setup();

    renderAssistant();

    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    expect(await screen.findByText("Read-only tools are unavailable")).toBeInTheDocument();
    expect(screen.getByText("AI surface is not enabled")).toBeInTheDocument();
  });

  it("recovers read-only tool discovery only after an explicit successful retry", async () => {
    const { ApiError } = await import("@/lib/api");
    apiMock.mcpTools.mockRejectedValueOnce(new ApiError(503, JSON.stringify({ detail: "AI surface is not enabled" })));
    const user = userEvent.setup();
    renderAssistant();

    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    expect(await screen.findByText("Read-only tools are unavailable")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Retry tool check" }));

    expect(await screen.findByLabelText("Tool")).toBeInTheDocument();
    expect(apiMock.mcpTools).toHaveBeenCalledTimes(2);
  });

  it("does not route write-capable MCP tools through the read-only subject form", async () => {
    apiMock.mcpTools.mockResolvedValue({
      identity: "spiffe://example.org/mcp-server",
      read_only: false,
      tools: ["issue_certificate"],
    });
    apiMock.callMCPTool.mockResolvedValue({
      tool: "issue_certificate",
      text: "issued certificate serial 1234",
      citations: ["ca_issued_cert:1234"],
    });
    const user = userEvent.setup();
    renderAssistant();

    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));

    if (screen.queryByLabelText("Tool")) {
      await screen.findByDisplayValue("issue_certificate");
    }
    const subjectInput = screen.queryByLabelText("Subject");
    if (subjectInput) {
      await user.type(subjectInput, "payments");
    }
    const invokeButton = screen.queryByRole("button", { name: /^Invoke$/i });
    if (invokeButton) {
      await user.click(invokeButton);
    }

    expect(apiMock.callMCPTool).not.toHaveBeenCalledWith("issue_certificate", { subject: "payments" });
    expect(await screen.findByText(/Write-capable MCP tools require operation-specific controls/i)).toBeInTheDocument();
    expect(screen.queryByLabelText("Subject")).not.toBeInTheDocument();
  });

  it("follows the exact severity, owner, asset and workspace and clears the previous preview on edits", async () => {
    const tool = "rest_preview_notification_routing";
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: [tool] });
    apiMock.callMCPTool.mockResolvedValueOnce({
      tool,
      text: "Check the unavailable destination.",
      findings: [
        {
          kind: "notification_routing_preview",
          finding_id: "preview:one",
          summary: "Check the unavailable destination.",
          attributes: {
            matched: "true",
            effective_channels: "email, slack",
            missing_channels: "slack",
            delivery_ready: "false",
            scope_kind: "asset",
            scope_ref: "not-displayed",
          },
        },
      ],
    });
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    const level = await screen.findByLabelText("Severity");
    expect(level).toHaveValue("critical");
    expect(screen.queryByLabelText("Subject")).toBeNull();
    const invoke = () => screen.getByRole("button", { name: "Invoke" });
    await user.selectOptions(screen.getByLabelText("Workspace"), "certificate-lifecycle");
    await user.type(screen.getByLabelText(/Owner route/), "owner/alpha");
    await user.type(screen.getByLabelText(/Asset route/), "identity/");
    expect(invoke()).toBeDisabled();
    await user.type(screen.getByLabelText(/Asset route/), "orders");
    await user.click(invoke());
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tool, {
      query: { severity: "critical", workspace: "certificate-lifecycle", owner_ref: "owner/alpha", asset_ref: "identity/orders" },
    });
    expect(await screen.findByText("Unavailable destinations")).toBeVisible();
    expect(screen.getByText("email, slack")).toBeVisible();
    expect(screen.getByText("slack")).toBeVisible();
    expect(screen.queryByText("not-displayed")).toBeNull();
    await user.selectOptions(level, "warning");
    expect(screen.queryByText("Unavailable destinations")).toBeNull();
  });

  it("reviews a critical-only draft and discards scope input when switching to a different rule level", async () => {
    const tool = "rest_preview_notification_routing_policy";
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: [tool] });
    apiMock.callMCPTool.mockResolvedValueOnce({
      tool,
      text: "Draft checked.",
      findings: [
        {
          kind: "notification_routing_draft",
          finding_id: "draft:1",
          summary: "Draft checked.",
          attributes: { save_ready: "true", critical_channels: "email", effect_free: "true", fingerprint: "b".repeat(64) },
        },
      ],
    });
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    await user.type(await screen.findByLabelText("Policy name"), "Critical only");
    const invoke = () => screen.getByRole("button", { name: "Invoke" });
    expect(invoke()).toBeDisabled();
    await user.type(screen.getByLabelText("Critical channels"), "email");
    const level = screen.getByLabelText("Rule level");
    await user.selectOptions(level, "owner");
    expect(invoke()).toBeDisabled();
    await user.type(screen.getByLabelText(/Owner route/), "owner/previous");
    await user.selectOptions(level, "asset");
    expect(invoke()).toBeDisabled();
    await user.type(screen.getByLabelText(/Asset route/), "identity/worker");
    await user.click(invoke());
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tool, {
      body: {
        scope_kind: "asset",
        scope_ref: "identity/worker",
        name: "Critical only",
        digest_interval_seconds: 86400,
        digest_timezone: "UTC",
        default_channels: [],
        channels_by_severity: { critical: ["email"] },
      },
    });
    expect(await screen.findByText("Draft ready to save")).toBeVisible();
    expect(screen.getByText("b".repeat(64))).toBeVisible();
    await user.type(screen.getByLabelText("Default channels"), "webhook");
    expect(screen.queryByText("Draft ready to save")).toBeNull();
  });

  it("compares configured destinations with the route for critical alerts without exposing contact or credential fields", async () => {
    const channels = "rest_list_notification_channels",
      channel = "rest_get_notification_channel",
      rules = "rest_list_notification_routing_policies",
      rule = "rest_get_notification_routing_policy";
    const id = "6317f089-7255-44ca-8fdb-f726faed6812";
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: [channels, channel, rules, rule] });
    const destination = {
      kind: "notification_channel",
      finding_id: "notification_channel:webhook",
      summary: "Notification channel webhook",
      attributes: {
        channel_id: "webhook",
        channel_source: "tenant",
        configured: "false",
        enabled: "false",
        endpoint_configured: "true",
        server_fallback_configured: "true",
        credential_ref: "private-credential",
      },
    };
    const policy = {
      kind: "notification_routing_policy",
      finding_id: "notification_routing_policy:" + id,
      summary: "Routing policy " + id,
      attributes: {
        routing_policy_id: id,
        scope_kind: "asset",
        route_owner_set: "false",
        route_contact_set: "false",
        default_channels: "email",
        critical_channels: "webhook, slack",
        digest_interval_seconds: "7200",
        scope_ref: "private-asset",
        owner_email: "private-contact@example.test",
      },
    };
    for (const tool of [channels, channel, rules, rule])
      apiMock.callMCPTool.mockResolvedValueOnce({
        tool,
        text: "1 record on this page",
        findings: [tool === channels || tool === channel ? destination : policy],
      });
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    const input = await screen.findByLabelText("Tool");
    const invoke = () => user.click(screen.getByRole("button", { name: "Invoke" }));
    expect(screen.queryByLabelText("Subject")).not.toBeInTheDocument();
    await invoke();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(channels, {});
    expect(await screen.findByText("Workspace override")).toBeInTheDocument();
    expect(screen.getByText("Server fallback configured")).toBeInTheDocument();
    expect(screen.queryByText(/private-credential/)).toBeNull();
    await user.selectOptions(input, channel);
    expect(screen.getByRole("button", { name: "Invoke" })).toBeDisabled();
    await user.type(screen.getByLabelText("Channel ID"), "webhook");
    await invoke();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(channel, { path_params: { id: "webhook" } });
    await user.selectOptions(input, rules);
    expect(screen.queryByLabelText("Channel ID")).toBeNull();
    await invoke();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(rules, {});
    expect(await screen.findByText("Critical alerts")).toBeInTheDocument();
    expect(screen.getByText("Rule owner reference present")).toBeInTheDocument();
    expect(screen.getByText(/Check certificate ownership separately/)).toBeInTheDocument();
    expect(screen.getByText("webhook, slack")).toBeInTheDocument();
    expect(screen.getByText("email")).toBeInTheDocument();
    expect(screen.queryByText(/private-asset|private-contact/)).toBeNull();
    await user.selectOptions(input, rule);
    await user.type(screen.getByLabelText("Routing policy ID"), id);
    await invoke();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(rule, { path_params: { id } });
    expect(await screen.findByText(id)).toBeInTheDocument();
  });

  it("separates a valid replacement from a stale application, scoped to one secret", async () => {
    const jobs = "rest_list_static_secret_rotations",
      job = "rest_get_static_secret_rotation",
      deliveries = "rest_list_secret_deliveries",
      schedules = "rest_list_secret_rotation_schedules",
      schedule = "rest_get_secret_rotation_schedule";
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: [jobs, job, deliveries, schedules, schedule] });
    const id = "f5320a3d-b2ce-43c8-a5c6-fe39c8181c08";
    const finding = {
      kind: "secret_rotation",
      finding_id: "rotation:" + id,
      summary: "Provider confirmed the credential.",
      attributes: { rotation_id: id, credential_valid: "true", consumer_adoption: "pending", new_ref: "never-display", error: "never-display" },
    };
    apiMock.callMCPTool
      .mockResolvedValueOnce({ tool: jobs, text: "Found", findings: [finding], truncated: true, next_cursor: "more", sufficient: false })
      .mockResolvedValueOnce({ tool: jobs, text: "Last page", findings: [], sufficient: true })
      .mockResolvedValueOnce({ tool: job, text: "Details", findings: [finding] })
      .mockResolvedValueOnce({
        tool: deliveries,
        text: "Stored version 6",
        findings: [
          {
            kind: "secret_delivery",
            finding_id: "d:1",
            summary: "Application behind",
            attributes: { consumer: "billing/api", application_state: "behind", current_version: "6", verified_version: "3", credential: "never-display" },
          },
        ],
      })
      .mockResolvedValueOnce({
        tool: schedules,
        text: "Schedules",
        findings: [
          {
            kind: "secret_rotation_schedule",
            finding_id: "sched:1",
            summary: "Inactive",
            attributes: { schedule_id: id, schedule_state: "paused", old_ref: "never-display" },
          },
        ],
      })
      .mockResolvedValueOnce({ tool: schedule, text: "Paused schedule", findings: [] });
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    const choose = async (name: string) => user.selectOptions(screen.getByLabelText("Tool"), name);
    const run = () => user.click(screen.getByRole("button", { name: "Invoke" }));
    await user.type(await screen.findByLabelText("Secret name"), "db/reader");
    await run();
    expect(await screen.findByText("pending")).toBeInTheDocument();
    expect(screen.queryByText("never-display")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Next page" }));
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(jobs, { query: { key: "db/reader", limit: "20", cursor: "more" } });
    await choose(job);
    await user.type(screen.getByLabelText("Rotation ID"), id);
    await run();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(job, { path_params: { id } });
    await choose(deliveries);
    expect(screen.getByRole("button", { name: "Invoke" })).toBeDisabled();
    await user.type(screen.getByLabelText("Secret name"), "db/reader");
    await run();
    expect(await screen.findByText("billing/api")).toBeInTheDocument();
    expect(screen.getByText("behind")).toBeInTheDocument();
    expect(screen.getByText("3")).toBeInTheDocument();
    expect(screen.getByText("6")).toBeInTheDocument();
    expect(screen.queryByText("never-display")).toBeNull();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(deliveries, { query: { name: "db/reader" } });
    await choose(schedules);
    await run();
    expect(await screen.findByText("paused")).toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(schedules, { query: { limit: "20" } });
    await choose(schedule);
    await user.type(screen.getByLabelText("Schedule ID"), id);
    await run();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(schedule, { path_params: { id } });
  });

  it("previews a rotation with the intended application and deadline without returning private references", async () => {
    const plan = "rest_preview_static_secret_rotation";
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: [plan] });
    apiMock.callMCPTool.mockResolvedValueOnce({
      tool: plan,
      text: "Check the current reference",
      findings: [
        {
          kind: "secret_rotation_preview",
          finding_id: "preview:1",
          summary: "Blocked",
          attributes: { ready: "false", next_version: "7", old_ref: "never-display", request_fingerprint: "never-display" },
        },
      ],
    });
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    await user.type(await screen.findByLabelText("Source ID"), "orders");
    await user.type(screen.getByLabelText("Secret name"), "reader");
    await user.type(screen.getByLabelText("Current reference"), "account");
    await user.type(screen.getByLabelText("Applications to confirm"), "billing/api");
    expect(screen.getByRole("button", { name: "Invoke" })).toBeDisabled();
    await user.type(screen.getByLabelText("Retirement deadline in seconds"), "900");
    await user.click(screen.getByRole("button", { name: "Invoke" }));
    expect(await screen.findByText("7")).toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenCalledExactlyOnceWith(plan, {
      body: { provider: "orders", key: "reader", old_ref: "account", consumers: ["billing/api"], retire_after_seconds: 900 },
    });
    expect(screen.queryByText("never-display")).toBeNull();
    expect(apiMock.aiQuery).not.toHaveBeenCalled();
  });

  it("opens scoped lease history without requesting access to graph or support data", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["secrets:read", "capabilities:read"], subject: "reader", tenant_id: "t1" });
    const list = "rest_list_my_dynamic_secret_leases";
    const detail = "rest_get_dynamic_secret_lease";
    const id = "lease-4b102d8f-208e-459f-9124-ae5aeb8cc1a3";
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: [list, detail] });
    const finding = {
      kind: "dynamic_secret_lease",
      finding_id: "dynamic_secret_lease:" + id,
      summary: "Removal pending",
      attributes: {
        lease_id: id,
        lease_state: "revoked",
        provider: "orders-db",
        role: "reporting",
        revocation_status: "pending",
        credential: "never-display",
        requested_by: "never-display",
      },
    };
    apiMock.callMCPTool
      .mockResolvedValueOnce({ tool: list, text: "1 record", findings: [finding], next_cursor: "remaining", truncated: true, sufficient: false })
      .mockResolvedValueOnce({ tool: list, text: "Last page", findings: [], sufficient: true })
      .mockResolvedValueOnce({
        tool: detail,
        text: "Completed",
        findings: [
          {
            ...finding,
            summary: "Completed",
            attributes: { ...finding.attributes, revocation_status: "completed", revocation_completed_at: "2026-12-19T02:23:00Z" },
          },
        ],
      });
    const user = userEvent.setup();
    renderAssistant();
    await user.click(await screen.findByRole("button", { name: "Use read-only tools" }));
    expect(screen.queryByRole("button", { name: "Ask a question" })).toBeNull();
    expect(apiMock.aiStatus).not.toHaveBeenCalled();
    expect(apiMock.enterpriseSupportStatus).not.toHaveBeenCalled();
    expect(screen.queryByText("Product help readiness is unknown")).toBeNull();
    await user.click(await screen.findByRole("button", { name: "Invoke" }));
    expect(await screen.findByText(id)).toBeInTheDocument();
    expect(screen.getByText("pending")).toBeInTheDocument();
    expect(screen.getByText("revoked")).toBeInTheDocument();
    expect(screen.queryByText("never-display")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Next page" }));
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(list, { query: { limit: "20", cursor: "remaining" } });
    await user.selectOptions(screen.getByLabelText("Tool"), detail);
    await user.type(screen.getByLabelText("Lease ID"), id);
    await user.click(screen.getByRole("button", { name: "Invoke" }));
    expect(await screen.findByText("2026-12-19T02:23:00Z")).toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(detail, { path_params: { lease_id: id } });
    expect(screen.queryByText("never-display")).toBeNull();
    expect(apiMock.aiQuery).not.toHaveBeenCalled();
  });

  it("reviews a configured lease without issuing it or returning a credential", async () => {
    const plan = "rest_preview_dynamic_secret_lease";
    const catalog = "rest_list_dynamic_secret_providers";
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: [catalog, plan] });
    apiMock.callMCPTool
      .mockResolvedValueOnce({
        tool: catalog,
        text: "1 source",
        findings: [
          {
            kind: "dynamic_secret_provider",
            finding_id: "source:1",
            summary: "Configured",
            attributes: { provider: "reporting-db", allowed_roles: "reader", maximum_ttl_seconds: "600", configuration_revision: "never-display" },
          },
        ],
      })
      .mockResolvedValueOnce({
        tool: plan,
        text: "Checked",
        findings: [
          {
            kind: "dynamic_secret_preview",
            finding_id: "preview:1",
            summary: "Checked",
            attributes: { provider: "reporting-db", role: "reader", effective_ttl_seconds: "180", request_fingerprint: "never-display" },
          },
        ],
      });
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    await user.click(await screen.findByRole("button", { name: "Invoke" }));
    expect(await screen.findByText("reporting-db")).toBeInTheDocument();
    expect(screen.getByText("reader")).toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(catalog, {});
    expect(screen.queryByText("never-display")).toBeNull();
    await user.selectOptions(screen.getByLabelText("Tool"), plan);
    await user.type(screen.getByLabelText("Source ID"), "reporting-db");
    await user.type(screen.getByLabelText("Role"), "reader");
    expect(screen.getByRole("button", { name: "Invoke" })).toBeDisabled();
    await user.type(screen.getByLabelText("Lifetime in seconds"), "180");
    await user.click(screen.getByRole("button", { name: "Invoke" }));
    expect(await screen.findByText("180")).toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(plan, { body: { provider: "reporting-db", role: "reader", ttl_seconds: 180 } });
    expect(screen.queryByText("never-display")).toBeNull();
  });

  it("keeps the failed-delivery filter across pages and preserves the notification ID as text", async () => {
    const list = "rest_list_notifications";
    const detail = "rest_get_notification";
    const id = "9007199254740993";
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: [list, detail] });
    const finding = {
      kind: "notification",
      finding_id: "notification:" + id,
      summary: "Notification " + id,
      attributes: {
        notification_id: id,
        owner_id: "team-1",
        kind: "ownership.reattestation_requested",
        delivery_status: "dead",
        failure_class: "notification_receiver_not_configured",
        attempts: "10",
        response_state: "waiting",
        owner_email: "hidden@example.test",
        last_error: "private provider error",
      },
    };
    apiMock.callMCPTool
      .mockResolvedValueOnce({ tool: list, text: "1 record", findings: [finding], next_cursor: "remaining", truncated: true, sufficient: false })
      .mockResolvedValueOnce({ tool: list, text: "Last page", findings: [], sufficient: true })
      .mockResolvedValueOnce({ tool: detail, text: finding.summary, findings: [finding] });
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    await screen.findByRole("button", { name: "Invoke" });
    const status = screen.getByLabelText("Inbox status");
    expect(screen.queryByLabelText("Subject")).toBeNull();
    await user.selectOptions(status, "dead");
    const invoke = () => user.click(screen.getByRole("button", { name: "Invoke" }));
    await invoke();
    expect(await screen.findByText(id)).toBeInTheDocument();
    expect(screen.getByText("Ownership review requested")).toBeInTheDocument();
    expect(screen.getByText("Receiver missing")).toBeInTheDocument();
    expect(screen.getByText("Awaiting a response")).toBeInTheDocument();
    expect(screen.getByText("10")).toBeInTheDocument();
    expect(screen.queryByText(/hidden@example|private provider|notification_receiver_not_configured/)).toBeNull();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(list, { query: { status: "dead", order: "desc", limit: "20" } });
    await user.click(screen.getByRole("button", { name: "Next page" }));
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(list, { query: { status: "dead", order: "desc", limit: "20", cursor: "remaining" } });
    await user.selectOptions(status, "read");
    expect(screen.queryByRole("button", { name: "Previous page" })).toBeNull();
    await user.selectOptions(screen.getByLabelText("Tool"), detail);
    expect(screen.getByRole("button", { name: "Invoke" })).toBeDisabled();
    await user.type(screen.getByLabelText("Notification ID"), id);
    await invoke();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(detail, { path_params: { id } });
    expect(await screen.findByText(id)).toBeInTheDocument();
  });

  it("explains the owner queue using visible controls and finds it by both task and server description", async () => {
    apiMock.mcpTools.mockResolvedValue({
      read_only: true,
      tools: ["rest_list_unowned_identities", "rest_list_ownership_conflicts", "extension.example"],
      descriptions: {
        rest_list_unowned_identities: "Incident response. Page with query.limit and query.cursor.",
        "extension.example": "Investigate a custom record.",
      },
    });
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    const search = await screen.findByLabelText("Find a tool");
    await user.type(search, "needs confirmation");
    expect(screen.getByLabelText("Tool")).toHaveValue("rest_list_unowned_identities");
    expect(screen.getByText(/Use Next page to review more identities/)).toBeInTheDocument();
    expect(screen.queryByText(/query\.cursor/)).not.toBeInTheDocument();
    await user.clear(search);
    await user.type(search, "incident response");
    expect(screen.getByLabelText("Tool")).toHaveValue("rest_list_unowned_identities");
    await user.clear(search);
    await user.type(search, "custom record");
    expect(screen.getByText("Investigate a custom record.")).toBeInTheDocument();
    expect(apiMock.callMCPTool).not.toHaveBeenCalled();
  });

  it.each([true, false])("only offers the exact owner route with directory access (%s)", async (allowed) => {
    const tool = "rest_list_unowned_identities";
    const owner = "Orders + Billing&kind=other";
    const permissions = ["graph:read", "access:read", ...(allowed ? ["owners:read"] : [])];
    apiMock.me.mockResolvedValue({ permissions, subject: "reader", tenant_id: "t1" });
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: [tool] });
    apiMock.callMCPTool.mockResolvedValue({
      tool,
      text: "Two identities",
      findings: [
        { finding_id: "identity:a", kind: "identity", summary: "Assigned", attributes: { owner_id: owner } },
        { finding_id: "identity:b", kind: "identity", summary: "Missing", attributes: { ownership_gap: "no_owner" } },
      ],
    });
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    await user.click(await screen.findByRole("button", { name: "Invoke" }));
    expect(await screen.findByText(owner)).toBeInTheDocument();
    const links = screen.queryAllByRole("link", { name: /^Open owner record/ });
    expect(links).toHaveLength(allowed ? 1 : 0);
    if (allowed) expect(links[0]).toHaveAttribute("href", "/owners?owner=" + encodeURIComponent(owner));
    expect(apiMock.callMCPTool).toHaveBeenCalledTimes(1);
  });

  it("distinguishes inventory from a rollback and scopes application history to the selected identity", async () => {
    const tools = ["rest_get_identity_application_view", "rest_list_identity_application_alerts", "rest_list_identity_application_approvals"];
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools });
    const evidence = (kind: string, attributes: Record<string, string>) => ({
      kind,
      finding_id: kind + ":1",
      summary: kind + " result",
      attributes: { ...attributes, destination: "hidden-private-target", requester: "hidden-private-actor" },
    });
    apiMock.callMCPTool
      .mockResolvedValueOnce({
        tool: tools[0],
        text: "Application",
        findings: [
          evidence("identity_application", {
            identity_id: "app-1",
            issuer_id: "vault-orders",
            fingerprint: "active-leaf",
            observed_fingerprint: "previous-leaf",
            matches_current: "false",
            backend_direction: "rollback",
            backend_verified: "2",
            backend_expected: "3",
            backend_state: "open",
          }),
          evidence("application_backend", { backend_id: "wrong-server", server_state: "different", observed_fingerprint: "other-leaf" }),
        ],
      })
      .mockResolvedValueOnce({ tool: tools[1], text: "0 records on this page", findings: [], next_cursor: "older", truncated: true })
      .mockResolvedValueOnce({ tool: tools[1], text: "One alert", findings: [evidence("application_alert", { notification_id: "418", status: "read" })] })
      .mockResolvedValueOnce({
        tool: tools[2],
        text: "One approval",
        findings: [evidence("application_approval", { approval_action: "issue", approval_status: "superseded", changed_fields: "issuer, profile" })],
      });
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    const run = () => user.click(screen.getByRole("button", { name: "Invoke" }));
    const enter = async () => {
      expect(await screen.findByRole("button", { name: "Invoke" })).toBeDisabled();
      await user.type(screen.getByLabelText("Identity ID"), "app-1");
      await run();
    };
    await enter();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tools[0], { path_params: { id: "app-1" } });
    expect(await screen.findByRole("link", { name: "Open this identity" })).toHaveAttribute("href", "/identities?identity=app-1");
    expect(screen.getByText("wrong-server")).toBeInTheDocument();
    expect(screen.getByText("other-leaf")).toBeInTheDocument();
    expect(screen.getByText("Different certificate")).toBeInTheDocument();
    expect(screen.getByText("Server result")).toBeInTheDocument();
    for (const value of ["vault-orders", "active-leaf", "previous-leaf", "No", "rollback", "Servers verified", "2", "Servers expected", "3", "open"])
      expect(screen.getByText(value)).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Tool"), tools[1]);
    await enter();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tools[1], { path_params: { id: "app-1" } });
    expect(screen.queryByText("wrong-server")).not.toBeInTheDocument();
    expect(await screen.findByText(/The search stopped before the oldest alerts/)).toBeInTheDocument();
    expect(screen.queryByText("No matching records were found.")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next page" }));
    expect(await screen.findByText("418")).toBeInTheDocument();
    expect(screen.getByText("Inbox status")).toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tools[1], { path_params: { id: "app-1" }, query: { cursor: "older" } });
    await user.clear(screen.getByLabelText("Identity ID"));
    expect(screen.queryByText("418")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Previous page" })).not.toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Tool"), tools[2]);
    await enter();
    expect(await screen.findByText("issuer, profile")).toBeInTheDocument();
    expect(screen.getByText("superseded")).toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tools[2], { path_params: { id: "app-1" } });
    expect(screen.queryByText(/hidden-private/)).not.toBeInTheDocument();
  });

  it("filters the current tool list and keeps the owner review evidence scoped to the selected read", async () => {
    const tools = [
      "rest_list_unowned_identities",
      "rest_get_cmdb_reconcile_schedule",
      "rest_list_ownership_conflicts",
      "rest_list_ownership_exceptions",
      "rest_get_owner",
    ];
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools, descriptions: { rest_list_unowned_identities: "Find unreviewed assignments" } });
    const evidence = (kind: string, summary: string, attributes: Record<string, string>) => ({
      finding_id: kind + ":1",
      kind,
      summary,
      attributes: { ...attributes, token_ref: "hidden-endpoint", reason: "private-reason" },
    });
    apiMock.callMCPTool
      .mockResolvedValueOnce({
        tool: tools[0],
        text: "1 row",
        next_cursor: "more",
        findings: [evidence("identity", "Identity A", { ownership_gap: "ownership_never_attested" })],
      })
      .mockResolvedValueOnce({
        tool: tools[0],
        text: "1 row",
        findings: [evidence("identity", "Identity B", { ownership_gap: "ownership_attestation_stale" })],
      })
      .mockResolvedValueOnce({
        tool: tools[1],
        text: "Directory status",
        findings: [evidence("cmdb_schedule", "Directory status", { coverage_status: "not_configured" })],
      })
      .mockResolvedValueOnce({
        tool: tools[2],
        text: "One disagreement",
        findings: [evidence("ownership_conflict", "Ownership conflict A", { field: "environment", change_refused: "true" })],
      })
      .mockResolvedValueOnce({
        tool: tools[3],
        text: "One exception",
        findings: [evidence("ownership_exception", "Exception A", { active: "false", identity_id: "alpha" })],
      })
      .mockResolvedValueOnce({ tool: tools[4], text: "Owner record 1", findings: [evidence("owner", "Owner record 1", { name: "Orders" })] });
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    await screen.findByRole("button", { name: "Invoke" });
    const search = screen.getByLabelText("Find a tool");
    await user.type(search, "Unreviewed");
    expect(screen.getAllByRole("option")).toHaveLength(1);
    expect(screen.queryByLabelText("Subject")).not.toBeInTheDocument();
    expect(apiMock.callMCPTool).not.toHaveBeenCalled();
    const run = async () => user.click(screen.getByRole("button", { name: "Invoke" }));
    await run();
    expect(await screen.findByText("Ownership has never been reviewed")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next page" }));
    expect(await screen.findByText("Ownership review is stale")).toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tools[0], { query: { cursor: "more", limit: "20" } });
    await user.type(search, "none");
    expect(screen.queryByText("Identity B")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Invoke" })).not.toBeInTheDocument();
    expect(screen.getByText("No available tools match this search.")).toBeInTheDocument();
    await user.clear(search);
    const choose = (i: number) => user.selectOptions(screen.getByLabelText("Tool"), tools[i]);
    await choose(1);
    expect(screen.queryByLabelText("Subject")).not.toBeInTheDocument();
    await run();
    expect(await screen.findByText("Not configured")).toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tools[1], {});
    await choose(2);
    await run();
    expect(await screen.findByText("Change refused")).toBeInTheDocument();
    expect(screen.getByText("environment")).toBeInTheDocument();
    await choose(3);
    expect(screen.getByRole("button", { name: "Invoke" })).toBeDisabled();
    await user.type(screen.getByLabelText("Identity ID"), "alpha");
    await run();
    expect(await screen.findByText("Exception active")).toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith(tools[3], { path_params: { id: "alpha" }, query: { limit: "20" } });
    await choose(4);
    await user.type(screen.getByLabelText("Owner ID"), "1");
    await run();
    expect(await screen.findByText("Orders")).toBeInTheDocument();
    expect(screen.getAllByText("Owner record 1")).toHaveLength(1);
    expect(screen.queryByText(/hidden-endpoint|private-reason/)).not.toBeInTheDocument();
  });

  it("pages through owner records and asks for one exact ID without revealing addresses or unsupported filters", async () => {
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: ["rest_list_owners", "rest_get_owner"] });
    const record = (name: string) => ({
      kind: "owner",
      finding_id: "owner:" + name,
      summary: "Owner record " + name,
      attributes: { name, kind: "team", ownership_current: "false", email: "never-render-this@example.test" },
    });
    apiMock.callMCPTool
      .mockResolvedValueOnce({
        tool: "rest_list_owners",
        text: "1 record on this page",
        next_cursor: "page-two",
        findings: [record("Orders")],
      })
      .mockResolvedValueOnce({
        tool: "rest_list_owners",
        text: "1 record on this page",
        findings: [record("Receipts")],
      })
      .mockResolvedValueOnce({
        tool: "rest_get_owner",
        text: "One owner",
        findings: [record("Billing")],
      });
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    const invoke = await screen.findByRole("button", { name: "Invoke" });
    expect(screen.queryByLabelText("Subject")).not.toBeInTheDocument();
    await user.click(invoke);
    expect(await screen.findByText("Orders")).toBeInTheDocument();
    expect(screen.getByText("Owner type")).toBeInTheDocument();
    expect(screen.getByText("Ownership review current")).toBeInTheDocument();
    expect(screen.queryByText(/never-render-this/)).not.toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith("rest_list_owners", { query: { limit: "20" } });
    await user.click(screen.getByRole("button", { name: "Next page" }));
    expect(await screen.findByText("Receipts")).toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith("rest_list_owners", { query: { limit: "20", cursor: "page-two" } });
    await user.selectOptions(screen.getByLabelText("Tool"), "rest_get_owner");
    expect(screen.queryByText("Receipts")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Invoke" })).toBeDisabled();
    await user.type(screen.getByLabelText("Owner ID"), "o-1");
    await user.click(screen.getByRole("button", { name: "Invoke" }));
    expect(await screen.findByText("Billing")).toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith("rest_get_owner", { path_params: { id: "o-1" } });
  });

  it("renders cited certificate fields and pages with the original search, excluding unexpected attributes", async () => {
    apiMock.mcpTools.mockResolvedValue({
      read_only: true,
      tools: ["rest_list_certificates", "rest_get_identity"],
      descriptions: { rest_list_certificates: "Search the certificate inventory." },
    });
    const page = (id: string, cursor?: string) => ({
      tool: "rest_list_certificates",
      text: "1 record on this page",
      citations: ["certificate:" + id],
      next_cursor: cursor,
      truncated: !!cursor,
      sufficient: !cursor,
      findings: [
        {
          finding_id: "certificate:" + id,
          kind: "certificate",
          summary: "Certificate inventory record " + id,
          evidence_ids: ["certificate:" + id],
          attributes: { subject: id + ".example.test", status: "revoked", serial: "07", future_raw_data: "never-render-this" },
        },
      ],
    });
    apiMock.callMCPTool.mockResolvedValueOnce(page("one", "second-page")).mockResolvedValueOnce(page("two")).mockResolvedValueOnce(page("one", "second-page"));
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    expect(await screen.findByText("Search the certificate inventory.")).toBeInTheDocument();
    const filter = screen.getByLabelText("Search certificates");
    await user.type(filter, "example.test");
    await user.click(screen.getByRole("button", { name: "Invoke" }));
    expect(await screen.findByText("one.example.test")).toBeInTheDocument();
    expect(screen.getByText("revoked")).toBeInTheDocument();
    expect(screen.getByText("07")).toBeInTheDocument();
    expect(screen.queryByText("never-render-this")).not.toBeInTheDocument();
    expect(screen.queryByText("Sufficient")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next page" }));
    expect(await screen.findByText("two.example.test")).toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith("rest_list_certificates", { query: { q: "example.test", limit: "20", cursor: "second-page" } });
    expect(screen.queryByText("one.example.test")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Previous page" }));
    expect(await screen.findByText("one.example.test")).toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith("rest_list_certificates", { query: { q: "example.test", limit: "20" } });
    await user.clear(filter);
    expect(screen.queryByText("one.example.test")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Next page" })).not.toBeInTheDocument();
  });

  it("rechecks the runtime after an unavailable tool call and stops when the server has disabled Product help", async () => {
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: ["rest_list_certificates"] });
    apiMock.callMCPTool.mockRejectedValueOnce(new ApiError(503, JSON.stringify({ detail: "AI surface is not enabled" })));
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    const submit = await screen.findByRole("button", { name: "Invoke" });
    apiMock.aiStatus.mockResolvedValueOnce({ enabled: false });
    await user.click(submit);
    expect(await screen.findByRole("heading", { name: "Product help is not available on this server" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Invoke" })).not.toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenCalledTimes(1);
  });

  it("keeps a signing outcome separate from approval, protects the key and recovers after an audit outage", async () => {
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: ["rest_get_identity_issuance_result", "rest_list_issuance_requests"] });
    apiMock.callMCPTool.mockRejectedValueOnce(new ApiError(503, JSON.stringify({ detail: "Audit temporarily unavailable" }))).mockResolvedValueOnce({
      tool: "rest_get_identity_issuance_result",
      text: "Issuance failed",
      citations: ["identity:id-1"],
      findings: [
        {
          kind: "issuance_result",
          finding_id: "result:1",
          summary: "Signing result",
          attributes: { state: "failed", attempts: "10", retry_allowed: "false", request_key: "private-request-key" },
        },
      ],
    });
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    const id = await screen.findByLabelText("Identity ID");
    await user.type(id, "id-1");
    const button = screen.getByRole("button", { name: "Invoke" });
    expect(button).toBeDisabled();
    const key = screen.getByLabelText("Original issuance request key");
    expect(key).toHaveAttribute("type", "password");
    await user.type(key, "private-request-key");
    await user.click(button);
    expect(await screen.findByRole("alert")).toHaveTextContent(/retry/i);
    expect(screen.queryByText(/Product help is not enabled/)).not.toBeInTheDocument();
    await user.click(button);
    expect(await screen.findByText("failed")).toBeInTheDocument();
    expect(screen.getByText("10")).toBeInTheDocument();
    expect(screen.queryByText("private-request-key")).not.toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith("rest_get_identity_issuance_result", {
      path_params: { id: "id-1" },
      query: { request_key: "private-request-key" },
    });
    await user.selectOptions(screen.getByLabelText("Tool"), "rest_list_issuance_requests");
    expect(screen.queryByDisplayValue("private-request-key")).not.toBeInTheDocument();
    expect(screen.queryByText("Issuance failed")).not.toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Request status"), "approved");
    apiMock.callMCPTool.mockResolvedValueOnce({
      tool: "rest_list_issuance_requests",
      text: "One request",
      findings: [
        {
          kind: "issuance_request",
          finding_id: "r1",
          summary: "Order request",
          attributes: { status: "approved", issuance_status: "issuance_failed", issuer_id: "issuer-1" },
        },
      ],
    });
    await user.click(screen.getByRole("button", { name: "Invoke" }));
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith("rest_list_issuance_requests", { query: { status: "approved" } });
    expect(await screen.findByText("issuance_failed")).toBeInTheDocument();
    expect(screen.getByText("issuer-1")).toBeInTheDocument();
  });

  it("accepts a copied SHA-256 fingerprint and never labels a receipt as sufficient evidence", async () => {
    apiMock.mcpTools.mockResolvedValue({ read_only: true, tools: ["rest_get_certificate_by_fingerprint"] });
    apiMock.callMCPTool.mockResolvedValueOnce({
      tool: "rest_get_certificate_by_fingerprint",
      text: "Only a receipt",
      citations: ["GET /certificates"],
      findings: [{ kind: "rest_response", summary: "Only a receipt" }],
    });
    const user = userEvent.setup();
    renderAssistant();
    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    const input = await screen.findByLabelText("SHA-256 fingerprint");
    const button = screen.getByRole("button", { name: "Invoke" });
    await user.click(input);
    await user.paste("AB:CD");
    expect(button).toBeDisabled();
    await user.clear(input);
    await user.paste(Array(32).fill("AB").join(":"));
    await user.click(button);
    expect(apiMock.callMCPTool).toHaveBeenLastCalledWith("rest_get_certificate_by_fingerprint", { query: { sha256: "ab".repeat(32) } });
    expect(await screen.findByText(/returned a receipt/i)).toBeInTheDocument();
    expect(screen.queryByText("Sufficient")).not.toBeInTheDocument();
  });

  it("invokes a selected read-only MCP tool and renders its citations", async () => {
    apiMock.callMCPTool.mockResolvedValue({
      tool: "credential.lookup",
      text: "Found the active payment certificate.",
      citations: ["graph#node-9"],
    });
    const user = userEvent.setup();
    renderAssistant();

    await openProductHelp(user);
    await user.click(screen.getByRole("button", { name: "Use read-only tools" }));
    expect(screen.getByText(/Tools are read-only/)).toBeInTheDocument();
    await screen.findByLabelText("Tool");
    await user.type(screen.getByLabelText("Subject"), "payments");
    await user.click(screen.getByRole("button", { name: /^Invoke$/i }));

    expect(await screen.findByText("Found the active payment certificate.")).toBeInTheDocument();
    expect(screen.getByText("graph#node-9")).toBeInTheDocument();
    expect(apiMock.callMCPTool).toHaveBeenCalledWith("credential.lookup", { subject: "payments" });
  });
});
