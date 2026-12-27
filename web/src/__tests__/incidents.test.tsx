import { asServed } from "@/test/asServed";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ApiError } from "@/lib/api";
import type { CapabilityView, CapabilityViewItem } from "@/lib/api-types.gen";
import { CapabilityFixtureProvider } from "@/lib/capabilities";
import { Incidents } from "@/pages/Incidents";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    graphBlastRadius: vi.fn(),
    incidentExecutions: vi.fn(),
    outboxReconciliationConflicts: vi.fn(),
    executeIncident: vi.fn(),
    dispatchResponseIntegrations: vi.fn(),
    createServiceNowTicket: vi.fn(),
    remediationPlaybooks: vi.fn(),
    remediationPlaybookRuns: vi.fn(),
    runRemediationPlaybook: vi.fn(),
    ownerRemediationActions: vi.fn(),
    remediationOwnerActions: vi.fn(),
    acceptOwnerRemediationAction: vi.fn(),
    fleetReissuanceRuns: vi.fn(),
    previewFleetReissuance: vi.fn(),
    startFleetReissuance: vi.fn(),
    pauseFleetReissuance: vi.fn(),
    resumeFleetReissuance: vi.fn(),
    rollbackFleetReissuance: vi.fn(),
    exportFleetReissuanceEvidence: vi.fn(),
    identities: vi.fn(),
    issuers: vi.fn(),
    caAuthorities: vi.fn(),
    agents: vi.fn(),
    connectorCatalog: vi.fn(),
    nhiInventory: vi.fn(),
  },
}));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return {
    ...actual,
    api: {
      ...actual.api,
      graphBlastRadius: apiMock.graphBlastRadius,
      incidentExecutions: apiMock.incidentExecutions,
      outboxReconciliationConflicts: apiMock.outboxReconciliationConflicts,
      executeIncident: apiMock.executeIncident,
      dispatchResponseIntegrations: apiMock.dispatchResponseIntegrations,
      createServiceNowTicket: apiMock.createServiceNowTicket,
      remediationPlaybooks: apiMock.remediationPlaybooks,
      remediationPlaybookRuns: apiMock.remediationPlaybookRuns,
      runRemediationPlaybook: apiMock.runRemediationPlaybook,
      ownerRemediationActions: apiMock.ownerRemediationActions,
      remediationOwnerActions: apiMock.remediationOwnerActions,
      acceptOwnerRemediationAction: apiMock.acceptOwnerRemediationAction,
      fleetReissuanceRuns: apiMock.fleetReissuanceRuns,
      previewFleetReissuance: apiMock.previewFleetReissuance,
      startFleetReissuance: apiMock.startFleetReissuance,
      pauseFleetReissuance: apiMock.pauseFleetReissuance,
      resumeFleetReissuance: apiMock.resumeFleetReissuance,
      rollbackFleetReissuance: apiMock.rollbackFleetReissuance,
      exportFleetReissuanceEvidence: apiMock.exportFleetReissuanceEvidence,
      identities: apiMock.identities,
      issuers: apiMock.issuers,
      caAuthorities: apiMock.caAuthorities,
      agents: apiMock.agents,
      connectorCatalog: apiMock.connectorCatalog,
      nhiInventory: apiMock.nhiInventory,
    },
  };
});

function renderIncidents(initialEntry = "/incidents") {
  return render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <Incidents />
    </MemoryRouter>,
  );
}

function capabilityItem(overrides: Partial<CapabilityViewItem>): CapabilityViewItem {
  return {
    capability_id: "F31",
    name: "Credential compromise workflow",
    purpose: "Contain and repair a compromised credential.",
    tool: "operations",
    classification: "primary",
    console_route: "/incidents",
    maturity: "partial_workflow",
    release_blocking: true,
    edition: "core",
    runtime_state: "partially_available",
    authorization_state: "partial",
    dependency_state: "documented_not_runtime_verified",
    dependencies: [],
    stages: [{ name: "execute", completion: "blocked", reason: "The runtime dependency is not configured." }],
    actions: { allowed: [], scoped: [], denied: [], unavailable: [] },
    ...overrides,
  };
}

const runtimeUnavailableDetail = "This operation is not mounted because its runtime dependency is not configured.";
const unavailableF31Operations = [
  "acceptOwnerRemediationAction",
  "dispatchResponseIntegrations",
  "listIncidentExecutions",
  "listOwnerRemediationActions",
  "listRemediationPlaybookRuns",
  "listRemediationPlaybooks",
  "runRemediationPlaybook",
];

function incidentRuntime(options: { incidentListAllowed?: boolean } = {}): CapabilityView {
  const unavailable = unavailableF31Operations
    .filter((operationId) => !(options.incidentListAllowed && operationId === "listIncidentExecutions"))
    .map((operation_id) => ({ operation_id, code: "dependency_not_configured" as const, detail: runtimeUnavailableDetail }));
  return {
    schema_version: 2,
    contract_schema_version: 3,
    enforcement_note: "The server checks every operation again when it executes.",
    license: { tier: "community", state: "community" },
    operations: [],
    items: [
      capabilityItem({
        actions: {
          allowed: ["createServiceNowTicket", "listOutboxReconciliationConflicts", ...(options.incidentListAllowed ? ["listIncidentExecutions"] : [])],
          scoped: [],
          denied: [],
          unavailable,
        },
      }),
      capabilityItem({
        capability_id: "F32",
        name: "Fleet re-issuance for CA compromise",
        runtime_state: "unavailable",
        authorization_state: "none",
        actions: {
          allowed: [],
          scoped: [],
          denied: [],
          unavailable: [{ operation_id: "listFleetReissuanceRuns", code: "dependency_not_configured", detail: runtimeUnavailableDetail }],
        },
      }),
      capabilityItem({
        capability_id: "F34",
        name: "Break-glass procedures",
        maturity: "complete_vertical_slice",
        runtime_state: "available",
        authorization_state: "full",
        dependency_state: "none",
        actions: { allowed: ["issueBreakglass", "reconcileBreakglass"], scoped: [], denied: [], unavailable: [] },
      }),
      capabilityItem({
        capability_id: "F21",
        name: "Credential graph",
        maturity: "complete_vertical_slice",
        runtime_state: "available",
        authorization_state: "full",
        dependency_state: "none",
        actions: { allowed: ["graphBlastRadius"], scoped: [], denied: [], unavailable: [] },
      }),
    ],
  };
}

function renderIncidentsWithRuntime(view: CapabilityView, initialEntry = "/incidents") {
  return render(
    <CapabilityFixtureProvider view={view}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <Incidents />
      </MemoryRouter>
    </CapabilityFixtureProvider>,
  );
}

const impact = {
  node: { id: "id:11111111-1111-1111-1111-111111111111", kind: "credential", name: "payments-api identity" },
  affected: [
    { id: "wl:payments", kind: "workload", name: "payments service" },
    { id: "res:ledger", kind: "resource", name: "ledger database" },
  ],
  by_kind: { workload: [{ id: "wl:payments", kind: "workload", name: "payments service" }], resource: [] },
};

const execution = {
  id: "22222222-2222-2222-2222-222222222222",
  tenant_id: "tenant-1",
  compromised_identity_id: "11111111-1111-1111-1111-111111111111",
  replacement_identity_id: "33333333-3333-3333-3333-333333333333",
  connector_delivery_id: "44444444-4444-4444-4444-444444444444",
  status: "executed",
  phase: "replacement_deployed_and_compromised_revoked",
  reason: "private key compromise",
  blast_radius: impact,
  revocation_status: "revocation_publish_queued",
  evidence_bundle_format: "jws",
  evidence_bundle: "sealed.audit.bundle",
  failed_targets: [],
  rollback_refs: ["identity:11111111-1111-1111-1111-111111111111", "restore previous fullchain"],
  idempotency_key: "idem-1",
  created_by: "incident-commander",
  created_at: "2026-06-20T12:00:00Z",
  updated_at: "2026-06-20T12:00:00Z",
  connector_delivery: {
    id: "44444444-4444-4444-4444-444444444444",
    tenant_id: "tenant-1",
    destination: "connector.deploy",
    connector: "nginx",
    target: "edge/prod/payments",
    status: "queued",
    attempts: 0,
    created_at: "2026-06-20T12:00:00Z",
    updated_at: "2026-06-20T12:00:00Z",
  },
};

const fleetRun = {
  id: "66666666-6666-6666-6666-666666666666",
  tenant_id: "tenant-1",
  issuer_id: "77777777-7777-7777-7777-777777777777",
  migration_run_id: "66666666-6666-6666-6666-666666666666",
  replacement_authority_id: "abababab-abab-4bab-8bab-abababababab",
  mode: "live",
  plan_digest: "d".repeat(64),
  exact_trust_store_ids: ["ts:role-agent:os"],
  exact_trust_hosts: ["role-agent"],
  candidate_trust_store_ids: ["ts:candidate:java"],
  candidate_trust_hosts: ["candidate-host"],
  status: "running",
  phase: "canary:verifying_live",
  reason: "intermediate CA private key exposure",
  batch_size: 1,
  batch_count: 2,
  next_batch_index: 1,
  connector: "nginx",
  target: "edge/prod",
  graph_impact: {
    node: { id: "iss:77777777-7777-7777-7777-777777777777", kind: "issuer", name: "compromised intermediate" },
    affected: [{ id: "id:11111111-1111-1111-1111-111111111111", kind: "credential", name: "payments-api" }],
    by_kind: { credential: [] },
  },
  affected_identity_ids: ["11111111-1111-1111-1111-111111111111", "88888888-8888-8888-8888-888888888888"],
  replacement_identity_ids: ["99999999-9999-9999-9999-999999999999", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"],
  revoked_identity_ids: [],
  connector_delivery_ids: ["bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "cccccccc-cccc-cccc-cccc-cccccccccccc"],
  batches: [
    {
      index: 1,
      status: "waiting_verification",
      identity_ids: ["11111111-1111-1111-1111-111111111111"],
      replacement_identity_ids: ["99999999-9999-9999-9999-999999999999"],
      health_gate: "replacement deployed:passed",
    },
    {
      index: 2,
      status: "planned",
      identity_ids: ["88888888-8888-8888-8888-888888888888"],
      replacement_identity_ids: ["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"],
      health_gate: "revocation published:passed",
    },
  ],
  health_gates: [
    { name: "replacement deployed", status: "passed" },
    { name: "revocation published", status: "passed" },
  ],
  failed_targets: [],
  rollback_refs: ["issuer:77777777-7777-7777-7777-777777777777", "restore previous bindings"],
  evidence_bundle_format: "",
  evidence_bundle: "",
  idempotency_key: "fleet-1",
  created_by: "incident-commander",
  created_at: "2026-06-20T12:10:00Z",
  updated_at: "2026-06-20T12:10:00Z",
  replacement_identities: [],
  connector_deliveries: [],
};

const playbooks = [
  {
    id: "identity-revoke",
    name: "Revoke identity",
    action: "revoke",
    status: "served",
    capability: "CAP-REM-01",
    summary: "Revoke an identity",
    external_effect: "revocation.publish outbox",
    required_inputs: ["target_identity_id"],
    evidence_sources: ["remediation.playbook_run.recorded event"],
  },
  {
    id: "credential-rotate",
    name: "Rotate credential",
    action: "rotate",
    status: "served",
    capability: "CAP-REM-01",
    summary: "Rotate a credential",
    external_effect: "ca.issue, connector.deploy, revocation.publish outbox",
    required_inputs: ["target_identity_id"],
    evidence_sources: ["remediation.playbook_run.recorded event"],
  },
  {
    id: "nhi-right-size",
    name: "Right-size NHI grants",
    action: "right_size",
    status: "served",
    capability: "CAP-REM-01",
    summary: "Queue least-privilege grants",
    external_effect: "connector.right_size outbox",
    required_inputs: ["inventory_id or target_identity_id"],
    evidence_sources: ["GET /api/v1/nhi/posture/overprivilege", "remediation.playbook_run.recorded event"],
  },
];

const playbookRun = {
  id: "dddddddd-dddd-dddd-dddd-dddddddddddd",
  tenant_id: "tenant-1",
  playbook_id: "nhi-right-size",
  target_identity_id: "11111111-1111-1111-1111-111111111111",
  inventory_id: "identity/11111111-1111-1111-1111-111111111111",
  status: "queued",
  phase: "right_size_connector_intent_queued",
  action: "right_size",
  reason: "right-size unused grants",
  connector: "aws-iam",
  target: "arn:aws:iam::123456789012:role/payments-bot",
  connector_delivery_id: "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
  scope_delta: {
    remove_scopes: ["secrets:write"],
    used_scopes: ["secrets:read"],
  },
  evidence_refs: ["nhi_posture:CAP-POST-01"],
  rollback_refs: ["restore iam policy version v17"],
  idempotency_key: "playbook-1",
  created_by: "incident-commander",
  created_at: "2026-06-20T12:20:00Z",
  updated_at: "2026-06-20T12:20:00Z",
  connector_delivery: {
    id: "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
    tenant_id: "tenant-1",
    destination: "connector.right_size",
    connector: "aws-iam",
    target: "arn:aws:iam::123456789012:role/payments-bot",
    status: "queued",
    attempts: 1,
    created_at: "2026-06-20T12:20:00Z",
    updated_at: "2026-06-20T12:20:00Z",
  },
};

const ownerAction = {
  id: "right-size-aWRlbnRpdHkvMTEx",
  owner_id: "owner-payments",
  owner_name: "payments-team",
  owner_email: "payments-owner@example.com",
  inventory_id: "identity/11111111-1111-1111-1111-111111111111",
  target_identity_id: "11111111-1111-1111-1111-111111111111",
  display_name: "payments-owner-bot",
  kind: "service_account",
  source: "managed",
  playbook_id: "nhi-right-size",
  action: "right_size",
  status: "open",
  severity: "high",
  risk_score: 82,
  connector: "aws-iam",
  target: "arn:aws:iam::123456789012:role/payments-bot",
  reason: "incident operator accepted least-privilege right-size remediation",
  recommendation: "Remove unused admin grants and keep observed read scope.",
  remove_scopes: ["admin:*", "secrets:write"],
  recommended_scopes: ["secrets:read"],
  evidence_refs: ["nhi_posture:CAP-POST-01"],
  rollback_ref: "restore prior grants admin:*,secrets:write",
};

const ownerRemediationRun = {
  capability: "CAP-REM-02",
  status: "accepted",
  action: {
    ...ownerAction,
    status: "accepted",
    remediation_run_id: playbookRun.id,
    connector_delivery_id: "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
  },
  remediation_run: playbookRun,
};

const responseDispatch = {
  id: "99999999-1111-2222-3333-444444444444",
  tenant_id: "tenant-1",
  status: "queued",
  idempotency_key: "response-event-1",
  created_at: "2026-06-20T12:30:00Z",
  destinations: [
    { id: "splunk", provider: "splunk", destination: "response.splunk", status: "queued", outbox_id: 71, idempotency_key: "response-event-1:splunk" },
    { id: "jira", provider: "jira", destination: "response.jira", status: "queued", outbox_id: 72, idempotency_key: "response-event-1:jira" },
    { id: "slack", provider: "slack", destination: "notification.response", status: "queued", outbox_id: 73, idempotency_key: "response-event-1:slack" },
    {
      id: "servicenow",
      provider: "servicenow",
      destination: "itsm.servicenow",
      status: "queued",
      outbox_id: 74,
      idempotency_key: "response-event-1:servicenow",
    },
  ],
};

// seedIncidentResponseMocks gives every served route the incidents page reads
// its fixture. Each describe seeds it before each test, so a test passes alone,
// in any order, without leaning on another describe's setup (WEB-O1).
function seedIncidentResponseMocks() {
  apiMock.graphBlastRadius.mockReset().mockResolvedValue(impact);
  apiMock.incidentExecutions.mockReset().mockResolvedValue({ items: [execution] });
  apiMock.outboxReconciliationConflicts.mockReset().mockResolvedValue({
    guidance: "Keep the historical command and issue the intended command with a new unique idempotency key.",
    items: [
      {
        id: "outbox-reconciliation-conflict:kzjS2DNXhPcrCgxJlvk7We",
        tenant_id: "tenant-1",
        source_event_id: "kzjS2DNXhPcrCgxJlvk7We",
        source_event_sequence: 267,
        source_event_type: "identity.deployed",
        idempotency_key: "transition:demo-seed-v1:identity-warehouse-mtls-deploy",
        existing_outbox_id: 15,
        existing_destination: "connector.deploy",
        existing_effect_lane: "connector.deploy:identity:5481474d-7a8b-440a-a7df-fca7c8311dd0",
        existing_payload_sha256: "a".repeat(64),
        candidate_destination: "connector.deploy",
        candidate_effect_lane: "connector.deploy:identity:6ced6b6d-3777-44a8-a60f-40db05af7741",
        candidate_payload_sha256: "b".repeat(64),
        candidate_required_agent_role: "control_plane",
        reason: "receiver idempotency key is already bound to a different immutable command",
        status: "quarantined",
        detected_at: "2026-08-09T13:51:41Z",
      },
    ],
  });
  apiMock.executeIncident.mockReset().mockResolvedValue(execution);
  // DA-10 rosters (C-P1): pickers are fed from the same inventory the rest
  // of the console loads; defaults keep pre-picker tests behaviorally identical.
  apiMock.identities.mockReset().mockResolvedValue([
    {
      id: "11111111-1111-1111-1111-111111111111",
      name: "payments-api",
      kind: "x509_certificate",
      status: "issued",
      issuer_id: "77777777-7777-7777-7777-777777777777",
    },
    { id: "55555555-5555-5555-5555-555555555555", name: "billing-bot", kind: "workload_identity", status: "issued" },
  ]);
  apiMock.issuers.mockReset().mockResolvedValue([{ id: "77777777-7777-7777-7777-777777777777", name: "compromised intermediate", kind: "x509_ca" }]);
  apiMock.caAuthorities.mockReset().mockResolvedValue({
    items: [{ id: "abababab-abab-4bab-8bab-abababababab", common_name: "clean replacement CA", kind: "intermediate", status: "active" }],
  });
  apiMock.agents
    .mockReset()
    .mockResolvedValue([{ id: "12121212-1212-4212-8212-121212121212", name: "role-agent", status: "active", presence: { state: "online" } }]);
  apiMock.connectorCatalog.mockReset().mockResolvedValue({
    items: [
      { name: "nginx", kind: "webserver", delivery_mode: "push", rollback: "restore previous bundle" },
      { name: "aws-iam", kind: "cloud", delivery_mode: "api", rollback: "restore previous policy" },
    ],
  });
  apiMock.nhiInventory.mockReset().mockResolvedValue({
    generated_at: "2026-06-20T12:00:00Z",
    items: [{ id: "nhi-payments-bot", display_name: "payments bot", kind: "secret", created_at: "2026-06-01T00:00:00Z", metadata: {} }],
    summary: {},
    coverage: [],
  });
  apiMock.remediationPlaybooks
    .mockReset()
    .mockResolvedValue({ capability: "CAP-REM-01", status: "served", generated_at: "2026-06-20T12:00:00Z", items: playbooks });
  apiMock.remediationPlaybookRuns.mockReset().mockResolvedValue({ items: [playbookRun] });
  apiMock.runRemediationPlaybook.mockReset().mockResolvedValue(playbookRun);
  apiMock.ownerRemediationActions.mockReset().mockResolvedValue({
    capability: "CAP-REM-02",
    status: "served",
    generated_at: "2026-06-20T12:25:00Z",
    summary: { total: 1, open: 1, accepted: 0, critical: 0, high: 1, medium: 0, low: 0 },
    items: [ownerAction],
    evidence_refs: ["GET /api/v1/nhi/posture/overprivilege", "remediation.playbook_run.recorded"],
  });
  apiMock.remediationOwnerActions.mockReset().mockResolvedValue({
    capability: "CAP-REM-02",
    status: "served",
    generated_at: "2026-06-20T12:25:00Z",
    summary: { total: 1, open: 1, accepted: 0, critical: 0, high: 1, medium: 0, low: 0 },
    items: [ownerAction],
    evidence_refs: ["GET /api/v1/nhi/posture/overprivilege", "remediation.playbook_run.recorded"],
  });
  apiMock.acceptOwnerRemediationAction.mockReset().mockResolvedValue(ownerRemediationRun);
  apiMock.dispatchResponseIntegrations.mockReset().mockResolvedValue(responseDispatch);
  apiMock.fleetReissuanceRuns.mockReset().mockResolvedValue({ items: [fleetRun] });
  apiMock.previewFleetReissuance.mockReset().mockResolvedValue({
    capability: "F32",
    ready: true,
    effect_free: true,
    blockers: [],
    exact_trust_store_ids: ["trust-store-1"],
    exact_trust_hosts: ["host-1"],
    candidate_trust_store_ids: [],
    candidate_trust_hosts: [],
    affected_identity_ids: ["11111111-1111-1111-1111-111111111111"],
    outside_calls: [],
    signer_calls: 0,
    durable_writes: [],
  });
  apiMock.startFleetReissuance.mockReset().mockResolvedValue(fleetRun);
  apiMock.pauseFleetReissuance.mockReset().mockResolvedValue({ ...fleetRun, status: "paused", phase: "operator_paused" });
  apiMock.resumeFleetReissuance.mockReset().mockResolvedValue({ ...fleetRun, status: "running", phase: "batch_resumed" });
  apiMock.rollbackFleetReissuance.mockReset().mockResolvedValue({
    ...fleetRun,
    status: "rolled_back",
    phase: "failed_cohort_rolled_back",
    rollback_refs: [...fleetRun.rollback_refs, "restore previous credential bindings"],
    evidence_bundle_format: "jws",
    evidence_bundle: "fleet.audit.bundle",
  });
  apiMock.exportFleetReissuanceEvidence.mockReset().mockResolvedValue(
    asServed({
      run_id: fleetRun.id,
      evidence_bundle_format: "jws",
      evidence_bundle: "fleet.audit.bundle",
      rollback_refs: fleetRun.rollback_refs,
      failed_targets: fleetRun.failed_targets,
      exported_at: fleetRun.updated_at,
    }),
  );
  apiMock.createServiceNowTicket.mockReset().mockResolvedValue({
    id: "55555555-5555-5555-5555-555555555555",
    tenant_id: "tenant-1",
    provider: "servicenow",
    destination: "itsm.servicenow",
    table: "incident",
    status: "queued",
    outbox_id: 42,
    idempotency_key: "evt-555",
    created_at: "2026-06-20T12:05:00Z",
  });
}

describe("incident response served execution surface", () => {
  beforeEach(seedIncidentResponseMocks);

  it("opens with the decision-first Security incidents contract", async () => {
    const user = userEvent.setup();
    renderIncidents();

    expect(screen.getByRole("heading", { name: "Security incidents" })).toBeInTheDocument();
    expect(screen.getByText("What is happening, what is affected, and how to contain it.")).toBeInTheDocument();

    const operate = screen.getByTestId("page-depth-operate");
    const actions = within(operate).getAllByRole("button");
    expect(actions).toHaveLength(1);
    expect(actions[0]).toHaveAccessibleName("Continue response");

    expect(screen.getByRole("heading", { name: "What is happening" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "What is affected" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "How to contain it" })).toBeInTheDocument();
    expect(await screen.findByText("Queue loaded", { exact: true })).toBeInTheDocument();
    expect(screen.queryByText("served", { exact: true })).not.toBeInTheDocument();
    expect(screen.getByText(/event timeline, blast-radius evidence, approval records, replacement and recovery state/i)).toBeInTheDocument();

    await user.click(actions[0]);
    expect(screen.getByRole("tab", { name: "Execute response" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByLabelText("Affected identity")).toHaveFocus();
  });

  it("starts a response when there is no response to continue", async () => {
    apiMock.incidentExecutions.mockResolvedValueOnce({ items: [] });
    apiMock.fleetReissuanceRuns.mockResolvedValueOnce({ items: [] });
    renderIncidents();

    expect(await screen.findByRole("button", { name: "Start response" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Continue response" })).not.toBeInTheDocument();
  });

  it("does not call unavailable incident feeds or turn expected absence into a page failure", async () => {
    const user = userEvent.setup();
    renderIncidentsWithRuntime(incidentRuntime());

    expect(await screen.findByText("No incident response is active.")).toBeInTheDocument();
    expect(screen.queryByText("Incident evidence could not be loaded.")).not.toBeInTheDocument();
    expect(apiMock.incidentExecutions).not.toHaveBeenCalled();
    expect(apiMock.fleetReissuanceRuns).not.toHaveBeenCalled();
    expect(apiMock.remediationPlaybooks).not.toHaveBeenCalled();
    expect(apiMock.remediationPlaybookRuns).not.toHaveBeenCalled();
    expect(apiMock.ownerRemediationActions).not.toHaveBeenCalled();
    expect(apiMock.remediationOwnerActions).not.toHaveBeenCalled();

    await user.click(screen.getByRole("tab", { name: "Remediation" }));
    const remediation = document.getElementById("incidents-panel-remediation");
    expect(remediation).not.toBeNull();
    expect(within(remediation as HTMLElement).getByRole("button", { name: "Run right-size" })).toBeDisabled();
    expect(within(remediation as HTMLElement).getByText(runtimeUnavailableDetail)).toBeInTheDocument();
    expect(screen.queryByText("Loading owner remediation actions...")).not.toBeInTheDocument();

    await user.click(screen.getByRole("tab", { name: "Integrations" }));
    expect(screen.getByRole("button", { name: "Dispatch response" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Queue ServiceNow ticket" })).toBeEnabled();
  });

  it("still surfaces an unexpected failure from an operation the server called runnable", async () => {
    apiMock.incidentExecutions.mockRejectedValueOnce(new ApiError(503, JSON.stringify({ detail: "incident ledger is rebuilding" })));
    renderIncidentsWithRuntime(incidentRuntime({ incidentListAllowed: true }));

    expect(await screen.findByText("Incident evidence could not be loaded.")).toBeInTheDocument();
    expect(screen.getByText(/incident ledger is rebuilding/i)).toBeInTheDocument();
    expect(apiMock.incidentExecutions).toHaveBeenCalledWith({ limit: 10 });
    expect(apiMock.fleetReissuanceRuns).not.toHaveBeenCalled();
  });

  it("opens on execution evidence and gives every response workflow a stable tab", async () => {
    const user = userEvent.setup();
    renderIncidents();

    expect(await screen.findByRole("tab", { name: "Timeline & evidence" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("heading", { name: "Situation now" })).toBeInTheDocument();
    expect(document.getElementById("incidents-panel-overview")).not.toHaveClass("hidden");
    expect(document.getElementById("incidents-panel-integrations")).toHaveClass("hidden");

    await user.click(screen.getByRole("tab", { name: "Integrations" }));
    expect(screen.getByRole("tab", { name: "Integrations" })).toHaveAttribute("aria-selected", "true");
    expect(document.getElementById("incidents-panel-overview")).toHaveClass("hidden");
    expect(document.getElementById("incidents-panel-integrations")).not.toHaveClass("hidden");
  });

  it("shows fail-closed receiver-command recovery evidence without executable payloads", async () => {
    renderIncidents();

    expect(await screen.findByRole("heading", { name: "Recovery" })).toBeInTheDocument();
    expect(screen.getByText("kzjS2DNXhPcrCgxJlvk7We")).toBeInTheDocument();
    expect(screen.getByText("transition:demo-seed-v1:identity-warehouse-mtls-deploy")).toBeInTheDocument();
    expect(screen.getByText("a".repeat(64))).toBeInTheDocument();
    expect(screen.getByText("b".repeat(64))).toBeInTheDocument();
    expect(screen.getByText(/new unique idempotency key/i)).toBeInTheDocument();
    const recovery = screen.getByRole("heading", { name: "Recovery" }).closest("section");
    expect(recovery).not.toBeNull();
    expect(within(recovery as HTMLElement).queryByText(/"identity_id"/)).not.toBeInTheDocument();
    expect(within(recovery as HTMLElement).queryByText(/"from":"issued"/)).not.toBeInTheDocument();
  });

  it("opens an explicit compromised-identity deep link on the execution workspace", async () => {
    renderIncidents("/incidents?identity=11111111-1111-1111-1111-111111111111");

    expect(await screen.findByRole("tab", { name: "Execute response" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByLabelText("Affected identity")).toHaveValue("11111111-1111-1111-1111-111111111111");
  });

  it("loads historical execution evidence and routes new response through the gated H2 planner", async () => {
    const user = userEvent.setup();
    renderIncidents();

    expect(screen.getByRole("heading", { name: "Security incidents" })).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Execution evidence" })).toBeInTheDocument();
    expect(screen.getByText("Every response leaves a tamper-evident record of what changed, what was delivered, and what can be undone.")).toBeInTheDocument();
    expect(screen.queryByText(/projected event-sourced evidence pack/i)).not.toBeInTheDocument();
    expect((await screen.findAllByText("22222222-2222-2222-2222-222222222222")).length).toBeGreaterThanOrEqual(2);
    await user.click(screen.getByText("View exact response state"));
    expect(screen.getByRole("heading", { name: "Event timeline" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Evidence and approvals" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Replacement and recovery" })).toBeInTheDocument();
    expect(screen.getByText("No approval record is attached. Response actor: incident-commander.")).toBeInTheDocument();
    expect(screen.getByText(/restore previous fullchain/)).toBeInTheDocument();
    expect(screen.getByText(/Direct single-identity mutation is retired/i)).toBeInTheDocument();

    await user.type(screen.getByLabelText("Affected identity"), "11111111-1111-1111-1111-111111111111");
    await user.clear(screen.getAllByLabelText("What happened")[0]);
    await user.type(screen.getAllByLabelText("What happened")[0], "key export detected");
    await user.click(screen.getByRole("button", { name: "Preview blast radius" }));

    await waitFor(() => expect(apiMock.graphBlastRadius).toHaveBeenCalledWith("id:11111111-1111-1111-1111-111111111111"));
    expect(await screen.findByRole("heading", { name: "Blast-radius snapshot" })).toBeInTheDocument();
    expect(screen.getByText("payments service")).toBeInTheDocument();

    expect(apiMock.executeIncident).not.toHaveBeenCalled();
    expect((await screen.findAllByText("queued")).length).toBeGreaterThan(0);
    expect(screen.getAllByText("jws").length).toBeGreaterThan(0);
    expect(screen.getAllByText("sealed.audit.bundle").length).toBeGreaterThanOrEqual(2);

    await user.type(screen.getAllByLabelText("ServiceNow instance")[1], "http://servicenow.test");
    await user.type(screen.getByLabelText("Ticket summary"), "Rotate exposed TLS private key");
    await user.click(screen.getByRole("button", { name: "Queue ServiceNow ticket" }));

    await waitFor(() =>
      expect(apiMock.createServiceNowTicket).toHaveBeenCalledWith({
        instance_url: "http://servicenow.test",
        table: "incident",
        token_ref: "servicenow-ticket-token",
        short_description: "Rotate exposed TLS private key",
        description: "",
        category: "security",
        urgency: "2",
        impact: "2",
        correlation_id: "",
      }),
    );
    expect(await screen.findByText("ServiceNow ticket queued")).toBeInTheDocument();
    expect(screen.getByText("55555555-5555-5555-5555-555555555555")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Plan Fleet re-issuance" }));
    expect(screen.getByRole("tab", { name: "Fleet & break-glass" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getAllByLabelText("What happened")[1]).toHaveValue("key export detected");
  });

  it("dispatches served SIEM SOAR chat and ITSM response integrations", async () => {
    const user = userEvent.setup();
    renderIncidents();

    expect(await screen.findByRole("heading", { name: "SIEM / SOAR / ITSM dispatch" })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Response title"), { target: { value: "Contain compromised payments credential" } });
    fireEvent.change(screen.getByLabelText("Response summary"), { target: { value: "Rotate, revoke, page responders, and open investigation." } });
    fireEvent.change(screen.getAllByLabelText("Correlation ID")[0], { target: { value: "INC-2026-1001" } });
    fireEvent.change(screen.getByLabelText("Evidence references"), { target: { value: "incident/exec-1, audit/event-2" } });
    fireEvent.change(screen.getByLabelText("Splunk HEC endpoint"), { target: { value: "https://splunk.example/services/collector" } });
    fireEvent.change(screen.getByLabelText("Jira endpoint"), { target: { value: "https://jira.example" } });
    fireEvent.change(screen.getByLabelText("Jira project"), { target: { value: "SEC" } });
    fireEvent.change(screen.getAllByLabelText("ServiceNow instance")[0], { target: { value: "https://now.example" } });
    await user.click(screen.getByRole("button", { name: "Dispatch response" }));

    await waitFor(() =>
      expect(apiMock.dispatchResponseIntegrations).toHaveBeenCalledWith({
        title: "Contain compromised payments credential",
        summary: "Rotate, revoke, page responders, and open investigation.",
        severity: "critical",
        correlation_id: "INC-2026-1001",
        evidence_refs: ["incident/exec-1", "audit/event-2"],
        destinations: [
          { id: "splunk", provider: "splunk", endpoint_url: "https://splunk.example/services/collector", token_ref: "splunk-response-token" },
          {
            id: "jira",
            provider: "jira",
            endpoint_url: "https://jira.example",
            project_key: "SEC",
            issue_type: "Task",
            token_ref: "jira-response-token",
          },
          { id: "slack", provider: "slack", channel: "security-incidents" },
          { id: "servicenow", provider: "servicenow", instance_url: "https://now.example", table: "incident", token_ref: "servicenow-response-token" },
        ],
      }),
    );
    expect(await screen.findByText("Response dispatch queued")).toBeInTheDocument();
    expect(screen.getByText("response.splunk")).toBeInTheDocument();
    expect(screen.getByText("response.jira")).toBeInTheDocument();
    expect(screen.getByText("notification.response")).toBeInTheDocument();
    expect(screen.getByText("itsm.servicenow")).toBeInTheDocument();
  });

  it("runs a served NHI right-size remediation playbook", async () => {
    const user = userEvent.setup();
    renderIncidents();

    expect(await screen.findByRole("heading", { name: "Automated remediation playbooks" })).toBeInTheDocument();
    expect(screen.getByText("Right-size NHI grants")).toBeInTheDocument();
    expect(await screen.findByText("dddddddd-dddd-dddd-dddd-dddddddddddd")).toBeInTheDocument();

    await user.type(screen.getByLabelText("Target identity"), "11111111-1111-1111-1111-111111111111");
    await user.clear(screen.getByLabelText("Playbook delivery method"));
    await user.type(screen.getByLabelText("Playbook delivery method"), "aws-iam");
    expect(screen.getByText("The entitlement target comes from the current over-privilege finding.")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Remove scopes"), "secrets:write");
    await user.type(screen.getByLabelText("Playbook rollback instructions"), "restore iam policy version v17");
    await user.click(screen.getByRole("button", { name: "Run right-size" }));

    await waitFor(() =>
      expect(apiMock.runRemediationPlaybook).toHaveBeenCalledWith("nhi-right-size", {
        target_identity_id: "11111111-1111-1111-1111-111111111111",
        inventory_id: "",
        reason: "right-size unused grants",
        connector: "aws-iam",
        target: "",
        remove_scopes: ["secrets:write"],
        recommended_scopes: [],
        rollback_ref: "restore iam policy version v17",
      }),
    );
    expect(await screen.findByText("Playbook run recorded")).toBeInTheDocument();
    expect(screen.getAllByText("connector.right_size").length).toBeGreaterThan(0);
  });

  it("accepts a served owner remediation action as an incident operator", async () => {
    const user = userEvent.setup();
    renderIncidents();

    const ownerHeading = await screen.findByRole("heading", { name: "Owner remediation" });
    const ownerSection = ownerHeading.closest("section");
    expect(ownerSection).not.toBeNull();
    const ownerWorkspace = within(ownerSection as HTMLElement);
    expect(ownerWorkspace.getByText("payments-owner-bot")).toBeInTheDocument();
    expect(ownerWorkspace.getByText("1 open / 0 accepted")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Accept" }));

    await waitFor(() =>
      expect(apiMock.acceptOwnerRemediationAction).toHaveBeenCalledWith(ownerAction.id, {
        reason: "incident operator accepted least-privilege right-size remediation",
        connector: "aws-iam",
        target: "arn:aws:iam::123456789012:role/payments-bot",
        remove_scopes: ["admin:*", "secrets:write"],
        recommended_scopes: ["secrets:read"],
        rollback_ref: "restore prior grants admin:*,secrets:write",
      }),
    );
    expect(await screen.findByText("Owner remediation recorded")).toBeInTheDocument();
    expect(screen.getByText("0 open / 1 accepted")).toBeInTheDocument();
  });

  it("shows a terminal fleet run as one completed batch rather than the next batch index", async () => {
    apiMock.fleetReissuanceRuns.mockResolvedValue({
      items: [
        {
          ...fleetRun,
          status: "executed",
          phase: "fleet_reissued_verified_and_predecessors_revoked",
          batch_count: 1,
          next_batch_index: 2,
          batches: [{ ...fleetRun.batches[0], status: "verified" }],
        },
      ],
    });
    renderIncidents("/incidents?tab=fleet");
    expect(await screen.findByText("Batches 1/1")).toBeInTheDocument();
    expect(screen.queryByText("Batches 2/1")).not.toBeInTheDocument();
  });

  it("runs fleet reissuance actions and keeps break-glass in help", async () => {
    apiMock.graphBlastRadius.mockRejectedValueOnce(new ApiError(503, JSON.stringify({ detail: "graph projection is rebuilding" })));
    const user = userEvent.setup();
    renderIncidents();

    await user.type(await screen.findByLabelText("Affected identity"), "11111111-1111-1111-1111-111111111111");
    await user.click(screen.getByRole("button", { name: "Preview blast radius" }));

    expect(await screen.findByText(/graph projection is rebuilding/)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Fleet re-issuance" })).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Fleet reissuance runs" })).toBeInTheDocument();
    expect(screen.getByText("66666666-6666-6666-6666-666666666666")).toBeInTheDocument();
    expect(screen.getByText("2 affected")).toBeInTheDocument();
    expect(screen.getByText("Batches 0/2")).toBeInTheDocument();
    expect(screen.getByText(/1 trust stores across 1 hosts/)).toBeInTheDocument();
    expect(screen.getByText(/1 Candidate CA fingerprint · Not verified/)).toBeInTheDocument();
    const fleetPanel = document.getElementById("incidents-panel-fleet");
    expect(fleetPanel).not.toBeNull();
    const fleetWorkspace = within(fleetPanel as HTMLElement);
    await fleetWorkspace.findByRole("option", { name: /compromised intermediate/ });
    await user.selectOptions(fleetWorkspace.getByRole("combobox", { name: "Compromised issuer" }), "77777777-7777-7777-7777-777777777777");
    await user.selectOptions(fleetWorkspace.getByRole("combobox", { name: "Replacement CA authority" }), "abababab-abab-4bab-8bab-abababababab");
    await user.clear(fleetWorkspace.getByLabelText("Rollback instructions"));
    await user.type(fleetWorkspace.getByLabelText("Rollback instructions"), "restore previous bindings");
    await user.click(fleetWorkspace.getByRole("button", { name: "Build migration waves" }));
    await user.selectOptions(fleetWorkspace.getByRole("combobox", { name: "Identity" }), "11111111-1111-1111-1111-111111111111");
    await user.selectOptions(fleetWorkspace.getByRole("combobox", { name: "Agent" }), "12121212-1212-4212-8212-121212121212");
    const cohorts = [
      {
        id: "canary",
        ordinal: 1,
        members: [
          {
            identity_id: "11111111-1111-1111-1111-111111111111",
            agent_id: "12121212-1212-4212-8212-121212121212",
            trust_anchor_path: "/etc/trstctl/next-root.pem",
          },
        ],
      },
    ];
    await user.click(fleetWorkspace.getByRole("button", { name: "Review fleet run" }));
    await waitFor(() => expect(fleetWorkspace.getByRole("button", { name: "Start fleet run" })).toBeEnabled());
    await user.click(fleetWorkspace.getByRole("button", { name: "Start fleet run" }));
    expect(apiMock.previewFleetReissuance).toHaveBeenCalledWith(expect.objectContaining({ issuer_id: "77777777-7777-7777-7777-777777777777" }));
    await waitFor(() =>
      expect(apiMock.startFleetReissuance).toHaveBeenCalledWith(
        expect.objectContaining({
          issuer_id: "77777777-7777-7777-7777-777777777777",
          replacement_authority_id: "abababab-abab-4bab-8bab-abababababab",
          mode: "live",
          cohorts,
          rollback_ref: "restore previous bindings",
        }),
      ),
    );
    expect(await screen.findByText("Fleet run recorded")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Pause fleet run 66666666" }));
    await waitFor(() => expect(apiMock.pauseFleetReissuance).toHaveBeenCalledWith(fleetRun.id, { reason: "operator pause" }));
    await user.click(screen.getByRole("button", { name: "Resume fleet run 66666666" }));
    await waitFor(() => expect(apiMock.resumeFleetReissuance).toHaveBeenCalledWith(fleetRun.id, { reason: "operator resume" }));
    await user.click(screen.getByRole("button", { name: "Rollback fleet run 66666666" }));
    await waitFor(() =>
      expect(apiMock.rollbackFleetReissuance).toHaveBeenCalledWith(fleetRun.id, {
        reason: "operator rollback",
        rollback_ref: "restore previous credential bindings",
      }),
    );
    expect(await screen.findByText("Fleet evidence exported")).toBeInTheDocument();
    class DownloadURL extends URL {
      static createObjectURL = vi.fn((blob: Blob) => {
        void blob;
        return "blob:fleet-evidence";
      });
      static revokeObjectURL = vi.fn();
    }
    vi.stubGlobal("URL", DownloadURL);
    let downloadedName = "";
    const anchorClick = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      downloadedName = this.download;
    });
    try {
      await user.click(screen.getByRole("button", { name: "Export fleet run 66666666 evidence" }));
      await waitFor(() => expect(apiMock.exportFleetReissuanceEvidence).toHaveBeenCalledWith(fleetRun.id));
      await waitFor(() => expect(screen.getAllByText("fleet.audit.bundle").length).toBeGreaterThan(0));
      expect(downloadedName).toBe(`trstctl-fleet-evidence-${fleetRun.id}.json`);
      const exported = DownloadURL.createObjectURL.mock.calls[0]?.[0];
      expect(exported).toBeInstanceOf(Blob);
      const exportedText = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result));
        reader.onerror = () => reject(reader.error);
        reader.readAsText(exported!);
      });
      expect(JSON.parse(exportedText)).toMatchObject({ run_id: fleetRun.id, evidence_bundle: "fleet.audit.bundle" });
      apiMock.exportFleetReissuanceEvidence.mockResolvedValueOnce(
        asServed({
          run_id: "another-run",
          evidence_bundle_format: "jws",
          evidence_bundle: "different.audit.bundle",
          rollback_refs: [],
          exported_at: fleetRun.updated_at,
        }),
      );
      await user.click(screen.getByRole("button", { name: "Export fleet run 66666666 evidence" }));
      expect(await screen.findByText(/does not match this signed fleet run/)).toBeInTheDocument();
      expect(DownloadURL.createObjectURL).toHaveBeenCalledTimes(1);
    } finally {
      anchorClick.mockRestore();
      vi.unstubAllGlobals();
    }
    expect(screen.queryByRole("heading", { name: "Break-glass procedures" })).not.toBeInTheDocument();

    const opener = screen.getByRole("button", { name: "Break-glass help" });
    await user.click(opener);

    const dialog = screen.getByRole("dialog", { name: "Break-glass help" });
    const close = within(dialog).getByRole("button", { name: "Close help" });
    expect(close).toHaveFocus();
    await user.tab();
    expect(close).toHaveFocus();
    expect(dialog).toHaveTextContent(/emergency declaration/i);
    expect(dialog).toHaveTextContent(/quorum approval/i);
    expect(dialog).toHaveTextContent(/offline issue/i);
    expect(dialog).toHaveTextContent(/post-incident checklist/i);

    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "Break-glass help" })).not.toBeInTheDocument();
    expect(opener).toHaveFocus();
  });
});

// ------------------------------------------------------------------ C-P1 ----
// DA-10: incident intake stops taking raw UUIDs on faith. Identity fields are
// datalist pickers fed from the served identity roster (DESIGN rule 13), the
// the remaining playbook delivery-method field offers the served connector vocabulary, and the
// inventory field offers the NHI inventory — while free typing keeps working
// so operators and fixtures can still paste ids directly.

describe("incident intake pickers (C-P1 / DA-10)", () => {
  beforeEach(seedIncidentResponseMocks);

  function datalistFor(input: HTMLElement): HTMLDataListElement {
    const listId = input.getAttribute("list");
    expect(listId, "input should reference a datalist").toBeTruthy();
    const list = document.getElementById(listId as string);
    expect(list, `datalist #${listId} should exist`).toBeInstanceOf(HTMLDataListElement);
    return list as HTMLDataListElement;
  }

  function optionValues(list: HTMLDataListElement): string[] {
    return Array.from(list.querySelectorAll("option")).map((option) => option.value);
  }

  function optionLabels(list: HTMLDataListElement): string[] {
    return Array.from(list.querySelectorAll("option")).map((option) => option.getAttribute("label") ?? "");
  }

  it("feeds the affected-identity field from the served identity roster", async () => {
    renderIncidents();
    const input = await screen.findByLabelText("Affected identity");
    await waitFor(() => expect(optionValues(datalistFor(input))).toContain("11111111-1111-1111-1111-111111111111"));
    const list = datalistFor(input);
    expect(optionValues(list)).toContain("55555555-5555-5555-5555-555555555555");
    // Options carry the name (as the label attribute, so the wrapping <label>'s
    // accessible name stays clean) — the operator picks by name, not by UUID.
    expect(optionLabels(list).join(" ")).toMatch(/payments-api/);
    expect(optionLabels(list).join(" ")).toMatch(/billing-bot/);
  });

  it("feeds the playbook target-identity field from the same roster", async () => {
    renderIncidents();
    const input = await screen.findByLabelText("Target identity");
    await waitFor(() => expect(optionValues(datalistFor(input))).toContain("11111111-1111-1111-1111-111111111111"));
  });

  it("offers the served connector vocabulary on the remaining playbook delivery method", async () => {
    renderIncidents();
    const playbook = await screen.findByLabelText("Playbook delivery method");
    await waitFor(() => expect(optionValues(datalistFor(playbook))).toEqual(expect.arrayContaining(["nginx", "aws-iam"])));
  });

  it("offers the NHI inventory on the inventory field", async () => {
    renderIncidents();
    const input = await screen.findByLabelText("Inventory ID");
    await waitFor(() => expect(optionValues(datalistFor(input))).toContain("nhi-payments-bot"));
    expect(optionLabels(datalistFor(input)).join(" ")).toMatch(/payments bot/);
  });

  it("keeps free-typed identity ids working end-to-end", async () => {
    const user = userEvent.setup();
    renderIncidents();
    await user.type(await screen.findByLabelText("Affected identity"), "deaddead-dead-dead-dead-deaddeaddead");
    await user.click(screen.getByRole("button", { name: "Plan Fleet re-issuance" }));
    expect(screen.getByRole("tab", { name: "Fleet & break-glass" })).toHaveAttribute("aria-selected", "true");
    expect(apiMock.executeIncident).not.toHaveBeenCalled();
  });

  it("degrades to plain inputs when the rosters are unavailable", async () => {
    apiMock.identities.mockRejectedValue(new ApiError(500, "boom"));
    apiMock.connectorCatalog.mockRejectedValue(new ApiError(500, "boom"));
    apiMock.nhiInventory.mockRejectedValue(new ApiError(500, "boom"));
    renderIncidents();
    const input = await screen.findByLabelText("Affected identity");
    // Roster failure must not break intake: the field still accepts input.
    await waitFor(() => expect(optionValues(datalistFor(input))).toEqual([]));
  });
});
