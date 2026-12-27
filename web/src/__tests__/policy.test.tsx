import { asServed } from "@/test/asServed";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { Policy } from "@/pages/Policy";
import type { AccessChangeRequest, ComplianceEvidencePack, PolicyVersion } from "@/lib/api";
import { repeatedRegionNames } from "./support/regions";

const { apiMock, authSubject, authPermissions } = vi.hoisted(() => ({
  authSubject: { current: "ra@example.test" },
  authPermissions: { current: ["*"] as string[] },
  apiMock: {
    accessChangeRequests: vi.fn(),
    complianceEvidencePack: vi.fn(),
    complianceInventoryReport: vi.fn(),
    createAccessChangeRequest: vi.fn(),
    nhiComplianceReport: vi.fn(),
    complianceReportSchedules: vi.fn(),
    notificationChannels: vi.fn(),
    complianceReportRuns: vi.fn(),
    requeueComplianceReportRun: vi.fn(),
    placeComplianceReportLegalHold: vi.fn(),
    releaseComplianceReportLegalHold: vi.fn(),
    downloadScheduledReport: vi.fn(),
    createComplianceReportSchedule: vi.fn(),
    previewComplianceReportSchedule: vi.fn(),
    pauseComplianceReportSchedule: vi.fn(),
    resumeComplianceReportSchedule: vi.fn(),
    decideAccessChangeRequest: vi.fn(),
    decideNHIReviewItem: vi.fn(),
    exportAudit: vi.fn(),
    getAccessChangeRequest: vi.fn(),
    getNHIReviewCampaign: vi.fn(),
    nhiReviewCampaigns: vi.fn(),
    policyVersions: vi.fn(),
    createPolicyVersion: vi.fn(),
    activatePolicyVersion: vi.fn(),
    rollbackPolicyVersion: vi.fn(),
    policyDryRun: vi.fn(),
    startNHIReviewCampaign: vi.fn(),
    members: vi.fn().mockResolvedValue({ items: [{ subject: "erin@example.test", roles: ["operator"] }] }),
    apiTokens: vi.fn().mockResolvedValue({ items: [] }),
    identities: vi.fn().mockResolvedValue([]),
  },
}));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

vi.mock("@/auth/AuthProvider", async (orig) => {
  const actual = await orig<typeof import("@/auth/AuthProvider")>();
  return {
    ...actual,
    useAuth: () => ({
      user: { subject: authSubject.current, tenant_id: "tenant-1", roles: ["admin"], permissions: authPermissions.current },
      loading: false,
      error: null,
      oidcAvailable: false,
      samlAvailable: false,
      ldapAvailable: false,
      preview: false,
      previewAvailable: false,
      startPreview: () => {},
      logout: async () => {},
    }),
  };
});

const complianceADCSEvidence = {
  observations: [
    {
      reference: {
        event_id: "evt-adcs-observed",
        event_type: "adcs.template.inventory.observed",
        sequence: 47,
        digest: "sha256:adcs-observed",
        observed_at: "2026-06-30T13:00:00Z",
      },
      run_id: "run-adcs",
      source_id: "source-adcs",
      domain: "CORP-CA",
      agent_id: "agent-adcs",
      agent_name: "relay-adcs",
      directory_verified: true,
      inventory: {
        templates: [
          {
            name: "UserAuth",
            enrollee_supplies_subject: true,
            enrollee_supplies_san: false,
            requires_manager_approval: false,
            exportable_key: false,
            enrollment_principals: ["S-1-5-11"],
            published_by: ["CORP-CA"],
          },
        ],
        enrollment_services: [
          {
            name: "CORP-CA",
            agent_restrictions: { state: "unobserved", source: "requires_windows_relay" },
            endpoints: [],
          },
        ],
      },
      findings: [
        {
          template: "UserAuth",
          resource_kind: "template",
          resource: "UserAuth",
          id: "ADCS-ESC1",
          severity: "critical",
          summary: "Broad enrollment rights can request a certificate naming another account.",
          remediation: "Remove the supplies-subject bit or require approval.",
          published: true,
          evidence: [{ attribute: "nTSecurityDescriptor enrollment trustees", observed: "S-1-5-11" }],
        },
      ],
    },
  ],
  drift: [],
} satisfies ComplianceEvidencePack["adcs"];

function renderPolicy() {
  return render(
    <MemoryRouter>
      <Policy />
    </MemoryRouter>,
  );
}

function nhiReviewCampaign(status: "pending" | "certified" = "pending") {
  const completed = status !== "pending";
  return {
    id: "11111111-1111-4111-8111-111111111111",
    tenant_id: "tenant-1",
    name: "Quarterly NHI access certification",
    scope: "quarterly_access",
    reviewer_subject: "ra@example.test",
    requested_by: "creator@example.test",
    status: completed ? "completed" : "open",
    item_count: 1,
    pending_count: completed ? 0 : 1,
    certified_count: status === "certified" ? 1 : 0,
    revoked_count: 0,
    exception_count: 0,
    created_at: "2026-06-28T12:00:00Z",
    updated_at: "2026-06-28T12:00:00Z",
    items: [
      {
        item_id: "22222222-2222-4222-8222-222222222222",
        nhi_id: "svc-payments-api",
        nhi_kind: "workload",
        display_name: "Payments API workload",
        resource: "k8s://prod/payments",
        entitlement: "secret:payments/db/read",
        risk: "medium",
        evidence_refs: ["audit:nhi-discovery/latest"],
        status,
        decision_by: completed ? "ra@example.test" : undefined,
        decision_reason: completed ? "Recorded" : undefined,
        created_at: "2026-06-28T12:00:00Z",
        updated_at: "2026-06-28T12:00:00Z",
      },
    ],
  };
}

function accessChangeRequest(status: "pending" | "approved" | "denied" = "pending", overrides: Partial<AccessChangeRequest> = {}): AccessChangeRequest {
  const terminal = status !== "pending";
  return {
    id: "77777777-7777-4777-8777-777777777777",
    tenant_id: "tenant-1",
    requested_action: "grant",
    requester_subject: "platform-dev@example.test",
    nhi_id: "github-app:prod-deployer",
    nhi_kind: "oauth_app",
    display_name: "Prod deployer GitHub App",
    owner_ref: "team:platform",
    resource: "github:org/prod-infra",
    entitlement: "repo:contents:write",
    change_ref: "github:org/prod-infra#4821",
    change_system: "github",
    change_url: "https://github.com/org/prod-infra/pull/4821",
    risk: "high",
    reason: "Scoped deployment automation access",
    evidence_refs: ["pull:4821/checks", "ticket:CAB-4821"],
    status,
    required_approvals: 2,
    approval_count: status === "approved" ? 2 : 0,
    created_at: "2026-06-28T12:00:00Z",
    updated_at: "2026-06-28T12:00:00Z",
    completed_at: terminal ? "2026-06-28T12:10:00Z" : undefined,
    decisions: terminal
      ? [
          {
            request_id: "77777777-7777-4777-8777-777777777777",
            approver_subject: "security-reviewer@example.test",
            decision: status === "approved" ? "approved" : "denied",
            reason: "PR evidence reviewed",
            decision_evidence_refs: ["github-review:security-reviewer"],
            decided_at: "2026-06-28T12:10:00Z",
          },
        ]
      : [],
    ...overrides,
  };
}

function policyVersion(status: PolicyVersion["status"] = "draft", overrides: Partial<PolicyVersion> = {}): PolicyVersion {
  return {
    id: status === "active" ? "11111111-1111-4111-8111-111111111111" : "22222222-2222-4222-8222-222222222222",
    tenant_id: "tenant-1",
    kind: "lifecycle",
    module: "package trstctl.policy\n\ndefault allow := false\n",
    module_sha256: status === "active" ? "sha256-active-policy-module" : "sha256-draft-policy-module",
    package: "trstctl.policy",
    query: "data.trstctl.policy",
    description: status === "active" ? "Default lifecycle gate" : "Emergency issuance guard",
    change_ref: "github:security/policy#42",
    evidence_refs: ["pr:policy-42"],
    status,
    active: status === "active",
    rollback_available: status === "active",
    created_at: "2026-07-02T12:00:00Z",
    activated_at: status === "active" ? "2026-07-02T12:05:00Z" : undefined,
    ...overrides,
  };
}

function complianceSchedule(name = "Quarterly SOC 2 inventory") {
  return {
    id: "33333333-3333-4333-8333-333333333333",
    tenant_id: "tenant-1",
    framework: "soc2",
    name,
    report_type: "inventory_snapshot",
    interval_seconds: 90 * 24 * 60 * 60,
    enabled: true,
    delivery: "audit_export",
    recipient_ref: "audit-vault",
    next_run_at: "2026-09-26T12:00:00Z",
    created_at: "2026-06-28T12:00:00Z",
    updated_at: "2026-06-28T12:00:00Z",
  };
}

function complianceSchedulePreview() {
  return {
    capability: "F62",
    operation: "create_report_schedule",
    ready: true,
    effect_free: true,
    request_fingerprint: "sha256:reviewed-compliance-schedule",
    required_permission: "audit:write",
    normalized_request: {
      framework: "soc2",
      name: "Quarterly SOC 2 inventory",
      report_type: "inventory_snapshot",
      interval_seconds: 90 * 24 * 60 * 60,
      enabled: true,
      delivery: "audit_export",
      recipient_ref: "audit-vault",
    },
    blockers: [],
    warnings: [],
    preview_writes: [],
    preview_external_effects: [],
    execute_writes: ["Append and project one tenant-scoped compliance report-schedule event."],
    execute_external_effects: [],
    recovery_steps: ["Pause the schedule before its next run; resume it after correcting the definition."],
    verification_steps: ["Read the schedule list and confirm its exact enabled state and next run."],
    secret_data_handling: "recipient_ref is a correlation label only. Preview reads and returns no credential value.",
  };
}

function policyDryRunResult() {
  return {
    kind: "lifecycle",
    valid: true,
    module_sha256: "sha256-policy-module",
    package: "trstctl.policy",
    query: "data.trstctl.policy",
    allow: true,
    deny: false,
    reason: "",
    trace: [
      {
        op: "Enter",
        query_id: 1,
        location: "trstctl.policy.rego:6",
        node: 'input.action == "issue"',
      },
    ],
    input_summary: {
      action: "issue",
      profile: "server-tls",
      subject: "svc-payments-api",
      actor: "policy-author@example.test",
      tenant_id: "tenant-1",
    },
    audit_event: "policy.dry_run.evaluated",
    idempotency_key: "idem-policy-dry-run",
  };
}

function complianceInventoryReport() {
  return {
    capability: "CAP-OBS-02",
    generated_at: "2026-06-28T12:00:00Z",
    frameworks: [
      "pci-dss",
      "hipaa",
      "soc2",
      "nist-800-53",
      "nist-csf-2.0",
      "fedramp",
      "cmmc-2.0",
      "cnsa-2.0",
      "fips-140",
      "common-criteria",
      "cabf-br",
      "webtrust",
      "etsi",
      "eidas",
      "nis2",
    ],
    report_types: ["framework_evidence_pack", "inventory_snapshot", "cbom_posture", "audit_summary", "nhi_compliance_mapping", "crypto_risk"],
    routes: [
      "GET /api/v1/compliance/inventory-report",
      "GET /api/v1/compliance/nhi-report",
      "POST /api/v1/compliance/report-schedules",
      "GET /api/v1/compliance/report-schedules",
    ],
    evidence_refs: ["event:compliance.report_schedule.upserted"],
    schedules: [complianceSchedule()],
    summary: {
      certificates: 8,
      crypto_assets: 4,
      discovery_schedules: 2,
      report_schedules: 1,
      enabled_report_schedules: 1,
      frameworks_supported: 15,
      report_types_supported: 5,
      inventory_rows: 15,
    },
  };
}

function nhiComplianceReport() {
  return {
    format: "trstctl.nhi.compliance-report.v1",
    capability: "CAP-CMP-06",
    generated_at: "2026-06-28T12:00:00Z",
    audit_ready: true,
    summary: {
      total_nhis: 12,
      inventory_kinds: 5,
      frameworks_supported: 9,
      controls_mapped: 37,
      overprivileged_findings: 2,
      stale_findings: 1,
      static_credential_findings: 1,
      audit_evidence_refs: 8,
      operator_attestation_needed: 3,
    },
    frameworks: [
      { id: "nist-800-53", name: "NIST SP 800-53", version: "Rev. 5", mapping_status: "served", evidence_sources: ["api:GET /api/v1/compliance/nhi-report"] },
      {
        id: "nist-csf-2.0",
        name: "NIST Cybersecurity Framework",
        version: "2.0",
        mapping_status: "served",
        evidence_sources: ["api:GET /api/v1/compliance/nhi-report"],
      },
      { id: "pci-dss-4.0", name: "PCI DSS", version: "4.0", mapping_status: "served", evidence_sources: ["api:GET /api/v1/compliance/nhi-report"] },
      {
        id: "dora",
        name: "Digital Operational Resilience Act",
        version: "Regulation (EU) 2022/2554",
        mapping_status: "served",
        evidence_sources: ["api:GET /api/v1/compliance/nhi-report"],
      },
      {
        id: "iso-27001",
        name: "ISO/IEC 27001",
        version: "2022 Annex A",
        mapping_status: "served",
        evidence_sources: ["api:GET /api/v1/compliance/nhi-report"],
      },
      { id: "fedramp", name: "FedRAMP", version: "Rev. 5 baselines", mapping_status: "served", evidence_sources: ["api:GET /api/v1/compliance/nhi-report"] },
      { id: "cmmc-2.0", name: "CMMC", version: "2.0", mapping_status: "served", evidence_sources: ["api:GET /api/v1/compliance/nhi-report"] },
      {
        id: "eidas",
        name: "eIDAS",
        version: "Regulation (EU) No 910/2014 and eIDAS 2.0",
        mapping_status: "served",
        evidence_sources: ["api:GET /api/v1/compliance/nhi-report"],
      },
      { id: "nis2", name: "NIS2", version: "Directive (EU) 2022/2555", mapping_status: "served", evidence_sources: ["api:GET /api/v1/compliance/nhi-report"] },
    ],
    controls: [
      {
        framework: "pci-dss-4.0",
        control_id: "8.6",
        title: "Application and system account credential controls",
        status: "evidenced",
        evidence_refs: ["api:GET /api/v1/nhi/posture/static-credentials"],
        posture_signals: ["static_rotation"],
        finding_count: 1,
      },
      {
        framework: "dora",
        control_id: "Article 8",
        title: "ICT asset identification and classification",
        status: "evidenced",
        evidence_refs: ["api:GET /api/v1/nhi/inventory"],
        posture_signals: ["inventory"],
        finding_count: 12,
      },
    ],
    report_types: ["framework_evidence_pack", "inventory_snapshot", "cbom_posture", "audit_summary", "nhi_compliance_mapping", "crypto_risk"],
    routes: ["GET /api/v1/compliance/nhi-report", "GET /api/v1/nhi/inventory", "GET /api/v1/nhi/posture/static-credentials"],
    evidence_refs: ["api:GET /api/v1/compliance/nhi-report"],
    residuals: ["trstctl maps tenant evidence to controls but does not certify compliance."],
  };
}

describe("policy governance surface", () => {
  beforeEach(() => {
    authSubject.current = "ra@example.test";
    authPermissions.current = ["*"];
    apiMock.accessChangeRequests.mockReset().mockResolvedValue({ items: [accessChangeRequest()] });
    apiMock.complianceEvidencePack.mockReset();
    apiMock.complianceInventoryReport.mockReset().mockResolvedValue(complianceInventoryReport());
    apiMock.createAccessChangeRequest.mockReset().mockResolvedValue(accessChangeRequest());
    apiMock.nhiComplianceReport.mockReset().mockResolvedValue(nhiComplianceReport());
    apiMock.complianceReportSchedules.mockReset().mockResolvedValue({ items: [complianceSchedule()] });
    apiMock.notificationChannels.mockReset().mockResolvedValue({ items: [] });
    apiMock.complianceReportRuns.mockReset().mockResolvedValue({ items: [] });
    apiMock.requeueComplianceReportRun.mockReset();
    apiMock.placeComplianceReportLegalHold.mockReset();
    apiMock.releaseComplianceReportLegalHold.mockReset();
    apiMock.downloadScheduledReport.mockReset().mockResolvedValue("trstctl-report-run.json");
    apiMock.createComplianceReportSchedule.mockReset().mockResolvedValue(complianceSchedule("Quarterly SOC 2 inventory"));
    apiMock.previewComplianceReportSchedule.mockReset().mockResolvedValue(complianceSchedulePreview());
    apiMock.pauseComplianceReportSchedule.mockReset().mockResolvedValue({ ...complianceSchedule(), enabled: false });
    apiMock.resumeComplianceReportSchedule.mockReset().mockResolvedValue(complianceSchedule());
    apiMock.decideAccessChangeRequest.mockReset().mockResolvedValue(accessChangeRequest("approved"));
    apiMock.decideNHIReviewItem.mockReset().mockResolvedValue(nhiReviewCampaign("certified"));
    apiMock.exportAudit.mockReset();
    apiMock.getAccessChangeRequest.mockReset().mockResolvedValue(accessChangeRequest());
    apiMock.getNHIReviewCampaign.mockReset().mockResolvedValue(nhiReviewCampaign());
    apiMock.nhiReviewCampaigns.mockReset().mockResolvedValue({ items: [nhiReviewCampaign()] });
    apiMock.policyVersions.mockReset().mockResolvedValue({
      enforcement: { enabled: true, module_sha256: "sha256-active-policy-module" },
      items: [policyVersion("active"), policyVersion("draft")],
      active: policyVersion("active"),
      counts: { total: 2, active: 1, draft: 1, inactive: 0, rolled_back: 0 },
    });
    apiMock.createPolicyVersion.mockReset().mockResolvedValue(policyVersion("draft"));
    apiMock.activatePolicyVersion.mockReset().mockResolvedValue(policyVersion("active", { id: "22222222-2222-4222-8222-222222222222" }));
    apiMock.rollbackPolicyVersion.mockReset().mockResolvedValue(
      policyVersion("rolled_back", {
        id: "11111111-1111-4111-8111-111111111111",
        active: false,
        rollback_to_id: "33333333-3333-4333-8333-333333333333",
      }),
    );
    apiMock.policyDryRun.mockReset().mockResolvedValue(policyDryRunResult());
    apiMock.startNHIReviewCampaign.mockReset().mockResolvedValue(nhiReviewCampaign());
    apiMock.complianceEvidencePack.mockImplementation((framework: ComplianceEvidencePack["framework"]) =>
      Promise.resolve(
        asServed({
          format: "trstctl.compliance.evidence-pack.v4",
          framework,
          public_key_der: "BASE64PUBLICKEY",
          custody: {
            total: 2,
            recorded: 1,
            unrecorded: 1,
            origins: { requester: 0, host_agent: 2, device: 0, control_plane: 0, signer: 0 },
            storage: { locked_memory: 0, file: 1, os_store: 0, pkcs11: 0, device_bound: 0, service: 0 },
            exportability: { exportable: 1, non_exportable: 0 },
            unrecorded_certificates: [
              { id: "cert-gap", fingerprint: "sha256:gap", subject: "gap.example.test", missing_fields: ["key_storage", "key_exportable"] },
            ],
          },
          adcs: complianceADCSEvidence,
          signed_export: {
            manifest: {
              tenant_id: "tenant-policy-audit",
              generated_at: "2026-07-01T12:00:00Z",
              evidence_window: { from: "2026-04-02T12:00:00Z", through: "2026-07-01T12:00:00Z" },
              custody: {
                total: 2,
                recorded: 1,
                unrecorded: 1,
                origins: { requester: 0, host_agent: 2, device: 0, control_plane: 0, signer: 0 },
                storage: { locked_memory: 0, file: 1, os_store: 0, pkcs11: 0, device_bound: 0, service: 0 },
                exportability: { exportable: 1, non_exportable: 0 },
                unrecorded_certificates: [
                  { id: "cert-gap", fingerprint: "sha256:gap", subject: "gap.example.test", missing_fields: ["key_storage", "key_exportable"] },
                ],
              },
              adcs: complianceADCSEvidence,
              controls: [
                {
                  id: `${framework}-crypto-inventory`,
                  title: "Cryptographic inventory maintained",
                  status: "evidenced",
                  evidence: ["current tenant CBOM cryptographic inventory"],
                  evidence_refs: [
                    {
                      ref: "object:crypto-asset-001",
                      source: "tenant_graph_snapshot",
                      type: "crypto-asset",
                      observed_at: "2026-07-01T12:00:00Z",
                    },
                  ],
                  missing: [],
                  coverage_window: { from: "2026-04-02T12:00:00Z", through: "2026-07-01T12:00:00Z" },
                },
                {
                  id: `${framework}-audit-trail`,
                  title: "Tamper-evident audit trail",
                  status: "evidenced",
                  evidence: ["credential lifecycle audit events"],
                  evidence_refs: [
                    {
                      ref: "event:evt-certificate-recorded",
                      source: "audit_event",
                      type: "certificate.recorded",
                      observed_at: "2026-06-30T12:00:00Z",
                      sequence: 41,
                      digest: "sha256:certificate-recorded",
                    },
                  ],
                  missing: [],
                  coverage_window: { from: "2026-04-02T12:00:00Z", through: "2026-07-01T12:00:00Z" },
                },
                ...(framework === "cabf-br"
                  ? [
                      {
                        id: "cabf-br-profile-lint",
                        title: "TLS server-certificate profiles are linted against CA/Browser Forum Baseline Requirements",
                        status: "evidenced",
                        evidence: ["profilelint structural CA/B checks", "external zlint corpus gate"],
                      },
                      {
                        id: "cabf-br-public-trust-residual",
                        title: "Public-trust policy operation remains an operator responsibility",
                        status: "gap",
                        evidence: ["external practitioner report"],
                      },
                    ]
                  : []),
                ...(framework === "soc2"
                  ? [
                      {
                        id: "soc2-cc6-access-control",
                        title: "Logical access controls for NHI credentials are evidenced",
                        status: "evidenced",
                        evidence: ["complete credential ownership attribution", "completed NHI access-review campaign and item decisions"],
                        evidence_refs: [
                          {
                            ref: "event:evt-soc2-review",
                            source: "audit_event",
                            type: "nhi.access_review.campaign.started",
                            observed_at: "2026-06-15T12:00:00Z",
                            sequence: 42,
                            digest: "sha256:soc2-review",
                          },
                          {
                            ref: "object:credential-payments-api",
                            source: "tenant_graph_snapshot",
                            type: "credential",
                            observed_at: "2026-07-01T12:00:00Z",
                          },
                        ],
                        missing: [],
                        coverage_window: { from: "2026-04-02T12:00:00Z", through: "2026-07-01T12:00:00Z" },
                      },
                      {
                        id: "soc2-attestation-residual",
                        title: "CPA examination and trust-service scope remain operator responsibilities",
                        status: "gap",
                        evidence: [],
                        evidence_refs: [],
                        missing: ["independent CPA SOC 2 examination report"],
                        coverage_window: { from: "2026-04-02T12:00:00Z", through: "2026-07-01T12:00:00Z" },
                      },
                    ]
                  : []),
                ...(framework === "fips-140"
                  ? [
                      {
                        id: "fips-140-module-post",
                        title: "FIPS-capable build path and fail-closed power-on self-test are evidenced",
                        status: "evidenced",
                        evidence: ["make fips-build artifact gate", "--fips fail-closed POST"],
                      },
                      {
                        id: "fips-140-cmvp-certificate-residual",
                        title: "NIST CMVP validation certificate remains an external artifact",
                        status: "gap",
                        evidence: ["NIST CMVP certificate"],
                      },
                    ]
                  : []),
                ...(framework === "common-criteria"
                  ? [
                      {
                        id: "common-criteria-security-target-evidence",
                        title: "Security-target evidence map covers the served TOE controls",
                        status: "evidenced",
                        evidence: ["security-target evidence map"],
                      },
                      {
                        id: "common-criteria-evaluation-residual",
                        title: "External lab evaluation and certificate remain operator responsibilities",
                        status: "gap",
                        evidence: ["Common Criteria certificate"],
                      },
                    ]
                  : []),
                ...(framework === "webtrust" || framework === "etsi"
                  ? [
                      {
                        id: `${framework}-ca-audit-posture`,
                        title: framework === "webtrust" ? "CA lifecycle evidence supports WebTrust review" : "CA operations evidence supports ETSI review",
                        status: "evidenced",
                        evidence: ["CA issuance and revocation audit evidence"],
                      },
                    ]
                  : []),
                ...((["nist-800-53", "nist-csf-2.0", "fedramp", "cmmc-2.0", "eidas", "nis2"] as Array<ComplianceEvidencePack["framework"]>).includes(framework)
                  ? [
                      {
                        id: `${framework}-regulatory-mapping`,
                        title: "Regulatory control mapping from NHI posture and audit evidence",
                        status: "evidenced",
                        evidence: ["NHI inventory and posture evidence mappings", "signed audit evidence mapped to framework controls"],
                      },
                    ]
                  : []),
                {
                  id: `${framework}-operator-attest`,
                  title: "Operator attestation needed",
                  status: "gap",
                  evidence: [],
                  evidence_refs: [],
                  missing: ["operator attestation"],
                  coverage_window: { from: "2026-04-02T12:00:00Z", through: "2026-07-01T12:00:00Z" },
                },
              ],
              posture: { total_crypto_assets: 4, quantum_vulnerable: framework === "cnsa-2.0" ? 1 : 0, post_quantum: 2 },
              product_evidences:
                framework === "cabf-br"
                  ? ["CA/Browser Forum profile lint evidence", "external zlint corpus gate", "served CA issuance and revocation audit evidence"]
                  : framework === "soc2"
                    ? ["event:evt-certificate-recorded", "event:evt-soc2-review", "object:credential-payments-api"]
                    : framework === "fips-140"
                      ? ["FIPS-capable build and fail-closed POST evidence"]
                      : framework === "common-criteria"
                        ? ["security-target evidence map over served controls"]
                        : framework === "webtrust" || framework === "etsi"
                          ? ["CA issuance and revocation audit evidence", "isolated signer and HSM-capable key-management posture"]
                          : (["nist-800-53", "nist-csf-2.0", "fedramp", "cmmc-2.0", "eidas", "nis2"] as Array<ComplianceEvidencePack["framework"]>).includes(
                                framework,
                              )
                            ? ["NHI inventory and posture evidence mappings", "signed audit evidence mapped to framework controls"]
                            : ["FIPS 203/204/205 migration posture from the CBOM"],
              operator_attests:
                framework === "cabf-br"
                  ? ["independent WebTrust practitioner opinion for public-trust issuance", "CA/Browser Forum policy program operation"]
                  : framework === "soc2"
                    ? ["SOC 2 trust-services category scope", "independent CPA SOC 2 examination report"]
                    : framework === "fips-140"
                      ? ["NIST CMVP certificate number for the deployed validated module"]
                      : framework === "common-criteria"
                        ? ["Common Criteria certificate and evaluation report"]
                        : framework === "webtrust"
                          ? ["WebTrust practitioner audit opinion"]
                          : framework === "etsi"
                            ? ["ETSI conformity assessment"]
                            : framework === "eidas"
                              ? ["eIDAS conformity assessment"]
                              : framework === "nis2"
                                ? ["NIS2 entity scope and national transposition obligations"]
                                : framework === "fedramp"
                                  ? ["FedRAMP authorization package"]
                                  : framework === "cmmc-2.0"
                                    ? ["CMMC scope and CUI boundary"]
                                    : framework === "nist-800-53"
                                      ? ["NIST SP 800-53 control tailoring"]
                                      : framework === "nist-csf-2.0"
                                        ? ["NIST CSF organizational profile"]
                                        : ["organizational policies & governance"],
            },
            signature: "signed-by-export-key",
          },
        }),
      ),
    );
  });

  it("requires runtime enforcement evidence before claiming protection", async () => {
    apiMock.policyVersions.mockResolvedValue({ items: [], counts: { total: 0 } });
    renderPolicy();
    expect(await screen.findByText("Protection state is unknown", { exact: true })).toBeInTheDocument();
    expect(screen.queryByText(/Lifecycle policy is enabled/)).not.toBeInTheDocument();
    expect(screen.queryByText(/The built-in gate fails closed/)).not.toBeInTheDocument();
  });

  it("shows disabled runtime even with a recorded active version", async () => {
    apiMock.policyVersions.mockResolvedValue({
      items: [policyVersion("active")],
      active: policyVersion("active"),
      counts: { total: 1 },
      enforcement: { enabled: false },
    });
    renderPolicy();
    expect(await screen.findByText("Lifecycle policy is disabled", { exact: true })).toBeInTheDocument();
    expect(screen.queryByText(/Lifecycle policy is enabled/)).not.toBeInTheDocument();
    expect(screen.queryByText(/The built-in gate fails closed/)).not.toBeInTheDocument();
    await userEvent.setup().click(screen.getByText("Rule versions and change history", { exact: true }));
    const detail = screen.getByRole("heading", { name: "Active policy" }).closest("section")!;
    expect(detail).toHaveTextContent("This server is not enforcing lifecycle Rego rules");
    expect(within(detail).queryByText("sha256-active-policy-module")).not.toBeInTheDocument();
  });

  it("rejects a runtime hash that disagrees with the active tenant version", async () => {
    apiMock.policyVersions.mockResolvedValue({
      items: [policyVersion("active")],
      active: policyVersion("active"),
      counts: { total: 1 },
      enforcement: { enabled: true, module_sha256: "another-tenant-or-stale-module" },
    });
    renderPolicy();
    expect(await screen.findByText("Protection state is unknown", { exact: true })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create rule" })).toBeDisabled();
    expect(screen.queryByText("Lifecycle policy is enabled", { exact: true })).not.toBeInTheDocument();
  });

  it("removes cached enforcement assurance when a refresh loses access", async () => {
    const user = userEvent.setup();
    renderPolicy();
    expect(await screen.findByRole("heading", { name: "Lifecycle policy is enabled" })).toBeInTheDocument();
    apiMock.policyVersions.mockRejectedValue(new Error("Policy access was removed"));
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("Protection state is unknown", { exact: true })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Lifecycle policy is enabled" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create rule" })).toBeDisabled();
  });

  it("does not offer rollback when the served active version has no predecessor", async () => {
    const user = userEvent.setup();
    const restored = { ...policyVersion("active"), rollback_available: false, rollback_from_id: "previous-version" };
    apiMock.policyVersions.mockResolvedValue({
      items: [restored],
      active: restored,
      counts: { total: 1 },
      enforcement: { enabled: true, module_sha256: restored.module_sha256 },
    });
    renderPolicy();
    await user.click(await screen.findByText("Rule versions and change history", { exact: true }));
    expect(await screen.findByRole("button", { name: "Rollback" })).toBeDisabled();
    expect(apiMock.rollbackPolicyVersion).not.toHaveBeenCalled();
  });

  it("treats missing rollback metadata as unknown instead of inventing a predecessor", async () => {
    const user = userEvent.setup();
    const legacy = { ...policyVersion("active") };
    delete legacy.rollback_available;
    apiMock.policyVersions.mockResolvedValue({
      items: [legacy],
      active: legacy,
      counts: { total: 1 },
      enforcement: { enabled: true, module_sha256: legacy.module_sha256 },
    });
    renderPolicy();
    await user.click(await screen.findByText("Rule versions and change history", { exact: true }));
    expect(await screen.findByRole("button", { name: "Rollback" })).toBeDisabled();
    expect(screen.queryByText(/This version has no earlier rule/)).not.toBeInTheDocument();
  });

  it("does not promote an authored draft to active authority", async () => {
    const user = userEvent.setup();
    apiMock.policyVersions.mockResolvedValue({ items: [], counts: { total: 0 }, enforcement: { enabled: true, module_sha256: "boot-hash" } });
    renderPolicy();
    await user.click(await screen.findByRole("button", { name: "Create rule" }));
    const dialog = screen.getByRole("dialog", { name: "Create rule" });
    await user.clear(within(dialog).getByLabelText("Description", { exact: true }));
    await user.type(within(dialog).getByLabelText("Description", { exact: true }), "Real freeze draft");
    const draft = policyVersion("draft", { description: "Real freeze draft" });
    apiMock.createPolicyVersion.mockResolvedValue(draft);
    apiMock.policyVersions.mockResolvedValue({ items: [draft], counts: { total: 1 }, enforcement: { enabled: true, module_sha256: "boot-hash" } });
    await user.click(within(dialog).getByRole("button", { name: "Next: rule logic" }));
    await user.click(within(dialog).getByRole("button", { name: "Review draft" }));
    await user.click(within(dialog).getByRole("button", { name: "Create rule" }));
    await waitFor(() => expect(apiMock.createPolicyVersion).toHaveBeenCalled());
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Create rule" })).not.toBeInTheDocument());
    expect(screen.queryByText('Custom rule "Real freeze draft" is active.', { exact: true })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create rule" }));
    const nextDraft = screen.getByRole("dialog", { name: "Create rule" });
    expect(within(nextDraft).getByLabelText("Description", { exact: true })).toHaveValue("");
    expect(within(nextDraft).getByLabelText("Evidence refs", { exact: true })).toHaveValue("");
  });

  it("starts rule evidence blank and retains submit failures inside the editor", async () => {
    const user = userEvent.setup();
    renderPolicy();
    await user.click(await screen.findByRole("button", { name: "Create rule" }));
    const dialog = screen.getByRole("dialog", { name: "Create rule" });
    expect(within(dialog).getByLabelText("Description", { exact: true })).toHaveValue("");
    expect(within(dialog).getByLabelText("Change ref", { exact: true })).toHaveValue("");
    expect(within(dialog).getByLabelText("Evidence refs", { exact: true })).toHaveValue("");
    await user.type(within(dialog).getByLabelText("Description", { exact: true }), "Reviewed freeze draft");
    apiMock.createPolicyVersion.mockRejectedValue(new Error("Policy engine unavailable"));
    await user.click(within(dialog).getByRole("button", { name: "Next: rule logic" }));
    await user.click(within(dialog).getByRole("button", { name: "Review draft" }));
    await user.click(within(dialog).getByRole("button", { name: "Create rule" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("Policy engine unavailable");
    expect(within(dialog).getByText("Reviewed freeze draft", { exact: true })).toBeInTheDocument();
    expect(apiMock.createPolicyVersion).toHaveBeenCalledWith(expect.objectContaining({ evidence_refs: [] }));
  });

  it("answers protection, change, and approval state before revealing policy machinery", async () => {
    const user = userEvent.setup();
    renderPolicy();

    expect(await screen.findByRole("heading", { level: 1, name: "Rules and approvals" })).toBeInTheDocument();
    expect(screen.getByText("Whether protection is on, what changed, and what needs approval.", { exact: true })).toBeInTheDocument();
    expect(await screen.findByRole("heading", { level: 2, name: "Lifecycle policy is enabled" })).toBeInTheDocument();
    expect(screen.getByText('Custom rule "Default lifecycle gate" is active.', { exact: true })).toBeInTheDocument();
    expect(screen.getByText("1 request needs approval", { exact: true })).toBeInTheDocument();
    expect(screen.getByText("2 rule versions recorded", { exact: true })).toBeInTheDocument();

    const actions = screen.getByTestId("page-depth-operate");
    expect(within(actions).getAllByRole("button")).toHaveLength(1);
    const create = within(actions).getByRole("button", { name: "Create rule" });
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    expect(document.querySelectorAll("main input, main select, main textarea")).toHaveLength(0);
    expect(apiMock.complianceEvidencePack).not.toHaveBeenCalled();
    expect(apiMock.complianceInventoryReport).not.toHaveBeenCalled();
    expect(apiMock.nhiComplianceReport).not.toHaveBeenCalled();
    expect(apiMock.nhiReviewCampaigns).not.toHaveBeenCalled();
    expect(apiMock.getAccessChangeRequest).not.toHaveBeenCalled();

    const disclosureTitles = ["Rule versions and change history", "Test a rule safely", "Framework evidence and reports", "Approval and access reviews"];
    for (const title of disclosureTitles) {
      const details = screen.getByText(title, { exact: true }).closest("details");
      expect(details).not.toHaveAttribute("open");
    }

    await user.click(create);
    const dialog = screen.getByRole("dialog", { name: "Create rule" });
    expect(within(dialog).getByText(/Creating a draft does not activate it/, { exact: false })).toBeInTheDocument();
    expect(within(dialog).getByLabelText("Description", { exact: true })).toHaveFocus();
    expect(dialog).toHaveClass("max-h-[calc(100dvh-2rem)]", "overflow-y-auto", "overscroll-contain");
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(apiMock.createPolicyVersion).not.toHaveBeenCalled();

    await user.click(screen.getByText("Rule versions and change history", { exact: true }));
    expect(await screen.findByRole("table", { name: "Policy versions" })).toBeInTheDocument();
    expect(screen.getByRole("group", { name: "Scrollable columns for Policy versions" })).toHaveAttribute("tabindex", "0");
    expect(repeatedRegionNames(document.body)).toEqual([]);
    expect(screen.getByText("Emergency issuance guard", { exact: true })).toBeInTheDocument();

    await user.click(screen.getByText("Test a rule safely", { exact: true }));
    expect(screen.getByRole("form", { name: "Policy dry run" })).toBeInTheDocument();

    await user.click(screen.getByText("Framework evidence and reports", { exact: true }));
    await waitFor(() => expect(apiMock.complianceEvidencePack).toHaveBeenCalledWith("soc2"));
    expect(await screen.findByRole("heading", { name: "SOC 2 evidence pack" })).toBeInTheDocument();

    await user.click(screen.getByText("Approval and access reviews", { exact: true }));
    await waitFor(() => expect(apiMock.nhiReviewCampaigns).toHaveBeenCalledWith({ limit: 5 }));
    expect(await screen.findByRole("heading", { name: "Access-change approvals" })).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/BEGIN .* PRIVATE KEY|raw token hidden/i);
  });

  it("reports the server-configured rule without inventing its allow/deny decisions", async () => {
    apiMock.policyVersions.mockResolvedValue({
      items: [],
      active: null,
      counts: { total: 0, active: 0, draft: 0, inactive: 0, rolled_back: 0 },
      enforcement: { enabled: true, module_sha256: "boot-hash" },
    });
    apiMock.accessChangeRequests.mockResolvedValue({ items: [] });

    renderPolicy();

    expect(await screen.findByRole("heading", { level: 2, name: "Lifecycle policy is enabled; no custom rule is active" })).toBeInTheDocument();
    expect(
      screen.getByText(
        "This tenant uses the server-configured lifecycle rule. No rule created here is active. Review and test the rule before relying on its decisions.",
        { exact: true },
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("0 requests need approval", { exact: true })).toBeInTheDocument();
    expect(screen.getByText("0 rule versions recorded", { exact: true })).toBeInTheDocument();
  });

  it("says more requests wait when the list has another page, and counts every rule version", async () => {
    apiMock.policyVersions.mockResolvedValue({
      items: [],
      active: null,
      counts: { total: 41, active: 0, draft: 41, inactive: 0, rolled_back: 0 },
      enforcement: { enabled: true, module_sha256: "boot-hash" },
    });
    apiMock.accessChangeRequests.mockResolvedValue({ items: [accessChangeRequest()], next_cursor: "more" });

    renderPolicy();

    expect(await screen.findByText("1 or more requests need approval", { exact: true })).toBeInTheDocument();
    expect(screen.getByText("41 rule versions recorded", { exact: true })).toBeInTheDocument();
  });

  it("reports an unknown protection state when the opening APIs cannot be verified", async () => {
    apiMock.policyVersions.mockRejectedValue(new Error("policy versions API unavailable"));

    renderPolicy();

    const alert = await screen.findByRole("alert");
    expect(within(alert).getByText("Protection state is unknown", { exact: true })).toBeInTheDocument();
    expect(within(alert).getByText(/does not assume that protection is healthy/, { exact: false })).toBeInTheDocument();
    expect(within(alert).getByText("policy versions API unavailable", { exact: true })).toBeInTheDocument();
    expect(screen.queryByText("Lifecycle policy is enabled", { exact: true })).not.toBeInTheDocument();
  });

  it("routes policy decisions to Audit and serves policy dry-run traces", async () => {
    const user = userEvent.setup();
    renderPolicy();

    await user.click(await screen.findByText("Rule versions and change history", { exact: true }));
    await user.click(screen.getByText("Test a rule safely", { exact: true }));

    expect(screen.getByRole("heading", { level: 1, name: "Rules and approvals" })).toBeInTheDocument();
    expect(screen.getByText(/Decisions are evidence events/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Open policy decisions in Audit/i })).toHaveAttribute("href", "/audit?type=policy.decision");
    expect(screen.getByRole("link", { name: /Open profile evaluations in Audit/i })).toHaveAttribute("href", "/audit?type=issuance.profile_evaluated");
    expect(screen.getByRole("link", { name: /Open dry-run audit events/i })).toHaveAttribute("href", "/audit?type=policy.dry_run.evaluated");
    expect(screen.queryByRole("table", { name: "Policy decision outcomes" })).not.toBeInTheDocument();
    expect(screen.queryByText("Policy authoring and dry-run aren't in the console yet")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Run dry run" }));

    await waitFor(() =>
      expect(apiMock.policyDryRun).toHaveBeenCalledWith(
        expect.objectContaining({
          kind: "lifecycle",
          trace_limit: 80,
          input: expect.objectContaining({ action: "issue", profile: "server-tls", subject: "svc-payments-api" }),
        }),
      ),
    );
    expect(await screen.findByRole("heading", { name: "Dry-run result" })).toBeInTheDocument();
    expect(screen.getByText("policy.dry_run.evaluated")).toBeInTheDocument();
    expect(screen.getByText("sha256-policy-module")).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Policy dry-run trace" })).toBeInTheDocument();
  });

  it("serves policy version authoring, activation, and rollback controls", async () => {
    const user = userEvent.setup();
    renderPolicy();

    await user.click(await screen.findByText("Rule versions and change history", { exact: true }));
    await screen.findByRole("heading", { name: "Active policy" });

    expect(screen.getByRole("table", { name: "Policy versions" })).toBeInTheDocument();
    expect(screen.getByText("Emergency issuance guard")).toBeInTheDocument();
    expect(screen.getByText("sha256-active-policy-module")).toBeInTheDocument();

    await user.click(within(screen.getByTestId("page-depth-operate")).getByRole("button", { name: "Create rule" }));
    const dialog = screen.getByRole("dialog", { name: "Create rule" });
    await user.type(within(dialog).getByLabelText("Description", { exact: true }), "Reviewed QA rule");
    await user.type(within(dialog).getByLabelText("Change ref", { exact: true }), "qa:owned-change");
    await user.type(within(dialog).getByLabelText("Evidence refs", { exact: true }), "qa:owned-evidence");
    await user.click(within(dialog).getByRole("button", { name: "Next: rule logic" }));
    await user.click(within(dialog).getByRole("button", { name: "Review draft" }));
    await user.click(within(dialog).getByRole("button", { name: "Create rule" }));
    await waitFor(() =>
      expect(apiMock.createPolicyVersion).toHaveBeenCalledWith(
        expect.objectContaining({
          kind: "lifecycle",
          change_ref: "qa:owned-change",
          evidence_refs: ["qa:owned-evidence"],
        }),
      ),
    );

    const activateButtons = screen.getAllByRole("button", { name: "Activate" });
    await user.click(activateButtons[1]);
    await user.type(screen.getByLabelText("Why (recorded with the change)"), "quarterly update");
    await user.click(screen.getByRole("button", { name: "Record and continue" }));
    await waitFor(() => expect(apiMock.activatePolicyVersion).toHaveBeenCalledWith("22222222-2222-4222-8222-222222222222", expect.any(Object)));

    const rollbackButtons = screen.getAllByRole("button", { name: "Rollback" });
    await user.click(rollbackButtons[0]);
    await user.type(screen.getByLabelText("Why (recorded with the change)"), "quarterly update");
    await user.click(screen.getByRole("button", { name: "Record and continue" }));
    await waitFor(() => expect(apiMock.rollbackPolicyVersion).toHaveBeenCalledWith("11111111-1111-4111-8111-111111111111", expect.any(Object)));
  });

  it("removes notification-channel fixtures and live channel controls", async () => {
    const user = userEvent.setup();
    renderPolicy();

    await user.click(await screen.findByText("Framework evidence and reports", { exact: true }));
    await screen.findByRole("heading", { name: "SOC 2 evidence pack" });

    expect(screen.queryByRole("heading", { name: "Notification integrations" })).not.toBeInTheDocument();
    for (const channel of ["Slack", "Microsoft Teams", "Email", "PagerDuty", "OpsGenie", "Webhook"]) {
      expect(screen.queryByText(channel)).not.toBeInTheDocument();
    }
    expect(screen.queryByText(/secret:\/\/notify/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Notification channel controls coming soon/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/xoxb-|pagerduty_api_key|webhook-token-/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /test delivery|configure channel|send notification/i })).not.toBeInTheDocument();
  });

  it("drops downloaded audit evidence when the active policy operator changes", async () => {
    apiMock.exportAudit.mockResolvedValue(asServed({ format: "jws", bundle: "signed.first.operator" }));
    const user = userEvent.setup();
    const page = renderPolicy();
    await user.click(await screen.findByText("Framework evidence and reports"));
    await user.click(await screen.findByRole("button", { name: "Export audit evidence" }));
    expect(await screen.findByRole("link", { name: "Download audit evidence" })).toBeInTheDocument();
    authSubject.current = "other@example.test";
    page.rerender(
      <MemoryRouter>
        <Policy />
      </MemoryRouter>,
    );
    expect(screen.queryByRole("link", { name: "Download audit evidence" })).not.toBeInTheDocument();
    expect(screen.queryByText("jws: signed.first.operator")).not.toBeInTheDocument();
  });

  it("renders served compliance evidence packs and still exports audit evidence", async () => {
    apiMock.exportAudit.mockResolvedValue(asServed({ format: "jws", bundle: "signed.audit.bundle" }));
    const user = userEvent.setup();
    renderPolicy();

    await user.click(await screen.findByText("Framework evidence and reports", { exact: true }));
    expect(screen.getByRole("heading", { name: "Compliance posture and reports" })).toBeInTheDocument();
    await waitFor(() => expect(apiMock.complianceEvidencePack).toHaveBeenCalledWith("soc2"));
    await waitFor(() => expect(apiMock.complianceInventoryReport).toHaveBeenCalled());
    await waitFor(() => expect(apiMock.nhiComplianceReport).toHaveBeenCalled());
    expect(await screen.findByRole("heading", { name: "SOC 2 evidence pack" })).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Compliance inventory report" })).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "NHI compliance mapping" })).toBeInTheDocument();
    expect(screen.getByText(/CAP-CMP-06/i)).toBeInTheDocument();
    expect(screen.getByText("Application and system account credential controls")).toBeInTheDocument();
    expect(screen.getByText(/CAP-OBS-02/i)).toBeInTheDocument();
    expect(screen.getByText("Quarterly SOC 2 inventory")).toBeInTheDocument();
    expect(screen.getByText("GET /api/v1/compliance/inventory-report")).toBeInTheDocument();
    expect(screen.getByText("trstctl.compliance.evidence-pack.v4")).toBeInTheDocument();
    expect(screen.getByText("Certificates with incomplete custody evidence")).toBeInTheDocument();
    expect(screen.getByText("gap.example.test")).toBeInTheDocument();
    expect(screen.getByText("sha256:gap")).toBeInTheDocument();
    expect(screen.getByText("5 controls")).toBeInTheDocument();
    expect(screen.getByText("3 evidenced")).toBeInTheDocument();
    expect(screen.getByText("2 gaps")).toBeInTheDocument();
    expect(screen.getByText("tenant-policy-audit")).toBeInTheDocument();
    expect(screen.getAllByText("event:evt-soc2-review").length).toBeGreaterThan(0);
    expect(screen.getAllByText("sha256:soc2-review").length).toBeGreaterThan(0);
    expect(screen.getByRole("heading", { name: "Signed AD CS posture evidence" })).toBeInTheDocument();
    expect(screen.getByText("ADCS-ESC1", { exact: true })).toBeInTheDocument();
    expect(screen.getByText((_, element) => element?.tagName === "SPAN" && element.textContent === "event:evt-adcs-observed · #47")).toBeInTheDocument();
    expect(screen.getByText("sha256:adcs-observed", { exact: true })).toBeInTheDocument();
    expect(screen.getByText("Missing prerequisites")).toBeInTheDocument();
    expect(screen.getAllByText("independent CPA SOC 2 examination report").length).toBeGreaterThan(0);
    expect(screen.getAllByText(/evidence, not certification/i).length).toBeGreaterThan(0);
    expect(screen.getByRole("link", { name: "Download signed bundle" })).toHaveAttribute("download", "soc2-evidence-pack.json");

    await user.click(screen.getByRole("button", { name: "CNSA 2.0" }));
    await waitFor(() => expect(apiMock.complianceEvidencePack).toHaveBeenLastCalledWith("cnsa-2.0"));
    expect(await screen.findByRole("heading", { name: "CNSA 2.0 evidence pack" })).toBeInTheDocument();
    expect(screen.getByText("1 quantum vulnerable")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "FIPS 140" }));
    await waitFor(() => expect(apiMock.complianceEvidencePack).toHaveBeenLastCalledWith("fips-140"));
    expect(await screen.findByRole("heading", { name: "FIPS 140 evidence pack" })).toBeInTheDocument();
    expect(screen.getByText("FIPS-capable build and fail-closed POST evidence")).toBeInTheDocument();
    expect(screen.getByText("NIST CMVP certificate number for the deployed validated module")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Common Criteria" }));
    await waitFor(() => expect(apiMock.complianceEvidencePack).toHaveBeenLastCalledWith("common-criteria"));
    expect(await screen.findByRole("heading", { name: "Common Criteria evidence pack" })).toBeInTheDocument();
    expect(screen.getByText("security-target evidence map over served controls")).toBeInTheDocument();
    expect(screen.getByText("Common Criteria certificate and evaluation report")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "CA/B Forum BR" }));
    await waitFor(() => expect(apiMock.complianceEvidencePack).toHaveBeenLastCalledWith("cabf-br"));
    expect(await screen.findByRole("heading", { name: "CA/B Forum BR evidence pack" })).toBeInTheDocument();
    expect(screen.getByText("CA/Browser Forum profile lint evidence")).toBeInTheDocument();
    expect(screen.getByText("independent WebTrust practitioner opinion for public-trust issuance")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "WebTrust" }));
    await waitFor(() => expect(apiMock.complianceEvidencePack).toHaveBeenLastCalledWith("webtrust"));
    expect(await screen.findByRole("heading", { name: "WebTrust evidence pack" })).toBeInTheDocument();
    expect(screen.getAllByText("CA issuance and revocation audit evidence").length).toBeGreaterThan(0);
    expect(screen.getByText("WebTrust practitioner audit opinion")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "ETSI" }));
    await waitFor(() => expect(apiMock.complianceEvidencePack).toHaveBeenLastCalledWith("etsi"));
    expect(await screen.findByRole("heading", { name: "ETSI evidence pack" })).toBeInTheDocument();
    expect(screen.getByText("ETSI conformity assessment")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "NIST 800-53" }));
    await waitFor(() => expect(apiMock.complianceEvidencePack).toHaveBeenLastCalledWith("nist-800-53"));
    expect(await screen.findByRole("heading", { name: "NIST 800-53 evidence pack" })).toBeInTheDocument();
    expect(screen.getByText("NIST SP 800-53 control tailoring")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "FedRAMP" }));
    await waitFor(() => expect(apiMock.complianceEvidencePack).toHaveBeenLastCalledWith("fedramp"));
    expect(await screen.findByRole("heading", { name: "FedRAMP evidence pack" })).toBeInTheDocument();
    expect(screen.getByText("FedRAMP authorization package")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "CMMC 2.0" }));
    await waitFor(() => expect(apiMock.complianceEvidencePack).toHaveBeenLastCalledWith("cmmc-2.0"));
    expect(await screen.findByRole("heading", { name: "CMMC 2.0 evidence pack" })).toBeInTheDocument();
    expect(screen.getByText("CMMC scope and CUI boundary")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "eIDAS" }));
    await waitFor(() => expect(apiMock.complianceEvidencePack).toHaveBeenLastCalledWith("eidas"));
    expect(await screen.findByRole("heading", { name: "eIDAS evidence pack" })).toBeInTheDocument();
    expect(screen.getByText("eIDAS conformity assessment")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "NIS2" }));
    await waitFor(() => expect(apiMock.complianceEvidencePack).toHaveBeenLastCalledWith("nis2"));
    expect(await screen.findByRole("heading", { name: "NIS2 evidence pack" })).toBeInTheDocument();
    expect(screen.getByText("NIS2 entity scope and national transposition obligations")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Export audit evidence" }));

    await waitFor(() => expect(apiMock.exportAudit).toHaveBeenCalledWith({ limit: 500 }));
    expect(await screen.findByText("jws: signed.audit.bundle")).toBeInTheDocument();
    const auditDownload = screen.getByRole("link", { name: "Download audit evidence" });
    expect(auditDownload).toHaveAttribute("download", "audit-evidence.jws.json");
    const auditHref = auditDownload.getAttribute("href")!;
    expect(JSON.parse(decodeURIComponent(auditHref.slice(auditHref.indexOf(",") + 1)))).toEqual({ format: "jws", bundle: "signed.audit.bundle" });
    expect(screen.getByText("Up to 500 events, earliest first", { exact: true })).toBeInTheDocument();

    expect(screen.getByRole("button", { name: "Create schedule" })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Review exact schedule" }));
    await waitFor(() => expect(apiMock.previewComplianceReportSchedule).toHaveBeenCalled());
    expect(screen.getByText("No state changed.")).toBeInTheDocument();
    expect(screen.getByText("sha256:reviewed-compliance-schedule")).toBeInTheDocument();
    expect(screen.getByText(/Pause the schedule before its next run/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Create schedule" }));
    await waitFor(() =>
      expect(apiMock.createComplianceReportSchedule).toHaveBeenCalledWith(
        expect.objectContaining({
          framework: "soc2",
          report_type: "inventory_snapshot",
          interval_seconds: 90 * 24 * 60 * 60,
          delivery: "audit_export",
        }),
      ),
    );

    await user.click(screen.getByRole("button", { name: "Pause schedule" }));
    await waitFor(() => expect(apiMock.pauseComplianceReportSchedule).toHaveBeenCalledWith("33333333-3333-4333-8333-333333333333"));
    expect(screen.queryByRole("button", { name: /generate report|attest compliance/i })).not.toBeInTheDocument();
  });

  it("shows a failed signed run, requeues it, and downloads a completed artifact", async () => {
    const user = userEvent.setup();
    const failed = {
      id: "44444444-4444-4444-8444-444444444444",
      tenant_id: "tenant-1",
      schedule_id: complianceSchedule().id,
      due_at: "2026-06-27T12:00:00Z",
      framework: "soc2",
      report_type: "inventory_snapshot",
      status: "failed",
      retry_generation: 0,
      attempt: 5,
      error_code: "signer_unavailable",
      event_sequence: 70,
      created_at: "2026-06-27T12:00:00Z",
      updated_at: "2026-06-27T12:05:00Z",
    };
    const completed = { ...failed, status: "completed", attempt: 6, error_code: "", artifact_digest: "a".repeat(64) };
    apiMock.complianceReportRuns.mockResolvedValueOnce({ items: [failed] }).mockResolvedValue({ items: [completed] });
    apiMock.requeueComplianceReportRun.mockResolvedValue({ ...failed, status: "retrying" });
    renderPolicy();
    await user.click(await screen.findByText("Framework evidence and reports", { exact: true }));
    await screen.findByRole("heading", { name: "Compliance inventory report" });
    await user.click(screen.getByRole("button", { name: "Signed runs" }));
    expect(await screen.findByText("signer_unavailable")).toBeInTheDocument();
    expect(screen.getByText(/Restore the isolated signer before requeuing/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Requeue failed run" }));
    await waitFor(() => expect(apiMock.requeueComplianceReportRun).toHaveBeenCalledWith(failed.id));
    await user.click(await screen.findByRole("button", { name: "Download signed report" }));
    expect(apiMock.downloadScheduledReport).toHaveBeenCalledWith(failed.id);
  });

  // A206-L1: a report removal that keeps failing says why, how often it was
  // tried and whether it is still retried.
  it("says why the report retention's removal of a report keeps failing", async () => {
    const user = userEvent.setup();
    const run = (id: string, dueAt: string, failure: Record<string, unknown>) => ({
      id,
      tenant_id: "tenant-1",
      schedule_id: complianceSchedule().id,
      due_at: dueAt,
      framework: "soc2",
      report_type: "inventory_snapshot",
      status: "completed",
      retry_generation: 0,
      attempt: 1,
      artifact_digest: "b".repeat(64),
      event_sequence: 80,
      created_at: dueAt,
      updated_at: dueAt,
      artifact_removal_failure: failure,
    });
    apiMock.complianceReportRuns.mockResolvedValue({
      items: [
        run("11111111-1111-4111-8111-111111111111", "2026-06-27T12:00:00Z", {
          reason: "refused",
          attempts: 2,
          retrying: true,
          next_attempt_at: "2026-07-01T00:00:00Z",
        }),
        run("22222222-2222-4222-8222-222222222222", "2026-05-27T12:00:00Z", {
          reason: "kept",
          attempts: 1,
          retrying: true,
          next_attempt_at: "2026-07-01T00:00:00Z",
        }),
        run("33333333-3333-4333-8333-333333333333", "2026-04-27T12:00:00Z", { reason: "unconfirmed", attempts: 9, retrying: false }),
      ],
    });
    renderPolicy();
    await user.click(await screen.findByText("Framework evidence and reports", { exact: true }));
    await screen.findByRole("heading", { name: "Compliance inventory report" });
    await user.click(screen.getByRole("button", { name: "Signed runs" }));
    expect(await screen.findByText(/the archive refused to delete it/)).toBeInTheDocument();
    expect(screen.getByText(/the archive acknowledged the delete but still has the report/)).toBeInTheDocument();
    expect(screen.getByText(/could not confirm this report is gone/)).toBeInTheDocument();
    expect(screen.getByText(/Tried 2 times; the next try is at/)).toBeInTheDocument();
    expect(screen.getByText(/Tried once; the next try is at/)).toBeInTheDocument();
    expect(screen.getByText(/Tried 9 times; the removal is no longer retried/)).toBeInTheDocument();
  });

  // A206: a person holds a completed signed report past the report retention
  // and releases it; a report the retention removed keeps its receipt and
  // offers no download.
  it("holds and releases a signed report and shows one the retention removed", async () => {
    const user = userEvent.setup();
    const completed = {
      id: "55555555-5555-4555-8555-555555555555",
      tenant_id: "tenant-1",
      schedule_id: complianceSchedule().id,
      due_at: "2026-06-27T12:00:00Z",
      framework: "soc2",
      report_type: "inventory_snapshot",
      status: "completed",
      retry_generation: 0,
      attempt: 1,
      artifact_digest: "b".repeat(64),
      event_sequence: 80,
      created_at: "2026-06-27T12:00:00Z",
      updated_at: "2026-06-27T12:05:00Z",
    };
    const removed = { ...completed, id: "66666666-6666-4666-8666-666666666666", due_at: "2026-03-27T12:00:00Z", artifact_expired_at: "2026-06-25T00:00:00Z" };
    const deferred = {
      ...completed,
      id: "77777777-7777-4777-8777-777777777777",
      due_at: "2026-02-27T12:00:00Z",
      artifact_removal_deferred_until: "2026-09-01T00:00:00Z",
    };
    const held = {
      ...completed,
      legal_hold: {
        reason: "litigation hold 2026-117",
        by: "auditor@example.test",
        at: "2026-06-28T09:00:00Z",
        storage: { id: "88888888-8888-4888-8888-888888888888", status: "applied" },
      },
    };
    apiMock.complianceReportRuns
      .mockResolvedValueOnce({ items: [completed, removed, deferred] })
      .mockResolvedValueOnce({ items: [held, removed, deferred] })
      .mockResolvedValue({ items: [completed, removed, deferred] });
    apiMock.placeComplianceReportLegalHold.mockResolvedValue(held);
    apiMock.releaseComplianceReportLegalHold.mockResolvedValue(completed);
    renderPolicy();
    await user.click(await screen.findByText("Framework evidence and reports", { exact: true }));
    await screen.findByRole("heading", { name: "Compliance inventory report" });
    await user.click(screen.getByRole("button", { name: "Signed runs" }));
    expect(await screen.findByText(/The report retention removed this report on/)).toBeInTheDocument();
    expect(screen.getByText(/The archive's Object Lock keeps this report until/)).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Download signed report" })).toHaveLength(2);
    expect(screen.getAllByRole("button", { name: "Place legal hold" })).toHaveLength(2);

    await user.click(screen.getAllByRole("button", { name: "Place legal hold" })[0]);
    expect(screen.getByRole("button", { name: "Hold report" })).toBeDisabled();
    await user.type(screen.getByLabelText("Hold reason"), "  litigation hold 2026-117 ");
    await user.click(screen.getByRole("button", { name: "Hold report" }));
    await waitFor(() => expect(apiMock.placeComplianceReportLegalHold).toHaveBeenCalledWith(completed.id, { reason: "litigation hold 2026-117" }));
    expect(await screen.findByText(/Legal hold by auditor@example.test since/)).toBeInTheDocument();
    expect(screen.getByText(/The archive bucket holds this report too/)).toBeInTheDocument();
    expect(screen.getByText(/Report held\./)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Release legal hold" }));
    await user.type(screen.getByLabelText("Why (recorded with the change)"), "case closed");
    await user.click(screen.getByRole("button", { name: "Record and continue" }));
    await waitFor(() => expect(apiMock.releaseComplianceReportLegalHold).toHaveBeenCalledWith(completed.id, "case closed"));
    expect(await screen.findByText(/Hold released\./)).toBeInTheDocument();
  });

  it("offers the tenant's enabled report destinations and invalidates the review when one changes", async () => {
    apiMock.notificationChannels.mockResolvedValue({
      items: [
        { id: "webhook", label: "PKI operations", configured: true, enabled: true },
        { id: "email", label: "Retired mailbox", configured: false, enabled: false },
      ],
    });
    const user = userEvent.setup();
    renderPolicy();
    await user.click(await screen.findByText("Framework evidence and reports", { exact: true }));
    const destination = await screen.findByRole("checkbox", { name: "PKI operations" });
    expect(screen.queryByRole("checkbox", { name: "Retired mailbox" })).toBeNull();
    await user.click(destination);
    expect(screen.getByLabelText("Announce on notification channels (optional)")).toHaveValue("webhook");
    await user.click(screen.getByRole("button", { name: "Review exact schedule" }));
    await waitFor(() => expect(apiMock.previewComplianceReportSchedule).toHaveBeenCalledWith(expect.objectContaining({ dispatch: { channels: ["webhook"] } })));
    expect(await screen.findByText("sha256:reviewed-compliance-schedule")).toBeInTheDocument();
    await user.click(destination);
    expect(screen.getByRole("button", { name: "Create schedule" })).toBeDisabled();
    expect(screen.getByLabelText("Announce on notification channels (optional)")).toHaveValue("");
  });

  it("keeps report authoring available without listing channels for a reader lacking notification access", async () => {
    authPermissions.current = ["audit:read"];
    const user = userEvent.setup();
    renderPolicy();
    await user.click(await screen.findByText("Framework evidence and reports", { exact: true }));
    expect(await screen.findByLabelText("Announce on notification channels (optional)")).toBeEnabled();
    expect(apiMock.notificationChannels).not.toHaveBeenCalled();
    expect(screen.queryByRole("link", { name: "Configure delivery channels" })).toBeNull();
  });

  // A103: a schedule can announce each completed run on named channels and in
  // one ServiceNow ticket; the review lists those announcements and the run
  // list says where a run was announced or why its ticket was skipped.
  it("schedules report announcements and shows where each run went", async () => {
    const user = userEvent.setup();
    apiMock.previewComplianceReportSchedule.mockResolvedValue({
      ...complianceSchedulePreview(),
      execute_external_effects: ["After each completed run, queue one compliance.report_ready notice on notification channel webhook."],
    });
    const announced = {
      ...complianceSchedule(),
      dispatch: {
        channels: ["webhook"],
        ticket: { provider: "servicenow", instance_url: "https://grc.service-now.com", table: "sc_task", token_ref: "secret://itsm/grc" },
      },
    };
    apiMock.complianceReportSchedules.mockResolvedValue({ items: [announced] });
    apiMock.complianceReportRuns.mockResolvedValue({
      items: [
        {
          id: "55555555-5555-4555-8555-555555555555",
          tenant_id: "tenant-1",
          schedule_id: announced.id,
          due_at: "2026-06-27T12:00:00Z",
          framework: "soc2",
          report_type: "inventory_snapshot",
          status: "completed",
          retry_generation: 0,
          attempt: 1,
          artifact_digest: "b".repeat(64),
          dispatch: {
            schedule_name: announced.name,
            channels: ["webhook"],
            ticket_skipped: "the ServiceNow binding is no longer approved in the server configuration",
          },
          event_sequence: 71,
          created_at: "2026-06-27T12:00:00Z",
          updated_at: "2026-06-27T12:05:00Z",
        },
      ],
    });
    renderPolicy();
    await user.click(await screen.findByText("Framework evidence and reports", { exact: true }));
    await screen.findByRole("heading", { name: "Compliance inventory report" });
    expect(screen.getByText("Announced on: webhook, ServiceNow sc_task")).toBeInTheDocument();

    await user.type(screen.getByLabelText("Announce on notification channels (optional)"), "webhook, email");
    await user.click(screen.getByLabelText("Open a ServiceNow ticket for each completed run"));
    await user.type(screen.getByLabelText("ServiceNow instance URL"), "https://grc.service-now.com");
    await user.type(screen.getByLabelText("ServiceNow token reference"), "secret://itsm/grc");
    await user.selectOptions(screen.getByLabelText("ServiceNow table"), "sc_task");
    await user.click(screen.getByRole("button", { name: "Review exact schedule" }));
    const dispatch = {
      channels: ["webhook", "email"],
      ticket: { provider: "servicenow", instance_url: "https://grc.service-now.com", table: "sc_task", token_ref: "secret://itsm/grc" },
    };
    await waitFor(() => expect(apiMock.previewComplianceReportSchedule).toHaveBeenCalledWith(expect.objectContaining({ dispatch })));
    expect(await screen.findByText("After each completed run")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create schedule" }));
    await waitFor(() => expect(apiMock.createComplianceReportSchedule).toHaveBeenCalledWith(expect.objectContaining({ dispatch })));

    await user.click(screen.getByRole("button", { name: "Signed runs" }));
    expect(await screen.findByText("Announced on: webhook")).toBeInTheDocument();
    expect(screen.getByText("Ticket not opened: the ServiceNow binding is no longer approved in the server configuration")).toBeInTheDocument();
  });

  it("explains signer and archive setup blockers before schedule creation", async () => {
    const user = userEvent.setup();
    apiMock.previewComplianceReportSchedule.mockResolvedValue({
      ...complianceSchedulePreview(),
      ready: false,
      blockers: ["The licensed governance signer is unavailable.", "Configure audit.archive_dir as a private 0700 directory."],
    });
    renderPolicy();
    await user.click(await screen.findByText("Framework evidence and reports", { exact: true }));
    await screen.findByRole("heading", { name: "Compliance inventory report" });
    await user.click(screen.getByRole("button", { name: "Review exact schedule" }));
    expect(await screen.findByText("The licensed governance signer is unavailable.")).toBeInTheDocument();
    expect(screen.getByText("Configure audit.archive_dir as a private 0700 directory.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create schedule" })).toBeDisabled();
  });

  it("invalidates an exact compliance schedule review after the draft changes", async () => {
    const user = userEvent.setup();
    renderPolicy();
    await user.click(await screen.findByText("Framework evidence and reports", { exact: true }));
    await screen.findByRole("heading", { name: "Compliance posture and reports" });

    await user.click(screen.getByRole("button", { name: "Review exact schedule" }));
    expect(await screen.findByText("sha256:reviewed-compliance-schedule")).toBeInTheDocument();
    await user.clear(screen.getByLabelText("Schedule"));
    await user.type(screen.getByLabelText("Schedule"), "Monthly SOC 2 inventory");

    expect(screen.queryByText("sha256:reviewed-compliance-schedule")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create schedule" })).toBeDisabled();
  });

  it("serves NHI access certification campaigns from the Policy surface", async () => {
    const user = userEvent.setup();
    renderPolicy();

    await user.click(await screen.findByText("Approval and access reviews", { exact: true }));
    expect(await screen.findByRole("heading", { name: "NHI access certification" })).toBeInTheDocument();
    expect(await screen.findByText("Payments API workload")).toBeInTheDocument();
    expect(screen.getByText("secret:payments/db/read")).toBeInTheDocument();

    expect(screen.getByRole("button", { name: "Certify" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Revoke" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Exception" })).toBeDisabled();

    await user.type(screen.getByLabelText("Reviewer"), "other-reviewer@example.test");
    await user.type(screen.getByLabelText("Find people, access keys and identities"), "erin");
    await user.click(await screen.findByRole("button", { name: "Add erin@example.test (person)" }));
    await user.click(screen.getByRole("button", { name: "Start campaign" }));
    await waitFor(() =>
      expect(apiMock.startNHIReviewCampaign).toHaveBeenCalledWith(
        expect.objectContaining({
          name: "Quarterly NHI access certification",
          items: [expect.objectContaining({ nhi_id: "member:erin@example.test", nhi_kind: "person" })],
        }),
      ),
    );
  });

  it("requires a distinct assigned reviewer before starting a campaign", async () => {
    const user = userEvent.setup();
    renderPolicy();

    await user.click(await screen.findByText("Approval and access reviews", { exact: true }));
    expect(await screen.findByRole("button", { name: "Start campaign" })).toBeDisabled();
    await user.type(screen.getByLabelText("Reviewer"), "ra@example.test");
    expect(screen.getByRole("button", { name: "Start campaign" })).toBeDisabled();
    await user.clear(screen.getByLabelText("Reviewer"));
    await user.type(screen.getByLabelText("Reviewer"), "other-reviewer@example.test");
    await user.type(screen.getByLabelText("Find people, access keys and identities"), "erin");
    await user.click(await screen.findByRole("button", { name: "Add erin@example.test (person)" }));
    expect(screen.getByRole("button", { name: "Start campaign" })).toBeEnabled();
  });

  it("shows the assigned reviewer and disables decisions for the campaign creator", async () => {
    authSubject.current = "creator@example.test";
    const user = userEvent.setup();
    renderPolicy();

    await user.click(await screen.findByText("Approval and access reviews", { exact: true }));
    expect(await screen.findByRole("button", { name: "Certify" })).toBeDisabled();
    expect(screen.getByText("Sign in as ra@example.test to decide this campaign.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Revoke" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Exception" })).toBeDisabled();
  });

  it("shows an unassigned review queue and allows only a different signed-in operator to decide", async () => {
    const queue = { ...nhiReviewCampaign(), reviewer_subject: "urn:trstctl:access-review:any-distinct" };
    apiMock.nhiReviewCampaigns.mockResolvedValue({ items: [queue] });
    apiMock.getNHIReviewCampaign.mockResolvedValue(queue);
    authSubject.current = "queue-reviewer@example.test";
    renderPolicy();

    await userEvent.setup().click(await screen.findByText("Approval and access reviews", { exact: true }));
    expect(await screen.findByText(/Any authorized reviewer other than the creator/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Certify" })).toBeEnabled();
  });

  it("keeps the unassigned queue's creator out of its decision controls", async () => {
    const queue = { ...nhiReviewCampaign(), reviewer_subject: "urn:trstctl:access-review:any-distinct" };
    apiMock.nhiReviewCampaigns.mockResolvedValue({ items: [queue] });
    apiMock.getNHIReviewCampaign.mockResolvedValue(queue);
    authSubject.current = "creator@example.test";
    renderPolicy();

    await userEvent.setup().click(await screen.findByText("Approval and access reviews", { exact: true }));
    expect(await screen.findByText("Sign in with a different authorized operator to decide this campaign.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Certify" })).toBeDisabled();
  });

  it("keeps review decisions disabled when a distinct viewer lacks access:write", async () => {
    const queue = { ...nhiReviewCampaign(), reviewer_subject: "urn:trstctl:access-review:any-distinct" };
    apiMock.nhiReviewCampaigns.mockResolvedValue({ items: [queue] });
    apiMock.getNHIReviewCampaign.mockResolvedValue(queue);
    authSubject.current = "queue-viewer@example.test";
    authPermissions.current = ["access:read"];
    renderPolicy();

    await userEvent.setup().click(await screen.findByText("Approval and access reviews", { exact: true }));
    expect(await screen.findByText("Your session needs access:write to decide this campaign.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Certify" })).toBeDisabled();
  });

  it("submits an NHI certification when its optional reason is blank", async () => {
    const user = userEvent.setup();
    renderPolicy();

    await user.click(await screen.findByText("Approval and access reviews", { exact: true }));
    await user.click(await screen.findByRole("button", { name: "Certify" }));
    await waitFor(() => expect(apiMock.decideNHIReviewItem).toHaveBeenCalled());
    expect(apiMock.decideNHIReviewItem.mock.calls[0]?.[2]).toEqual(expect.objectContaining({ decision: "certified", decision_evidence_refs: [] }));
  });

  it("records only evidence entered for the NHI review decision", async () => {
    const user = userEvent.setup();
    renderPolicy();

    await user.click(await screen.findByText("Approval and access reviews", { exact: true }));
    await user.type(await screen.findByLabelText("Certification evidence refs"), "qa:reviewer-checked-owner");
    await user.click(await screen.findByRole("button", { name: "Certify" }));
    await waitFor(() => expect(apiMock.decideNHIReviewItem).toHaveBeenCalled());
    const decision = apiMock.decideNHIReviewItem.mock.calls[0]?.[2];
    expect(decision).toEqual(expect.objectContaining({ decision: "certified", decision_evidence_refs: ["qa:reviewer-checked-owner"] }));
    expect(decision).not.toHaveProperty("reviewer_subject");
  });

  it("serves access-change approval requests from the Policy surface", async () => {
    const user = userEvent.setup();
    renderPolicy();

    await user.click(await screen.findByText("Approval and access reviews", { exact: true }));
    expect(await screen.findByRole("heading", { name: "Access-change approvals" })).toBeInTheDocument();
    expect((await screen.findAllByText("Prod deployer GitHub App")).length).toBeGreaterThan(0);
    expect(screen.getByText("repo:contents:write")).toBeInTheDocument();
    expect(screen.getByText("github:org/prod-infra#4821")).toBeInTheDocument();

    await waitFor(() => expect(screen.getByRole("button", { name: "Approve" })).toBeEnabled());
    expect(screen.getByRole("button", { name: "Deny" })).toBeDisabled();

    await user.click(screen.getByRole("button", { name: "Open request" }));
    await waitFor(() =>
      expect(apiMock.createAccessChangeRequest).toHaveBeenCalledWith(
        expect.objectContaining({
          requested_action: "grant",
          nhi_id: "github-app:prod-deployer",
          change_ref: "github:org/prod-infra#4821",
          required_approvals: 2,
          evidence_refs: ["pull:4821/checks", "ticket:CAB-4821"],
        }),
      ),
    );
    expect(await screen.findByText("Prod deployer GitHub App grant request opened from github:org/prod-infra#4821.")).toBeInTheDocument();
  });

  it("submits an access-change approval when its optional reason is blank", async () => {
    const user = userEvent.setup();
    renderPolicy();

    await user.click(await screen.findByText("Approval and access reviews", { exact: true }));
    await user.click(await screen.findByRole("button", { name: "Approve" }));
    await waitFor(() => expect(apiMock.decideAccessChangeRequest).toHaveBeenCalled());
    expect(apiMock.decideAccessChangeRequest.mock.calls[0]?.[1]).toEqual(expect.objectContaining({ decision: "approved", decision_evidence_refs: [] }));
  });

  it("keeps lifecycle protection known when an access approval is refused", async () => {
    apiMock.decideAccessChangeRequest.mockRejectedValue(new Error("self approval refused"));
    const user = userEvent.setup();
    renderPolicy();

    expect(await screen.findByRole("heading", { name: "Lifecycle policy is enabled" })).toBeInTheDocument();
    await user.click(await screen.findByText("Approval and access reviews", { exact: true }));
    await user.click(await screen.findByRole("button", { name: "Approve" }));
    expect((await screen.findAllByText("self approval refused")).length).toBeGreaterThan(0);
    expect(screen.getByRole("heading", { name: "Lifecycle policy is enabled" })).toBeInTheDocument();
    expect(screen.queryByText("Protection state is unknown", { exact: true })).not.toBeInTheDocument();
    expect(screen.getByText("1 request needs approval")).toBeInTheDocument();
  });

  it("keeps lifecycle protection known but marks approval count unavailable when its list read fails", async () => {
    apiMock.accessChangeRequests.mockRejectedValue(new Error("access list read failed"));
    renderPolicy();

    expect(await screen.findByRole("heading", { name: "Lifecycle policy is enabled" })).toBeInTheDocument();
    expect(await screen.findByText("Approval count unavailable")).toBeInTheDocument();
    await userEvent.setup().click(screen.getByText("Approval and access reviews", { exact: true }));
    await waitFor(() => expect(screen.getByText("access list read failed")).toBeInTheDocument());
    expect(screen.queryByText("Protection state is unknown", { exact: true })).not.toBeInTheDocument();
  });

  it("records only evidence entered for the access-change approval", async () => {
    const user = userEvent.setup();
    renderPolicy();

    await user.click(await screen.findByText("Approval and access reviews", { exact: true }));
    await user.type(await screen.findByLabelText("Approval evidence refs"), "qa:reviewer-checked-ticket");
    await user.click(await screen.findByRole("button", { name: "Approve" }));
    await waitFor(() => expect(apiMock.decideAccessChangeRequest).toHaveBeenCalled());
    expect(apiMock.decideAccessChangeRequest.mock.calls[0]?.[1]).toEqual(
      expect.objectContaining({ decision: "approved", decision_evidence_refs: ["qa:reviewer-checked-ticket"] }),
    );
  });

  it("renders access-change links only when the URL is safe", async () => {
    const user = userEvent.setup();
    renderPolicy();

    await user.click(await screen.findByText("Approval and access reviews", { exact: true }));
    const link = await screen.findByRole("link", { name: "https://github.com/org/prod-infra/pull/4821" });
    expect(link).toHaveAttribute("href", "https://github.com/org/prod-infra/pull/4821");
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
  });

  it("omits unsafe access-change links from API data", async () => {
    const unsafeRequest = accessChangeRequest("pending", { change_url: "javascript:alert(1)" });
    apiMock.accessChangeRequests.mockResolvedValue({ items: [unsafeRequest] });
    apiMock.getAccessChangeRequest.mockResolvedValue(unsafeRequest);

    const user = userEvent.setup();
    renderPolicy();

    await user.click(await screen.findByText("Approval and access reviews", { exact: true }));
    expect(await screen.findByText("Scoped deployment automation access")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "javascript:alert(1)" })).not.toBeInTheDocument();
    expect(screen.queryByText("javascript:alert(1)")).not.toBeInTheDocument();
  });
});
