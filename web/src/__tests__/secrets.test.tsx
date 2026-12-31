import { describe, it, expect, vi, beforeEach } from "vitest";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { ApiError, type DynamicLease } from "@/lib/api";
import type { CapabilityView, CapabilityViewItem } from "@/lib/api-types.gen";
import { CapabilityFixtureProvider } from "@/lib/capabilities";
import { AppQueryProvider } from "@/lib/query";
import { Secrets } from "@/pages/Secrets";
import { RbacProvider } from "@/components/rbac";
import { SecretRotationHistory } from "@/pages/secrets/SecretRotationHistory";
import { RevealPanel } from "@/pages/secrets/SecretsPageParts";
import { SecretImport } from "@/components/secrets/SecretImport";
import { repeatedRegionNames } from "./support/regions";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    secretPage: vi.fn(),
    secretDeliveries: vi.fn(),
    previewSecretAccess: vi.fn(),
    previewSecretCreate: vi.fn(),
    createSecret: vi.fn(),
    importSecrets: vi.fn(),
    getSecret: vi.fn(),
    getSecretWithToken: vi.fn(),
    recoverSecret: vi.fn(),
    rotateSecret: vi.fn(),
    previewSecretRotation: vi.fn(),
    runSecretRotation: vi.fn(),
    secretRotations: vi.fn(),
    secretRotation: vi.fn(),
    retrySecretRotationRetirement: vi.fn(),
    createSecretRotationSchedule: vi.fn(),
    secretRotationSchedules: vi.fn(),
    runDueSecretRotations: vi.fn(),
    deleteSecret: vi.fn(),
    approvalRequests: vi.fn(),
    approvalRequestHistory: vi.fn(),
    approveSecretChange: vi.fn(),
    previewPKISecret: vi.fn(),
    issuePKISecret: vi.fn(),
    previewMachineLogin: vi.fn(),
    machineLogin: vi.fn(),
    previewShare: vi.fn(),
    createShare: vi.fn(),
    redeemShare: vi.fn(),
    previewEphemeralAPIKey: vi.fn(),
    issueEphemeralAPIKey: vi.fn(),
    verifyEphemeralAPIKey: vi.fn(),
    dynamicSecretProviders: vi.fn(),
    previewDynamicLease: vi.fn(),
    myDynamicLeases: vi.fn(),
    issueDynamicLease: vi.fn(),
    getDynamicLease: vi.fn(),
    renewDynamicLease: vi.fn(),
    revokeDynamicLease: vi.fn(),
    listAWSHoneyAccounts: vi.fn(),
    previewAWSHoneyToken: vi.fn(),
    createAWSHoneyToken: vi.fn(),
    listAWSHoneyTokens: vi.fn(),
    getAWSHoneyToken: vi.fn(),
    retireAWSHoneyToken: vi.fn(),
    rearmAWSHoneyToken: vi.fn(),
    transitKeys: vi.fn(),
    transitKeyVersions: vi.fn(),
    transitPosture: vi.fn(),
    createTransitKey: vi.fn(),
    rotateTransitKey: vi.fn(),
    encryptTransit: vi.fn(),
    decryptTransit: vi.fn(),
    hmacTransit: vi.fn(),
    rewrapTransit: vi.fn(),
    signTransit: vi.fn(),
    verifyTransit: vi.fn(),
    auditEvents: vi.fn(),
    secretRepositoryScanning: vi.fn(),
    thirdPartySecretScanning: vi.fn(),
    ingestThirdPartySecretScan: vi.fn(),
    getDiscoveryRun: vi.fn(),
    discoveryFindings: vi.fn(),
    cloudSecretManagers: vi.fn(),
    secretSyncTargets: vi.fn(),
    secretSyncWorkloadIdentitySources: vi.fn(),
    workloadAttesterTrustSources: vi.fn(),
    kubernetesSecretOperator: vi.fn(),
    secretWorkloadInjection: vi.fn(),
    unvaultedSecrets: vi.fn(),
    previewSecretSync: vi.fn(),
    previewSecretScan: vi.fn(),
    scanSecrets: vi.fn(),
    syncSecret: vi.fn(),
    secretSyncJob: vi.fn(),
    reconcileSecretSync: vi.fn(),
    identities: vi.fn(),
    apiTokens: vi.fn(),
    createAPIToken: vi.fn(),
    revokeAPIToken: vi.fn(),
    machineAuthMethods: vi.fn(),
    machineSessions: vi.fn(),
    revokeMachineSession: vi.fn(),
    disableMachineAuthMethod: vi.fn(),
    enableMachineAuthMethod: vi.fn(),
    owners: vi.fn(),
  },
}));

vi.mock("@/auth/AuthProvider", async (original) => {
  const actual = await original<typeof import("@/auth/AuthProvider")>();
  return { ...actual, useAuth: () => ({ ...actual.useAuth(), user: { subject: "wl-1111", tenant_id: "t1", permissions: ["*"] } }) };
});

vi.mock("@/lib/bootstrapApi", async (orig) => {
  const actual = await orig<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: apiMock };
});

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: apiMock };
});

/** S-C2: the workspaces are routes; tests mount the page at the route under
 * test instead of clicking the retired in-page tab strip. */
function renderSecrets(path = "/secrets") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AppQueryProvider>
        <Routes>
          <Route path="/secrets" element={<Secrets />} />
          <Route path="/secrets/:workspace" element={<Secrets />} />
        </Routes>
      </AppQueryProvider>
    </MemoryRouter>,
  );
}

const nativeStoreUnavailableDetail =
  "The native secret store is turned off in this deployment. Enable it before storing, revealing, rotating, sharing, or leasing application secrets.";

function secretsCapabilityItem(capabilityId: "F37" | "F58" | "F63" | "F65", operations: string[], available: boolean): CapabilityViewItem {
  return {
    capability_id: capabilityId,
    name: `Fixture ${capabilityId}`,
    purpose: "Prove that the page obeys exact runtime readiness before making an optional request.",
    tool: "secrets",
    classification: "primary",
    console_route: "/secrets",
    maturity: "partial_workflow",
    release_blocking: true,
    edition: "core",
    runtime_state: available ? "available" : "unavailable",
    authorization_state: available ? "full" : "none",
    dependency_state: "none",
    dependencies: [],
    stages: [{ name: "observe", completion: available ? "complete" : "blocked", ...(available ? {} : { reason: nativeStoreUnavailableDetail }) }],
    actions: {
      allowed: available ? operations : [],
      scoped: [],
      denied: [],
      unavailable: available
        ? []
        : operations.map((operation_id) => ({ operation_id, code: "dependency_not_configured" as const, detail: nativeStoreUnavailableDetail })),
    },
  };
}

const independentReads = [
  "getSecretRepositoryScanning",
  "getThirdPartySecretScanning",
  "getCloudSecretManagerIntegration",
  "getKubernetesSecretOperator",
  "getSecretWorkloadInjection",
  "getUnvaultedSecretPosture",
  "listSecretSyncTargets",
];
const postureClients = [
  "secretRepositoryScanning",
  "thirdPartySecretScanning",
  "cloudSecretManagers",
  "kubernetesSecretOperator",
  "secretWorkloadInjection",
  "unvaultedSecrets",
  "secretSyncTargets",
] as const;

function secretsRuntime(available: boolean): CapabilityView {
  return {
    schema_version: 2,
    contract_schema_version: 3,
    enforcement_note: "The server checks every operation again when it executes.",
    license: { tier: "community", state: "community" },
    // Disabling the native store alone does not disable independent posture routes.
    operations: [...independentReads, "listOwners"].map((operation_id) => ({ operation_id, state: "allowed" })),
    items: [
      secretsCapabilityItem("F63", ["listSecrets"], available),
      secretsCapabilityItem("F37", ["listSecretRotationSchedules"], available),
      secretsCapabilityItem("F58", ["listMachineAuthMethods", "listMachineSessions"], available),
    ],
  };
}

function renderSecretsWithRuntime(view: CapabilityView, path = "/secrets") {
  return render(
    <CapabilityFixtureProvider view={view}>
      <MemoryRouter initialEntries={[path]}>
        <AppQueryProvider>
          <Routes>
            <Route path="/secrets" element={<Secrets />} />
            <Route path="/secrets/:workspace" element={<Secrets />} />
          </Routes>
        </AppQueryProvider>
      </MemoryRouter>
    </CapabilityFixtureProvider>,
  );
}

function scheduledRunFixture(index: number) {
  const suffix = String(index + 1).padStart(12, "0");
  return {
    schedule_id: `88888888-8888-4888-8888-${suffix}`,
    run_id: `11111111-1111-4111-8111-${suffix}`,
    status: "failed",
    rotation: {
      key: index === 0 ? "app/partial/password" : `app/partial/${index}`,
      old_ref: "version:3",
      new_ref: "",
      completed: false,
      queued: false,
      rolled_back: false,
      rollback_attempted: false,
      rollback_failed: false,
      error: "scheduled rotation failed",
    },
    error: "scheduled rotation failed",
    ran_at: "2026-06-19T10:01:00Z",
    reconciled: false,
  };
}

function primeSecretsMocks() {
  localStorage.clear();
  sessionStorage.clear();
  vi.restoreAllMocks();
  for (const mock of Object.values(apiMock)) mock.mockReset();
  apiMock.secretDeliveries.mockResolvedValue({ name: "app/db/password", current_version: 3, consumers: [] });
  apiMock.secretPage.mockResolvedValue({
    items: [
      {
        name: "app/db/password",
        owner_id: "11111111-1111-4111-8111-111111111111",
        version: 3,
        created_at: "2026-06-18T10:00:00Z",
        updated_at: "2026-06-19T10:00:00Z",
      },
    ],
  });
  apiMock.createSecret.mockResolvedValue({
    name: "app/cache/token",
    owner_id: "11111111-1111-4111-8111-111111111111",
    version: 1,
  });
  apiMock.previewSecretCreate.mockResolvedValue({
    capability: "F63",
    operation: "create",
    ready: true,
    effect_free: true,
    name: "app/cache/token",
    owner_id: "11111111-1111-4111-8111-111111111111",
    next_version: 1,
    required_permission: "secrets:write",
    request_fingerprint: "sha256:f63-create-preview-fixture",
    blockers: [],
    preview_writes: [],
    preview_external_effects: [],
    execute_writes: ["append secret.created", "project sealed version 1"],
    execute_external_effects: [],
    recovery_steps: ["Cancel before execution", "Delete the created secret if it is no longer required"],
    secret_data_handling: "The value is validated in transient memory and is never echoed, logged, or stored by preview.",
  });
  apiMock.previewSecretAccess.mockResolvedValue({
    capability: "F64",
    operation: "read_for_process",
    ready: true,
    effect_free: true,
    name: "app/db/password",
    version: 3,
    env_var: "DB_PASSWORD",
    resolve_references: false,
    required_permission: "secrets:read",
    request_fingerprint: "sha256:f64-access-preview-fixture",
    blockers: [],
    preview_reads: ["read one tenant-scoped secret metadata row", "open the selected value in transient memory and wipe it after validation"],
    preview_writes: [],
    preview_external_effects: [],
    execute_reads: ["GET the selected tenant-scoped secret through the served SDK path"],
    execute_data_flow: ["return the value only to this authorized caller"],
    recovery_steps: ["Keep this reviewed plan and retry after restoring the dependency."],
    verification_steps: ["Confirm the response name and version match this plan."],
    cli_argv: ["trstctl-cli", "run", "--secret", "DB_PASSWORD=app/db/password", "--", "./service"],
    api_request: { method: "GET", path: "/api/v1/secrets/store/app/db/password" },
    typescript:
      'const secret = await client.secrets.get("app/db/password", { resolve: false });\nprocess.env["DB_PASSWORD"] = secret.value; // memory only; never log or persist',
    bulk_import: {
      available: true,
      reason: "The batch commits every new name or none of them.",
      safe_path: "Choose a private JSON file and review the names before importing.",
    },
    secret_data_handling: "The plan contains metadata only and never returns the secret value.",
  });
  apiMock.owners.mockResolvedValue([
    {
      id: "11111111-1111-4111-8111-111111111111",
      tenant_id: "t1",
      kind: "service",
      name: "Payments platform",
      environment: "production",
      email: "",
      created_at: "2026-06-01T00:00:00Z",
      escalation_chain: [],
      ownership_complete: true,
      ownership_attested: true,
      ownership_current: true,
    },
  ]);
  apiMock.getSecret.mockResolvedValue({ name: "app/db/password", value: "SUPER-SECRET", version: 3 });
  apiMock.getSecretWithToken.mockResolvedValue({ name: "app/db/password", value: "WORKLOAD-SECRET", version: 3 });
  apiMock.rotateSecret.mockResolvedValue({ name: "app/db/password", version: 4, updated_at: "2026-06-19T11:00:00Z" });
  apiMock.previewSecretRotation.mockImplementation(
    async (input: { provider: string; key: string; old_ref: string; target?: string; remote_key?: string; ttl_seconds?: number }) => ({
      capability: "F37",
      ready: input.provider.startsWith("connector:") || (input.provider.startsWith("dynamic-lease:") && (input.ttl_seconds ?? 0) > 0),
      effect_free: true,
      provider: input.provider,
      key: input.key,
      old_ref: input.old_ref,
      target: input.target || input.provider.replace(/^connector:/, ""),
      remote_key: input.remote_key || input.key,
      current_version: 3,
      next_version: 4,
      required_permission: "secrets:write",
      request_fingerprint: "sha256:f37-preview-fixture",
      blockers: input.provider.startsWith("connector:")
        ? []
        : input.provider.startsWith("dynamic-lease:")
          ? (input.ttl_seconds ?? 0) > 0
            ? []
            : ["ttl_seconds is required for dynamic-lease rotation and must be positive"]
          : ["This provider does not yet have a durable worker-owned rotation path."],
      preview_writes: [],
      preview_external_effects: [],
      execute_writes: ["append one immutable event", "project one sealed successor", "commit one connector outbox intent"],
      execute_external_effects: ["deliver the successor to the connector target"],
      recovery_steps: ["retry the same command", "inspect delivery evidence", "recover the predecessor version"],
      secret_data_handling: "Preview reads metadata only and never decrypts or sends secret material.",
    }),
  );
  apiMock.runSecretRotation.mockResolvedValue({
    key: "app/db/password",
    old_ref: "version:3",
    new_ref: "version:4",
    completed: false,
    queued: true,
    rolled_back: false,
    rollback_attempted: false,
    rollback_failed: false,
  });
  apiMock.createSecretRotationSchedule.mockResolvedValue({
    id: "77777777-7777-7777-7777-777777777777",
    name: "daily",
    provider: "connector:ci",
    key: "app/db/password",
    old_ref: "version:3",
    interval_seconds: 86400,
    enabled: true,
    next_run_at: "2026-06-20T10:00:00Z",
    last_run_status: "",
  });
  apiMock.secretRotationSchedules.mockResolvedValue({ items: [] });
  apiMock.runDueSecretRotations.mockResolvedValue({
    ran: 50,
    scanned: 51,
    runs: Array.from({ length: 50 }, (_, index) => scheduledRunFixture(index)),
    deferred: [
      {
        schedule_id: "77777777-7777-7777-7777-777777777777",
        reason: "approval_pending",
        due_at: "2026-06-19T10:00:00Z",
        error: "scheduled rotation is waiting for approval",
      },
    ],
    run_limit_reached: true,
    scan_limit_reached: false,
    complete: false,
    partial: false,
  });
  apiMock.deleteSecret.mockResolvedValue(undefined);
  apiMock.approvalRequests.mockResolvedValue([]);
  apiMock.approvalRequestHistory.mockResolvedValue({ items: [] });
  apiMock.approveSecretChange.mockResolvedValue({
    resource: "secret:app/db/password",
    action: "rotate",
    approver: "bob",
    approvals: 2,
  });
  apiMock.previewPKISecret.mockResolvedValue({
    capability: "F67",
    operation: "issue_certificate",
    ready: true,
    effect_free: true,
    custody_mode: "requester_csr",
    common_name: "svc.internal",
    dns_names: ["svc.internal"],
    requested_ttl_seconds: 900,
    effective_ttl_seconds: 900,
    profile: "secrets-api",
    ca_certificate_sha256: "sha256:ca",
    csr_sha256: "sha256:csr",
    subject_key_algorithm: "ECDSA",
    subject_key_bits: 256,
    required_permission: "secrets:write",
    request_fingerprint: "sha256:reviewed-default",
    vault_path: "/v1/pki/sign/default",
    prerequisites: [
      { id: "issuing_ca", ready: true, detail: "Issuing CA connected." },
      { id: "revocation_tracking", ready: true, detail: "Revocation tracking connected." },
    ],
    blockers: [],
    preview_writes: [],
    preview_external_effects: [],
    execute_writes: ["record the issued serial"],
    execute_external_effects: ["ask the signer to sign one certificate"],
    recovery_steps: ["revoke the exact issued serial"],
    verification_steps: ["verify the returned certificate"],
    cli_argv: ["trstctl-cli", "secrets", "pki", "-f", "pki-request.json"],
    secret_data_handling: "The private key stays with the requester.",
  });
  apiMock.issuePKISecret.mockResolvedValue({
    serial: "pki-01",
    certificate: "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----",
    private_key: "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----",
  });
  // C-S1 grant-console rosters and ledger defaults.
  apiMock.identities.mockResolvedValue([
    { id: "wl-1111", name: "payments-bot", kind: "workload_identity", status: "issued" },
    { id: "id-2222", name: "billing-svc", kind: "x509_certificate", status: "issued" },
  ]);
  apiMock.apiTokens.mockResolvedValue({
    items: [
      { id: "tok-1", tenant_id: "t1", subject: "wl-1111", scopes: ["secrets:read"], created_at: "2026-07-01T00:00:00Z" },
      { id: "tok-2", tenant_id: "t1", subject: "old-bot", scopes: ["secrets:read"], created_at: "2026-06-01T00:00:00Z", revoked_at: "2026-06-20T00:00:00Z" },
    ],
  });
  apiMock.createAPIToken.mockResolvedValue({
    id: "tok-3",
    tenant_id: "t1",
    subject: "wl-1111",
    scopes: ["secrets:read"],
    token: "trst_REVEAL_ONCE_abc",
    created_at: "2026-07-14T00:00:00Z",
  });
  apiMock.revokeAPIToken.mockResolvedValue(undefined);
  // C-S4 auth-method console defaults.
  apiMock.machineAuthMethods.mockResolvedValue({
    items: [
      { name: "token", type: "token", source: "builtin", jwks_configured: false },
      {
        name: "ci-jwt",
        type: "jwt",
        source: "config",
        issuer: "https://ci.example.test",
        audience: "trstctl",
        scopes: ["secrets:read"],
        jwks_configured: true,
        disabled: true,
      },
      {
        name: "kubernetes",
        type: "kubernetes",
        source: "config",
        issuer: "https://kubernetes.default.svc.cluster.local",
        audience: "trstctl",
        scopes: ["secrets:read"],
        jwks_configured: true,
        allow_token_reuse: true,
      },
    ],
  });
  apiMock.machineSessions.mockResolvedValue({
    items: [
      {
        id: "sess-active-1",
        principal: "payments-bot",
        method: "token",
        scopes: ["secrets:read"],
        status: "active",
        issued_at: "2026-07-14T00:00:00Z",
        expires_at: "2026-07-14T01:00:00Z",
      },
      {
        id: "sess-revoked-1",
        principal: "retired-bot",
        method: "token",
        status: "revoked",
        issued_at: "2026-07-01T00:00:00Z",
        expires_at: "2026-07-01T01:00:00Z",
        revoked_at: "2026-07-01T00:30:00Z",
        revoked_by: "operator-1",
      },
      {
        id: "sess-ended-1",
        principal: "system:serviceaccount:payments:api",
        method: "kubernetes",
        scopes: ["secrets:read"],
        status: "revoked",
        issued_at: "2026-07-02T00:00:00Z",
        expires_at: "2026-07-02T01:00:00Z",
        revoked_at: "2026-07-02T00:20:00Z",
        revoked_by: "system:serviceaccount:payments:api",
      },
    ],
  });
  apiMock.revokeMachineSession.mockResolvedValue({
    id: "sess-active-1",
    principal: "payments-bot",
    method: "token",
    status: "revoked",
    issued_at: "2026-07-14T00:00:00Z",
    expires_at: "2026-07-14T01:00:00Z",
  });
  apiMock.disableMachineAuthMethod.mockResolvedValue({ name: "token", disabled: true });
  apiMock.enableMachineAuthMethod.mockResolvedValue({ name: "ci-jwt", disabled: false });
  apiMock.previewMachineLogin.mockResolvedValue({
    capability: "F58",
    operation: "test_machine_login",
    ready: true,
    effect_free: true,
    method: { name: "token", type: "token", source: "builtin", jwks_configured: false, disabled: false },
    tenant_binding: "The credential and issued session are bound to this tenant.",
    credential_format: "A tenant-, audience-, and expiry-bound machine token.",
    single_use: false,
    credential_reuse: "Reusable: the same machine token logs in again until it expires.",
    session_ttl_seconds: 3600,
    required_permission: "secrets:read",
    request_fingerprint: "sha256:reviewed-machine-login",
    prerequisites: [
      { id: "method_configured", ready: true, detail: "The token method is configured." },
      { id: "method_enabled", ready: true, detail: "The token method accepts new logins." },
      { id: "session_ledger", ready: true, detail: "Issued sessions are recorded durably." },
    ],
    blockers: [],
    preview_reads: ["read the tenant-scoped method projection"],
    preview_writes: [],
    preview_external_effects: [],
    execute_writes: ["append one session-issued event", "project one tenant-scoped session ledger row"],
    execute_external_effects: [],
    recovery_steps: ["Correct the tenant, audience, expiry, or method input, then try again."],
    verification_steps: [
      "Confirm the returned method, principal, scopes, and expiry match the reviewed plan.",
      "Confirm the session appears in Issued sessions.",
    ],
    cli_argv: ["trstctl-cli", "secrets", "login", "-f", "machine-login.json"],
    secret_data_handling: "Preview never receives a credential. Execution consumes it once, never echoes it, and clears the browser field after every attempt.",
  });
  apiMock.machineLogin.mockResolvedValue({
    session_id: "sess-1",
    principal: "svc-api",
    method: "token",
    scopes: ["secrets:read", "secrets:write"],
    expires_at: "2026-06-19T13:00:00Z",
    token: "trst_MACHINE_SESSION_REVEAL_ONCE",
  });
  apiMock.createShare.mockResolvedValue({ token: "SHARE-TOKEN-1", expires_at: "2026-06-19T13:30:00Z" });
  apiMock.previewShare.mockResolvedValue({
    capability: "F60",
    operation: "create_one_time_share",
    ready: true,
    effect_free: true,
    requested_ttl_seconds: 300,
    effective_ttl_seconds: 300,
    required_permission: "secrets:write",
    request_fingerprint: "sha256:reviewed-share",
    sensitive_change_approval_configured: true,
    secret_change_approval_required: true,
    blockers: [],
    preview_writes: [],
    preview_external_effects: [],
    execute_writes: ["store one sealed share and its token hash", "append plaintext-free audit evidence"],
    execute_external_effects: [],
    recovery_steps: ["Retry with the same recovery key after an ambiguous response."],
    verification_steps: ["Redeem once; confirm a second redeem fails closed."],
    cli_argv: ["trstctl-cli", "secrets", "shares", "create", "-f", "share-request.json"],
    secret_data_handling: "Preview never receives the value. Execution seals it and returns the bearer token once.",
  });
  apiMock.redeemShare.mockResolvedValue({ value: "redeemed-secret" });
  apiMock.previewEphemeralAPIKey.mockResolvedValue({
    capability: "F38",
    operation: "issue_ephemeral_api_key",
    ready: true,
    effect_free: true,
    subject: "wl-1111",
    scopes: ["access:read"],
    requested_ttl_seconds: 900,
    effective_ttl_seconds: 900,
    minimum_ttl_seconds: 1,
    maximum_ttl_seconds: 3600,
    required_permission: "access:write",
    request_fingerprint: "sha256:reviewed-f38",
    blockers: [],
    preview_writes: [],
    preview_external_effects: [],
    execute_writes: ["append an api_token.created event", "project one tenant-scoped token ledger row"],
    execute_external_effects: [],
    recovery_steps: ["Retry the same reviewed command with the same Idempotency-Key."],
    verification_steps: ["Use the bearer on an API allowed by its scopes.", "Revoke the key and confirm it is rejected."],
    cli_argv: ["trstctl-cli", "ephemeral", "api-keys", "issue", "-f", "ephemeral-api-key.json"],
    token_data_handling: "The raw bearer is returned once and is never written to events or metadata reads.",
    native_secret_store_needed: false,
  });
  apiMock.issueEphemeralAPIKey.mockResolvedValue({
    id: "33333333-3333-3333-3333-333333333333",
    tenant_id: "44444444-4444-4444-4444-444444444444",
    subject: "wl-1111",
    scopes: ["access:read"],
    created_at: "2026-06-19T13:00:00Z",
    expires_at: "2026-06-19T13:15:00Z",
    token: "epk_live_reveal_once_123",
  });
  apiMock.listAWSHoneyAccounts.mockResolvedValue({
    accounts: [{ id: "qa-aws", account_id: "123456789012", regions: ["us-east-1"], max_ttl_seconds: 172800, poll_interval_seconds: 60 }],
    detection_scope: "CloudTrail management events in configured Regions",
  });
  apiMock.previewAWSHoneyToken.mockResolvedValue({
    ready: true,
    effect_free: true,
    remote_authority_checked: false,
    account_attachment_id: "qa-aws",
    aws_account_id: "123456789012",
    name: "qa-bait",
    placement: "qa/trap",
    ttl_seconds: 120,
    regions: ["us-east-1"],
    iam_actions: ["iam.install_and_verify_deny_all", "iam.create_access_key"],
    detection_scope: "CloudTrail management events in us-east-1",
    recovery: "retry the same request",
    verification: "read IAM user status",
    preview_fingerprint: "sha256:qa-aws-reviewed",
  });
  apiMock.listAWSHoneyTokens.mockResolvedValue({ items: [], next_cursor: "" });
  apiMock.dynamicSecretProviders.mockResolvedValue({
    capability: "F65",
    configuration_mode: "startup_static",
    configuration_changes_require_restart: true,
    secret_delivery: "file_or_secret_reference",
    supported_providers: ["postgresql", "mysql", "mongodb", "aws-iam", "gcp-iam", "azure-entra", "kubernetes", "redis"].map((type) => ({
      type,
      label: type,
      purpose: `Issue short-lived ${type} access.`,
      requirements: [
        {
          key: "credential_ref",
          label: "Credential reference",
          kind: "credential_reference",
          required: true,
          description: "A server-side reference; never a credential value in the browser.",
        },
      ],
    })),
    configured_providers: [
      {
        id: "payments-db",
        type: "postgresql",
        label: "PostgreSQL",
        allowed_roles: ["readonly-reporting"],
        maximum_ttl_seconds: 3600,
        ready: true,
        configuration_revision: "runtime-revision-a",
      },
    ],
    blockers: [],
    documentation_path: "/docs/features/secrets#dynamic-secrets",
    secret_data_handling: "The browser receives readiness metadata, never provider credentials or credential-reference values.",
  });
  apiMock.previewDynamicLease.mockResolvedValue({
    capability: "F65",
    operation: "issue_dynamic_secret_lease",
    ready: true,
    effect_free: true,
    provider_id: "payments-db",
    provider_type: "postgresql",
    provider_label: "PostgreSQL",
    role: "readonly-reporting",
    requested_ttl_seconds: 1200,
    effective_ttl_seconds: 1200,
    maximum_ttl_seconds: 3600,
    configuration_revision: "runtime-revision-a",
    required_permission: "secrets:write",
    request_fingerprint: "sha256:reviewed-f65",
    blockers: [],
    preview_writes: [],
    preview_external_effects: [],
    execute_writes: ["append a tenant-scoped dynamic-secret lease event"],
    execute_external_effects: ["ask payments-db to create one readonly-reporting credential"],
    recovery_steps: ["Retry with the same Idempotency-Key after an ambiguous response."],
    verification_steps: ["Use the credential, revoke it, and prove the old login fails."],
    cli_argv: ["trstctl-cli", "secrets", "leases", "issue", "-f", "dynamic-secret-lease.json"],
    secret_data_handling: "Execution returns the credential once; metadata reads cannot replay it.",
  });
  let currentDynamicLease: DynamicLease = {
    id: "lease-postgres-1",
    provider: "payments-db",
    role: "readonly-reporting",
    state: "active",
    issued_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 1200000).toISOString(),
    hard_expires_at: new Date(Date.now() + 3600000).toISOString(),
    revocation_status: "none",
  };
  apiMock.issueDynamicLease.mockImplementation(async () => ({ ...currentDynamicLease, credential: "postgres://lease-secret" }));
  apiMock.getDynamicLease.mockImplementation(async () => currentDynamicLease);
  apiMock.renewDynamicLease.mockImplementation(async () => {
    currentDynamicLease = { ...currentDynamicLease, expires_at: new Date(Date.parse(currentDynamicLease.expires_at) + 300000).toISOString() };
    return currentDynamicLease;
  });
  apiMock.revokeDynamicLease.mockImplementation(async () => {
    currentDynamicLease = { ...currentDynamicLease, state: "revoked", revocation_status: "pending" };
    return currentDynamicLease;
  });
  apiMock.transitKeys.mockResolvedValue({ items: [] });
  apiMock.transitKeyVersions.mockImplementation(async (name: string) => ({
    name,
    kind: name.includes("signing") ? "sign" : name.includes("integrity") ? "hmac" : "aead",
    versions: [
      { version: 1, current: false },
      { version: 2, current: true },
    ],
  }));
  apiMock.transitPosture.mockResolvedValue({
    checked_at: "2026-09-03T12:00:00Z",
    effect_free: true,
    transit: {
      served: true,
      persistence_configured: true,
      restore_state: "restored",
      recovery_ready: true,
      detail: "The running service restored its sealed keyring during startup.",
    },
    kmip: {
      state: "not_configured",
      configured: false,
      served: false,
      listening: false,
      tenant_bound: false,
      transport: "mTLS",
      profile: "KMIP 1.x AES-256 SymmetricKey appliance profile",
      objects: ["AES-256 SymmetricKey"],
      operations: ["Create", "Get", "Locate", "Revoke", "Destroy"],
      detail: "KMIP is not configured for this tenant.",
      recovery: "Enable the KMIP listener and bind it to this tenant.",
    },
    recovery_steps: ["Keep the original ciphertext.", "Repair the original KEK or mount.", "Retry and prove the result."],
    proof: ["Effect-free.", "No keyring read.", "No key bytes returned."],
  });
  apiMock.createTransitKey.mockImplementation(async (input: { name: string; kind: string }) => ({ ...input, version: 1 }));
  apiMock.rotateTransitKey.mockImplementation(async (input: { name: string }) => ({
    name: input.name,
    kind: input.name.includes("integrity") ? "hmac" : input.name.includes("signing") ? "sign" : "aead",
    version: 2,
  }));
  apiMock.encryptTransit.mockResolvedValue({ ciphertext: "trst:v1:ciphertext", version: 4 });
  apiMock.decryptTransit.mockResolvedValue({ plaintext: "aGVsbG8gdHJhbnNpdA==" });
  apiMock.hmacTransit.mockResolvedValue({ hmac: "hmac-base64" });
  apiMock.rewrapTransit.mockResolvedValue({ ciphertext: "trst:v4:rewrapped", version: 4 });
  apiMock.signTransit.mockResolvedValue({ signature: "signature-base64", public_der: "public-der-base64" });
  apiMock.verifyTransit.mockResolvedValue({ valid: true });
  apiMock.auditEvents.mockResolvedValue([{ sequence: 42, tenant_id: "tenant-a", time: "2026-09-03T12:00:00Z", type: "transit.key.rotated" }]);
  apiMock.secretRepositoryScanning.mockResolvedValue(repoScanPostureFixture());
  apiMock.thirdPartySecretScanning.mockResolvedValue(thirdPartyScanPostureFixture());
  apiMock.ingestThirdPartySecretScan.mockResolvedValue({
    capability: "CAP-SCAN-04",
    provider: "slack",
    source: "acme/slack",
    source_id: "secret-third-party:slack:acme-slack",
    run_id: "66666666-6666-6666-6666-666666666666",
    queued: true,
    status: "queued",
    outbox_destination: "discovery.run",
    scanner: "gitleaks v8.30.1",
    discovery_run_path: "/api/v1/discovery/runs/66666666-6666-6666-6666-666666666666",
  });
  apiMock.getDiscoveryRun.mockResolvedValue({
    id: "66666666-6666-6666-6666-666666666666",
    source_id: "secret-third-party:slack:acme-slack",
    status: "succeeded",
    discovered: 0,
    error: "third-party secret scan completed with no findings",
  });
  apiMock.discoveryFindings.mockResolvedValue({ items: [] });
  apiMock.cloudSecretManagers.mockResolvedValue(cloudSecretManagerFixture());
  apiMock.secretSyncTargets.mockResolvedValue(syncTargetCatalogFixture());
  apiMock.secretSyncWorkloadIdentitySources.mockResolvedValue({ items: [] });
  apiMock.workloadAttesterTrustSources.mockResolvedValue({ items: [] });
  apiMock.kubernetesSecretOperator.mockResolvedValue(kubernetesSecretOperatorFixture());
  apiMock.secretWorkloadInjection.mockResolvedValue(secretWorkloadInjectionFixture());
  apiMock.unvaultedSecrets.mockResolvedValue(unvaultedSecretPostureFixture());
  apiMock.previewSecretSync.mockResolvedValue({
    capability: "F68",
    operation: "sync_secret",
    ready: true,
    effect_free: true,
    name: "app/db/password",
    secret_version: 3,
    target: "github-actions",
    remote_key: "Secret/payments-db/password",
    required_permission: "secrets:write",
    request_fingerprint: "sha256:f68-sync-preview-fixture",
    blockers: [],
    preview_reads: ["read tenant-scoped secret metadata and configured target metadata"],
    preview_writes: [],
    preview_external_effects: [],
    execute_writes: ["append one immutable secret.sync.queued event", "commit one sealed outbox intent"],
    execute_external_effects: ["deliver version 3 to durable-target at DB_PASSWORD"],
    recovery_steps: ["Retry the same command with the same Idempotency-Key after an ambiguous response."],
    verification_steps: ["Confirm the durable delivery receipt before retiring the prior remote value."],
    cli_argv: ["trstctl-cli", "secrets", "syncs", "run", "-f", "secret-sync.json"],
    secret_data_handling: "Preview reads metadata only and never opens, returns, logs, or sends the secret value.",
  });
  apiMock.previewSecretScan.mockResolvedValue(secretScanPreviewFixture());
  apiMock.scanSecrets.mockResolvedValue({
    run_id: "55555555-5555-5555-5555-555555555555",
    scanner: "gitleaks",
    engine_version: "8.18.2",
    mode: "workspace",
    custom_rules: false,
    capabilities: ["pattern-rules", "entropy-rules", "default-rules-100-plus", "workspace"],
    rules_active: 121,
    findings_count: 1,
    findings: [{ rule_id: "generic-api-key", file: "config/ci.yml", line: 42, credential_ref: "sha256:6e5a...91bb" }],
  });
  apiMock.syncSecret.mockResolvedValue({
    job_id: "sync-test-job",
    name: "app/db/password",
    target: "github-actions",
    remote_key: "Secret/payments-db/password",
    enqueued: true,
    delivered: false,
  });
  apiMock.secretSyncJob.mockResolvedValue({
    job_id: "sync-test-job",
    name: "app/db/password",
    secret_version: 3,
    target: "github-actions",
    remote_key: "Secret/payments-db/password",
    status: "delivered",
    attempts: 1,
    requested_at: "2026-09-30T00:00:00Z",
    updated_at: "2026-09-30T00:00:01Z",
    delivered_at: "2026-09-30T00:00:01Z",
  });
}

function repoScanPostureFixture() {
  return {
    capability: "CAP-SCAN-01",
    served: true,
    generated_at: "2026-06-29T00:00:00Z",
    scanner: "gitleaks v8.30.1",
    minimum_rules_active: 140,
    providers: [
      {
        id: "github",
        name: "GitHub",
        realtime_triggers: ["push", "pull_request"],
        auth_mode: "authenticated webhook",
        ingest_mode: "normalized GitHub event queues secret_repo discovery",
        ref_types: ["branch", "commit_sha"],
        secret_handling: "redacted metadata only",
        outbox_mode: "discovery.run outbox",
      },
      {
        id: "gitlab",
        name: "GitLab",
        realtime_triggers: ["push", "merge_request"],
        auth_mode: "authenticated webhook",
        ingest_mode: "normalized GitLab event queues secret_repo discovery",
        ref_types: ["branch", "commit_sha"],
        secret_handling: "redacted metadata only",
        outbox_mode: "discovery.run outbox",
      },
      {
        id: "bitbucket",
        name: "Bitbucket",
        realtime_triggers: ["repo:push", "pullrequest:updated"],
        auth_mode: "authenticated webhook",
        ingest_mode: "normalized Bitbucket event queues secret_repo discovery",
        ref_types: ["branch", "commit_sha"],
        secret_handling: "redacted metadata only",
        outbox_mode: "discovery.run outbox",
      },
    ],
    webhook_paths: [
      "/api/v1/secrets/scans/repositories/github/webhook",
      "/api/v1/secrets/scans/repositories/gitlab/webhook",
      "/api/v1/secrets/scans/repositories/bitbucket/webhook",
    ],
    queue_model: "authenticated provider webhook records a tenant-scoped discovery run",
    redaction_model: "rule/file/line only",
    event_flow: ["discovery.source.upserted", "discovery.run.queued", "discovery.finding.recorded", "discovery.run.completed"],
    release_gates: [
      { id: "provider-webhook-contract", command: "go test", artifact: "repo-secret-scan-contract", required: true },
      { id: "architecture-lint", command: "make lint test", artifact: "local gate transcript", required: true },
    ],
    operator_actions: ["install provider webhooks"],
    residuals: ["native provider signature verification remains a follow-up"],
    evidence_refs: ["internal/api/secrets.go"],
    architecture_controls: ["AN-2", "AN-5", "AN-6", "AN-8"],
  };
}

function secretScanPreviewFixture() {
  return {
    capability: "F39",
    operation: "run_secret_scan",
    ready: true,
    effect_free: true,
    target_path: "github.com/example/payments",
    mode: "workspace",
    custom_rules: false,
    scanner: "gitleaks v8.30.1",
    rules_active: 222,
    capabilities: ["pattern-rules", "entropy-rules", "default-rules-100-plus", "workspace"],
    required_permission: "secrets:write",
    request_fingerprint: "sha256:reviewed-f39",
    blockers: [],
    prerequisites: ["The target must stay inside an operator-configured scan root."],
    preview_writes: [],
    preview_external_effects: [],
    execute_writes: ["append tenant-scoped discovery events"],
    execute_external_effects: ["start the pinned Gitleaks process with redaction enabled"],
    recovery_steps: ["Retry the identical reviewed request with the same Idempotency-Key."],
    verification_steps: ["Open the returned discovery run and confirm its completed state."],
    cli_argv: ["trstctl-cli", "secrets", "scans", "preview", "-f", "secret-scan.json"],
    secret_data_handling: "Matched secret values are dropped before events, API responses, logs, or evidence are created.",
  };
}

function thirdPartyScanPostureFixture() {
  return {
    capability: "CAP-SCAN-04",
    served: true,
    generated_at: "2026-06-29T00:00:00Z",
    scanner: "gitleaks v8.30.1",
    minimum_rules_active: 140,
    providers: [
      {
        id: "cicd_log",
        name: "CI/CD logs",
        artifact_kinds: ["workflow log", "job trace"],
        ingest_mode: "artifact path queues secret_third_party discovery",
        secret_handling: "raw logs stay outside trstctl; redacted metadata only",
        outbox_mode: "discovery.run outbox",
      },
      {
        id: "container_registry",
        name: "Container registries",
        artifact_kinds: ["manifest", "layer metadata"],
        ingest_mode: "artifact path queues secret_third_party discovery",
        secret_handling: "raw registry artifacts stay outside trstctl",
        outbox_mode: "discovery.run outbox",
      },
      {
        id: "slack",
        name: "Slack",
        artifact_kinds: ["export jsonl", "message transcript"],
        ingest_mode: "artifact path queues secret_third_party discovery",
        secret_handling: "raw chat exports stay outside trstctl",
        outbox_mode: "discovery.run outbox",
      },
      {
        id: "jira",
        name: "Jira",
        artifact_kinds: ["issue export", "attachment manifest"],
        ingest_mode: "artifact path queues secret_third_party discovery",
        secret_handling: "raw issue exports stay outside trstctl",
        outbox_mode: "discovery.run outbox",
      },
    ],
    ingest_paths: [
      "/api/v1/secrets/scans/third-party/cicd_log/ingest",
      "/api/v1/secrets/scans/third-party/container_registry/ingest",
      "/api/v1/secrets/scans/third-party/slack/ingest",
      "/api/v1/secrets/scans/third-party/jira/ingest",
    ],
    queue_model: "artifact-path ingest records a tenant-scoped discovery run",
    redaction_model: "rule/file/line and credential_ref only",
    event_flow: ["discovery.source.upserted", "discovery.run.queued", "discovery.finding.recorded", "discovery.run.completed"],
    release_gates: [
      { id: "third-party-artifact-contract", command: "go test", artifact: "cap-scan-04-contract", required: true },
      { id: "architecture-lint", command: "make lint test", artifact: "local gate transcript", required: true },
    ],
    operator_actions: ["export CI log, registry, Slack, or Jira artifacts to a scanner-readable path"],
    residuals: ["native provider API polling and signature verification remain follow-ups"],
    evidence_refs: ["internal/api/secrets.go", "internal/server/discovery.go"],
    architecture_controls: ["AN-2", "AN-5", "AN-6", "AN-8"],
  };
}

function syncTargetCatalogFixture() {
  const targets: Array<[string, string, string]> = [
    ["aws-secrets-manager", "AWS Secrets Manager", "aws"],
    ["gcp-secret-manager", "GCP Secret Manager", "gcp"],
    ["azure-key-vault", "Azure Key Vault", "azure"],
    ["github-actions", "GitHub Actions", "github"],
    ["gitlab-ci", "GitLab CI", "gitlab"],
    ["vercel-netlify", "Vercel", "vercel"],
    ["ci", "Generic CI secret endpoint", "ci"],
  ];
  return {
    capability: "CAP-SECR-03",
    served: true,
    generated_at: "2026-06-29T00:00:00Z",
    configured_targets: targets.map(([id]) => id),
    outbox_mode: "sealed PostgreSQL outbox",
    evidence_refs: ["internal/secretsync/pushers.go"],
    residuals: ["operator config required"],
    targets: targets.map(([id, name, platform]) => ({
      id,
      name,
      platform,
      configured: true,
      delivery_mode: `${name} delivery`,
      auth_mode: "operator token",
      wire_format: "base64 payload",
      secret_handling: "metadata only",
      capabilities: ["outbox-delivery"],
    })),
  };
}

function cloudSecretManagerFixture() {
  return {
    capability: "CAP-SEC-04",
    served: true,
    generated_at: "2026-06-29T00:00:00Z",
    summary: {
      total_providers: 4,
      discovery_supported: 4,
      discovery_configured: 4,
      sync_supported: 3,
      sync_configured: 3,
      fully_configured: 4,
      configured_connections: 7,
    },
    configured_providers: ["aws-secrets-manager", "azure-key-vault", "gcp-secret-manager", "hashicorp-vault"],
    configured_sync_targets: ["aws-secrets-manager", "azure-key-vault", "gcp-secret-manager"],
    discovery_mode: "tenant-scoped cloud_secret source execution",
    outbox_mode: "sealed PostgreSQL outbox",
    secret_handling: "metadata only",
    architecture_controls: ["AN-1", "AN-2", "AN-5", "AN-6", "AN-8"],
    evidence_refs: ["internal/api/secrets.go", "internal/server/secrets_sync_served_test.go"],
    residuals: ["operator config required"],
    recommended_next_actions: ["configure cloud_secret sources"],
    providers: [
      ["aws-secrets-manager", "AWS Secrets Manager", "aws", true, true],
      ["gcp-secret-manager", "GCP Secret Manager", "gcp", true, true],
      ["azure-key-vault", "Azure Key Vault", "azure", true, true],
      ["hashicorp-vault", "HashiCorp Vault KV", "vault", true, false],
    ].map(([id, name, platform, discoveryConfigured, syncConfigured]) => ({
      id,
      name,
      platform,
      discovery_supported: true,
      discovery_configured: Boolean(discoveryConfigured),
      discovery_source_kind: "cloud_secret",
      discovery_source_count: 1,
      discovery_read_ops: ["GET only"],
      sync_supported: id !== "hashicorp-vault",
      sync_configured: Boolean(syncConfigured),
      sync_target_id: id === "hashicorp-vault" ? "" : String(id),
      sync_write_operation: id === "hashicorp-vault" ? "" : "provider write",
      secret_handling: "secret values are byte-backed and never rendered",
      capabilities: ["cloud-secret-manager"],
      evidence_refs: ["internal/secretsync/pushers.go"],
    })),
  };
}

function kubernetesSecretOperatorFixture() {
  return {
    capability: "CAP-SECR-04",
    served: true,
    generated_at: "2026-06-29T00:00:00Z",
    crds: [
      {
        kind: "TrstctlSecretSync",
        api_group: "trstctl.com",
        api_version: "trstctl.com/v1alpha1",
        plural: "trstctlsecretsyncs",
        status: "served",
        owns: ["Kubernetes Secret data", "status.contentHash"],
        evidence_ref: "deploy/operator/crd.yaml",
      },
      {
        kind: "TrstctlControlPlane",
        api_group: "trstctl.com",
        api_version: "trstctl.com/v1alpha1",
        plural: "trstctlcontrolplanes",
        status: "served",
        owns: ["control-plane Deployment"],
        evidence_ref: "deploy/operator/crd.yaml",
      },
    ],
    sync_flow: ["resolve through served secret store", "write Kubernetes Secret", "patch workload templates"],
    reload_workloads: ["Deployment", "StatefulSet", "DaemonSet"],
    secret_handling: "operator reads resolved values as bytes and reports metadata only",
    architecture_controls: ["control-plane token from Secret reference"],
    evidence_refs: ["internal/operator/secretsync.go", "deploy/operator/crd.yaml"],
    residuals: ["operator still uses a polling reconcile loop rather than a shared informer/workqueue controller"],
    recommended_next_actions: ["move to informer-backed queues"],
  };
}

function secretWorkloadInjectionFixture() {
  return {
    capability: "CAP-SECR-05",
    served: true,
    generated_at: "2026-06-30T00:00:00Z",
    crd: {
      kind: "TrstctlSecretInjection",
      api_group: "trstctl.com",
      api_version: "trstctl.com/v1alpha1",
      plural: "trstctlsecretinjections",
      status: "served",
      owns: ["app-container file mounts", "trstctl-agent secret-injection sidecar"],
      evidence_ref: "deploy/operator/crd.yaml",
    },
    modes: [
      {
        id: "file",
        name: "Shared-volume file injection",
        delivered_by: "trstctl-agent",
        workload_change: "pod template patch",
        secret_handling: "byte-backed",
        capabilities: ["no-code-workload-injection"],
      },
      {
        id: "env",
        name: "Environment reference injection",
        delivered_by: "Kubernetes valueFrom",
        workload_change: "env reference patch",
        secret_handling: "metadata-only",
        capabilities: ["env-reference"],
      },
    ],
    workload_kinds: ["Deployment", "StatefulSet", "DaemonSet"],
    sidecar_command: ["/usr/local/bin/trstctl-agent", "--secret-inject"],
    annotations: ["trstctl.com/secret-injection-hash"],
    sync_dependency: "TrstctlSecretSync",
    secret_handling: "operator reads source Secret metadata; sidecar copies bytes without string conversion",
    architecture_controls: ["AN-8"],
    evidence_refs: ["internal/operator/secretinjection.go", "internal/agent/secretinject/secretinject.go"],
    residuals: ["operator still uses a polling reconcile loop rather than a shared informer/workqueue controller"],
    recommended_next_actions: ["declare TrstctlSecretInjection items"],
  };
}

function unvaultedSecretPostureFixture() {
  return {
    capability: "CAP-SECR-07",
    served: true,
    generated_at: "2026-06-30T00:00:00Z",
    summary: {
      repository_sources: 1,
      third_party_sources: 1,
      cloud_secret_sources: 1,
      vault_providers_supported: 4,
      vault_providers_visible: 4,
      sync_targets_configured: 3,
      leaked_secret_findings: 1,
    },
    detection_sources: [
      {
        id: "repositories",
        name: "Git repository secret scanning",
        source_kind: "secret_repo",
        configured_count: 1,
        detection_mode: "served scan",
        secret_handling: "redacted metadata",
        findings_kind: "leaked_secret",
        capabilities: ["unvaulted-secret-detection"],
        evidence_refs: ["internal/secretscan/repository.go"],
      },
      {
        id: "third-party-artifacts",
        name: "CI/CD, registry, Slack, and Jira artifact scanning",
        source_kind: "secret_third_party",
        configured_count: 1,
        detection_mode: "served ingest",
        secret_handling: "redacted metadata",
        findings_kind: "leaked_secret",
        capabilities: ["unvaulted-secret-detection"],
        evidence_refs: ["internal/secretscan/thirdparty.go"],
      },
    ],
    vault_providers: [
      {
        id: "aws-secrets-manager",
        name: "AWS Secrets Manager",
        discovery_configured: true,
        discovery_source_count: 1,
        sync_supported: true,
        sync_configured: true,
        augmentation_mode: "sealed-outbox sync",
        capabilities: ["multi-vault-visibility"],
        evidence_refs: ["internal/discovery/cloudsecret/awssm/awssm.go"],
      },
      {
        id: "hashicorp-vault",
        name: "HashiCorp Vault KV",
        discovery_configured: true,
        discovery_source_count: 1,
        sync_supported: false,
        sync_configured: false,
        augmentation_mode: "metadata-only discovery",
        capabilities: ["multi-vault-visibility"],
        evidence_refs: ["internal/discovery/cloudsecret/vaultkv/vaultkv.go"],
      },
    ],
    configured_vaults: ["aws-secrets-manager", "gcp-secret-manager", "azure-key-vault", "hashicorp-vault"],
    configured_sync_targets: ["aws-secrets-manager", "gcp-secret-manager", "azure-key-vault"],
    workflow: ["detect", "augment"],
    secret_handling: "unvaulted detections persist metadata only and vault values never return through this route",
    architecture_controls: ["AN-8"],
    evidence_refs: ["internal/api/secrets.go"],
    residuals: ["automated pull-request rewrites remain outside this posture route"],
    recommended_next_actions: ["wire repository and third-party scan sources"],
  };
}

describe("atomic secret import", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("reviews names without rendering values, sends one batch key, and shows only the receipt", async () => {
    const user = userEvent.setup();
    apiMock.importSecrets.mockResolvedValue({
      batch_id: "123e4567-e89b-42d3-a456-426614174000",
      count: 2,
      items: [
        { name: "qa/alpha", version: 1, created_at: "2026-10-10T00:00:00Z", updated_at: "2026-10-10T00:00:00Z" },
        { name: "qa/beta", version: 1, created_at: "2026-10-10T00:00:00Z", updated_at: "2026-10-10T00:00:00Z" },
      ],
    });
    render(<SecretImport />);
    const value = "SECRET-VALUE-NEVER-IN-DOM";
    const file = new File([JSON.stringify({ prefix: "qa", values: { alpha: value, beta: "other" } })], "import.json", { type: "application/json" });
    Object.defineProperty(file, "text", { value: async () => JSON.stringify({ prefix: "qa", values: { alpha: value, beta: "other" } }) });
    await user.upload(screen.getByLabelText("Choose JSON import file"), file);
    expect(await screen.findByText("qa/alpha")).toBeInTheDocument();
    expect(screen.getByText("qa/beta")).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(value);
    await user.click(screen.getByRole("button", { name: "Import reviewed secrets" }));
    await waitFor(() => expect(apiMock.importSecrets).toHaveBeenCalledTimes(1));
    expect(apiMock.importSecrets.mock.calls[0]?.[0]).toEqual({ prefix: "qa", values: { alpha: value, beta: "other" } });
    expect(apiMock.importSecrets.mock.calls[0]?.[1]).toEqual(expect.any(String));
    expect(await screen.findByText("Imported 2 secrets")).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(value);
  });

  it("refuses a file whose duplicate name would change the reviewed batch", async () => {
    const user = userEvent.setup();
    render(<SecretImport />);
    const raw = '{"prefix":"qa","values":{"same":"first","same":"second"}}';
    const file = new File([raw], "duplicates.json", { type: "application/json" });
    Object.defineProperty(file, "text", { value: async () => raw });
    await user.upload(screen.getByLabelText("Choose JSON import file"), file);
    expect(await screen.findByRole("alert")).toHaveTextContent("repeats a JSON field or secret name");
    expect(screen.queryByRole("button", { name: "Import reviewed secrets" })).not.toBeInTheDocument();
    expect(apiMock.importSecrets).not.toHaveBeenCalled();
  });

  it("retries a failed batch with the same key and unchanged reviewed values", async () => {
    const user = userEvent.setup();
    apiMock.importSecrets
      .mockRejectedValueOnce(new Error("temporary connection loss"))
      .mockResolvedValueOnce({ batch_id: "123e4567-e89b-42d3-a456-426614174001", count: 1, items: [{ name: "qa/retry", version: 1 }] });
    render(<SecretImport />);
    const raw = '{"prefix":"qa","values":{"retry":"private-retry-value"}}';
    const file = new File([raw], "retry.json", { type: "application/json" });
    Object.defineProperty(file, "text", { value: async () => raw });
    await user.upload(screen.getByLabelText("Choose JSON import file"), file);
    const button = await screen.findByRole("button", { name: "Import reviewed secrets" });
    await user.click(button);
    expect(await screen.findByRole("alert")).toHaveTextContent("temporary connection loss");
    await user.click(button);
    expect(await screen.findByText("Imported 1 secret")).toBeInTheDocument();
    expect(apiMock.importSecrets).toHaveBeenCalledTimes(2);
    expect(apiMock.importSecrets.mock.calls[0]?.[1]).toEqual(apiMock.importSecrets.mock.calls[1]?.[1]);
    expect(document.body).not.toHaveTextContent("private-retry-value");
  });
});

describe("secrets surface", () => {
  beforeEach(() => primeSecretsMocks());

  it.each([
    [true, "Stored secret changes require approval."],
    [false, "Stored secret changes can take effect without approval."],
    [undefined, "The server did not report its secret approval policy."],
  ] as const)("shows the effective policy (%s) even with an empty inventory", async (required, text) => {
    apiMock.secretPage.mockResolvedValue({ items: [], secret_change_approval_required: required });
    renderSecrets();
    const user = userEvent.setup();
    const inventory = within(await screen.findByRole("region", { name: "Native secret store" }));
    expect(await inventory.findByText(text)).toBeVisible();
    await user.click(inventory.getByText("How to check or change the approval policy"));
    expect(inventory.getByText(/ca\.policy\.require_approval/)).toBeVisible();
    await user.click(screen.getByText("Rotate, schedule, or delete"));
    expect(within(screen.getByRole("region", { name: "Manual rotation and delete" })).getByText(text)).toBeVisible();
    expect(apiMock.rotateSecret).not.toHaveBeenCalled();
    expect(apiMock.deleteSecret).not.toHaveBeenCalled();
  });

  it("gives every secrets workspace one plain-language answer and one honest next action", async () => {
    const routes = [
      [
        "/secrets",
        "Secrets & Access",
        "See leaks, overdue rotation, failed delivery, ownership, and machine access before opening a secret value.",
        "Add secret",
      ],
      ["/secrets/access", "Machine access", "Which machine can use which secret, and why.", "Grant access"],
      [
        "/secrets/developer",
        "Use secrets in apps",
        "Choose one secret, review exactly how an app will read it, then test access without showing the value.",
        "Plan access",
      ],
      ["/secrets/sharing", "One-time secret sharing", "What can be viewed once, by whom, and until when.", "Create one-time share"],
      ["/secrets/engines", "Automatic secret sources", "Which systems can create short-lived credentials on demand.", "Add source"],
      ["/secrets/scanning", "Find leaked secrets in code", "Which repositories were checked and what needs removal.", "Start a scan"],
      ["/secrets/sync", "Send secrets to systems", "Where secrets are copied and whether each destination is current.", "Set up secret sync"],
    ] as const;

    for (const [path, title, answer, action] of routes) {
      renderSecrets(path);
      expect(await screen.findByRole("heading", { name: title })).toBeInTheDocument();
      expect(screen.getByText(answer)).toBeInTheDocument();
      expect(within(screen.getByRole("group", { name: "Do next" })).getByRole("button", { name: action })).toBeInTheDocument();
      cleanup();
    }
  });

  it.each(["Add source", "Open temporary credential"])("guides %s from a disabled store without calling disabled APIs", async (action) => {
    const user = userEvent.setup();
    const view = secretsRuntime(false);
    view.items.push(secretsCapabilityItem("F65", ["listDynamicSecretProviders"], false));
    renderSecretsWithRuntime(view, "/secrets/engines");
    await user.click(await screen.findByRole("button", { name: action }));
    expect(apiMock.dynamicSecretProviders).not.toHaveBeenCalled();
    const guide = within(await screen.findByRole("region", { name: "Enable the secret store before adding a source" }));
    expect(guide.getByRole("heading", { level: 2 })).toHaveFocus();
    expect(guide.getByText(/trstctl --check-config/)).toBeVisible();
    expect(guide.getByText(/one dynamic_providers array/)).toBeVisible();
    expect(guide.getByText(/cannot verify provider access/)).toBeVisible();
    expect(guide.getByText(/Restart the control plane/)).toBeVisible();
    const id = guide.getByRole("textbox", { name: /Source ID/ });
    expect(guide.queryByLabelText("PostgreSQL configuration example")).toBeNull();
    await user.type(id, "bad/id");
    expect(guide.queryByLabelText("PostgreSQL configuration example")).toBeNull();
    expect(guide.queryByText(/trstctl prepare-source/)).toBeNull();
    await user.clear(id);
    await user.type(id, "reports");
    const example = () => JSON.parse((guide.getByLabelText("PostgreSQL configuration example") as HTMLTextAreaElement).value);
    expect(example().secrets).toEqual({ enable_api: true });
    expect(example().secret_integrations.dynamic_providers).toEqual([expect.objectContaining({ tenant_id: "t1", type: "postgresql", id: "reports" })]);
    const config = () => example().secret_integrations.dynamic_providers[0];
    expect(config().allow_static_rotation).toBeUndefined();
    await user.click(guide.getByRole("checkbox", { name: "Include stored credential rotation" }));
    expect(config().allow_static_rotation).toBe(true);
    const command = "trstctl prepare-source --tenant t1 --type postgresql --id reports --enable-api";
    expect(guide.getByText(/type add .*one restart/i)).toBeVisible();
    expect(guide.getByText(command + " --allow-static-rotation")).toBeVisible();
    await user.click(guide.getByRole("button", { name: "Copy Guided setup on the server" }));
    expect(await navigator.clipboard.readText()).toBe(command + " --allow-static-rotation");
    await user.type(id, "-new");
    expect(guide.getByText(command.replace("reports", "reports-new"))).toBeVisible();
    expect(guide.queryByText(/--allow-static-rotation/)).toBeNull();
    expect(config().allow_static_rotation).toBeUndefined();
    expect(apiMock.dynamicSecretProviders).not.toHaveBeenCalled();
    expect(apiMock.previewDynamicLease).not.toHaveBeenCalled();
    expect(apiMock.issueDynamicLease).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: "Use this source" })).toBeNull();
  });

  it.each(["denied", "unknown", "absent"] as const)("keeps %s source access separate from host activation", async (state) => {
    const view = secretsRuntime(true);
    const item = secretsCapabilityItem("F65", [], true);
    if (state === "denied") item.actions.denied = ["listDynamicSecretProviders"];
    if (state === "absent")
      item.actions.unavailable = [{ operation_id: "listDynamicSecretProviders", code: "not_attached", detail: "Source catalog is absent." }];
    view.items.push(item);
    renderSecretsWithRuntime(view, "/secrets/engines");
    await userEvent.setup().click(await screen.findByRole("button", { name: "Add source" }));
    expect(apiMock.dynamicSecretProviders).not.toHaveBeenCalled();
    expect(
      await screen.findByText(state === "denied" ? /secrets:read/ : state === "absent" ? /Source catalog is absent/ : /Could not confirm source access/),
    ).toBeVisible();
    expect(screen.queryByText(/Enable the secret store before adding/)).toBeNull();
  });

  it("opens the live source setup after the provider operation becomes available", async () => {
    const view = secretsRuntime(true);
    view.items.push(secretsCapabilityItem("F65", ["listDynamicSecretProviders"], true));
    renderSecretsWithRuntime(view, "/secrets/engines");
    await userEvent.setup().click(await screen.findByRole("button", { name: "Add source" }));
    expect(await screen.findByRole("region", { name: "Set up a temporary credential source" })).toBeVisible();
    expect(apiMock.dynamicSecretProviders).toHaveBeenCalledTimes(1);
    expect(screen.queryByText(/Enable the secret store before adding/)).toBeNull();
  });

  it("prepares a MySQL reader from a disabled store without reusing PostgreSQL rotation consent", async () => {
    const user = userEvent.setup();
    const view = secretsRuntime(false);
    view.items.push(secretsCapabilityItem("F65", ["listDynamicSecretProviders"], false));
    renderSecretsWithRuntime(view, "/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Add source" }));
    const guide = within(await screen.findByRole("region", { name: "Enable the secret store before adding a source" }));
    const kind = guide.getByRole("combobox", { name: "Source type" });
    const id = guide.getByRole("textbox", { name: /Source ID/ });
    const rotation = () => guide.getByRole("checkbox", { name: "Include stored credential rotation" });
    await user.type(id, "payments");
    await user.click(rotation());
    await user.selectOptions(kind, "mysql");
    expect(guide.queryByLabelText("PostgreSQL configuration example")).toBeNull();
    expect(rotation()).not.toBeChecked();
    const example = () => JSON.parse((guide.getByLabelText("MySQL configuration example") as HTMLTextAreaElement).value);
    expect(example()).toEqual({
      secrets: { enable_api: true },
      secret_integrations: {
        dynamic_providers: [
          {
            tenant_id: "t1",
            type: "mysql",
            id: "payments",
            database: "REPLACE_DATABASE",
            addr: "REPLACE_HOST:3306",
            account_host: "REPLACE-CLIENT-IP",
            allowed_roles: ["reader"],
            max_ttl: "15m",
            admin_dsn_ref: "file:/REPLACE/mysql-dsn",
            tls_ca_ref: "file:/REPLACE/root.crt",
          },
        ],
      },
    });
    expect(guide.getByText(/CONNECTION_ADMIN/)).toBeVisible();
    await user.click(rotation());
    expect(example().secret_integrations.dynamic_providers[0].allow_static_rotation).toBe(true);
    await user.type(id, "/bad");
    expect(guide.queryByLabelText("MySQL configuration example")).toBeNull();
    await user.clear(id);
    await user.type(id, "other");
    expect(rotation()).not.toBeChecked();
    expect(apiMock.dynamicSecretProviders).not.toHaveBeenCalled();
    expect(apiMock.previewDynamicLease).not.toHaveBeenCalled();
    expect(apiMock.issueDynamicLease).not.toHaveBeenCalled();
  });

  it("prepares a Kubernetes reader with the store offline and keeps credentials and private network access out of the example", async () => {
    const user = userEvent.setup();
    const view = secretsRuntime(false);
    view.items.push(secretsCapabilityItem("F65", ["listDynamicSecretProviders"], false));
    renderSecretsWithRuntime(view, "/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Add source" }));
    const guide = within(await screen.findByRole("region", { name: "Enable the secret store before adding a source" }));
    const kind = guide.getByRole("combobox", { name: "Source type" });
    const id = guide.getByRole("textbox", { name: /Source ID/ });
    await user.type(id, "orders");
    await user.click(guide.getByRole("checkbox", { name: "Include stored credential rotation" }));
    await user.selectOptions(kind, "kubernetes");
    expect(guide.getByText("trstctl prepare-source --tenant t1 --type kubernetes --id orders --enable-api")).toBeVisible();
    const field = guide.getByLabelText("Kubernetes configuration example") as HTMLTextAreaElement;
    expect(field.readOnly).toBe(true);
    expect(JSON.parse(field.value)).toEqual({
      secrets: { enable_api: true },
      secret_integrations: {
        dynamic_providers: [
          {
            tenant_id: "t1",
            id: "orders",
            type: "kubernetes",
            endpoint: "https://REPLACE_HOST:6443",
            namespace: "trstctl-credential-leases",
            kubernetes_audience: "REPLACE_AUDIENCE",
            kubernetes_tls_ca_ref: "file:/REPLACE/kubernetes-api-ca.pem",
            bearer_token_ref: "file:/REPLACE/kubernetes-issuer-token",
            allowed_roles: ["reader"],
            role_bindings: { reader: "Role/lease-reader" },
            max_ttl: "30m",
          },
        ],
      },
    });
    expect(guide.queryByRole("checkbox", { name: /stored credential rotation/ })).toBeNull();
    expect(guide.getByText(/serviceaccounts\/token/)).toBeVisible();
    expect(guide.getByText(/private_egress_cidrs/)).toBeVisible();
    await user.type(id, "/bad");
    expect(guide.queryByLabelText("Kubernetes configuration example")).toBeNull();
    expect(apiMock.dynamicSecretProviders).not.toHaveBeenCalled();
    expect(apiMock.previewDynamicLease).not.toHaveBeenCalled();
    expect(apiMock.issueDynamicLease).not.toHaveBeenCalled();
  });

  it("offers a live Kubernetes example only when its required fields and credential references match the server", async () => {
    const user = userEvent.setup();
    const base = await apiMock.dynamicSecretProviders();
    const requirements = [
      { key: "tenant_id", required: true, kind: "tenant" },
      { key: "id", required: true, kind: "identifier" },
      { key: "allowed_roles", required: true, kind: "role_allowlist" },
      { key: "max_ttl", required: false, kind: "duration" },
      { key: "endpoint", required: true, kind: "value" },
      { key: "namespace", required: true, kind: "value" },
      { key: "kubernetes_audience", required: true, kind: "value" },
      { key: "bearer_token_ref", required: true, kind: "credential_reference" },
      { key: "kubernetes_tls_ca_ref", required: false, kind: "credential_reference" },
      { key: "role_bindings", required: true, kind: "role_binding" },
    ].map((r) => ({ ...r, label: r.key, description: "Check the source" }));
    const provider = { type: "kubernetes", label: "Kubernetes", purpose: "Read a single ConfigMap.", requirements };
    const source = { ...base.configured_providers[0], type: "kubernetes", id: "orders", allowed_roles: ["reader"] };
    apiMock.dynamicSecretProviders.mockResolvedValue({ ...base, configured_providers: [source], supported_providers: [provider] });
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Add source" }));
    const guide = within(await screen.findByRole("region", { name: "Set up a temporary credential source" }));
    await user.selectOptions(guide.getByRole("combobox", { name: "Source type" }), "kubernetes");
    const id = guide.getByRole("textbox", { name: /Source ID/ });
    const example = () => guide.queryByLabelText("Kubernetes configuration example") as HTMLTextAreaElement | null;
    await user.type(id, "orders");
    expect(example()).toBeNull();
    expect(guide.getByRole("button", { name: "Use this source" })).toBeEnabled();
    expect(guide.queryByText(/stored credential rotation/i)).toBeNull();
    await user.type(id, "2");
    const doc = JSON.parse(example()?.value ?? "{}");
    expect(doc).not.toHaveProperty("secrets");
    expect(doc.secret_integrations.dynamic_providers[0]).toMatchObject({
      tenant_id: "t1",
      id: "orders2",
      type: "kubernetes",
      role_bindings: { reader: "Role/lease-reader" },
    });
    for (const bad of [
      requirements.filter((r) => r.key !== "namespace"),
      requirements.map((r) => (r.key === "bearer_token_ref" ? { ...r, kind: "value" } : r)),
      requirements.map((r) => (r.key === "kubernetes_audience" ? { ...r, required: false } : r)),
      [...requirements, { key: "extra", label: "Extra field", kind: "value", description: "Next version", required: true }],
    ]) {
      apiMock.dynamicSecretProviders.mockResolvedValue({ ...base, configured_providers: [], supported_providers: [{ ...provider, requirements: bad }] });
      await user.click(guide.getByRole("button", { name: "Check running sources" }));
      await waitFor(() => expect(example()).toBeNull());
      expect(guide.getByText("Source settings and requirements").closest("details")).toHaveAttribute("open");
      apiMock.dynamicSecretProviders.mockResolvedValue({ ...base, configured_providers: [source], supported_providers: [provider] });
      await user.click(guide.getByRole("button", { name: "Check running sources" }));
      await waitFor(() => expect(example()).not.toBeNull());
    }
    expect(apiMock.issueDynamicLease).not.toHaveBeenCalled();
  });

  it("uses the running provider lifetime bounds for the first selection, changes and preview", async () => {
    const user = userEvent.setup();
    const base = await apiMock.dynamicSecretProviders();
    const make = (type: string, min: number, max: number) => ({
      ...base.configured_providers[0],
      id: type,
      type,
      minimum_ttl_seconds: min,
      maximum_ttl_seconds: max,
    });
    apiMock.dynamicSecretProviders.mockResolvedValue({
      ...base,
      configured_providers: [
        make("kubernetes", 600, 600),
        make("aws-sts", 900, 1080),
        make("aws-iam", 900, 900),
        make("future", 733, 800),
        make("invalid", 900, 899),
        make("no-maximum", 1234, 0),
        base.configured_providers[0],
      ],
    });
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Open temporary credential" }));
    const ttl = await screen.findByLabelText("Lifetime in seconds");
    const source = screen.getByLabelText("Configured provider");
    const review = screen.getByRole("button", { name: "Review without creating" });
    await waitFor(() => expect(ttl).toHaveValue(600));
    expect(ttl).toHaveAttribute("min", "600");
    expect(ttl).toHaveAttribute("max", "600");
    expect(screen.getByText(/no room to renew/i)).toBeVisible();
    expect(review).toBeEnabled();
    await user.selectOptions(source, "aws-iam");
    expect(ttl).toHaveValue(900);
    await user.selectOptions(source, "future");
    expect(ttl).toHaveValue(733);
    await user.selectOptions(source, "no-maximum");
    expect(ttl).toHaveValue(1234);
    expect(ttl).not.toHaveAttribute("max");
    expect(review).toBeEnabled();
    await user.selectOptions(source, "invalid");
    expect(review).toBeDisabled();
    expect(screen.getByText(/shorter than the provider minimum/i)).toBeVisible();
    await user.selectOptions(source, "payments-db");
    expect(ttl).toHaveValue(900);
    expect(ttl).toHaveAttribute("min", "1");
    await user.selectOptions(source, "aws-sts");
    expect(ttl).toHaveValue(900);
    expect(ttl).toHaveAttribute("min", "900");
    for (const value of ["899", "1081", "900.5"]) {
      await user.clear(ttl);
      await user.type(ttl, value);
      expect(review).toBeDisabled();
    }
    expect(apiMock.previewDynamicLease).not.toHaveBeenCalled();
    await user.clear(ttl);
    await user.type(ttl, "900");
    await user.click(review);
    await waitFor(() => expect(apiMock.previewDynamicLease).toHaveBeenCalledWith({ provider: "aws-sts", role: "readonly-reporting", ttl_seconds: 900 }));
    expect(apiMock.issueDynamicLease).not.toHaveBeenCalled();
  });

  it("offers scoped Redis and MongoDB readers before activation without copying a previous rotation choice", async () => {
    const user = userEvent.setup();
    const view = secretsRuntime(false);
    view.items.push(secretsCapabilityItem("F65", ["listDynamicSecretProviders"], false));
    renderSecretsWithRuntime(view, "/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Add source" }));
    const guide = within(await screen.findByRole("region", { name: "Enable the secret store before adding a source" }));
    const kind = guide.getByRole("combobox", { name: "Source type" });
    const id = guide.getByRole("textbox", { name: /Source ID/ });
    const rotation = () => guide.queryByRole("checkbox", { name: "Include stored credential rotation" });
    await user.type(id, "orders");
    await user.click(guide.getByRole("checkbox", { name: "Include stored credential rotation" }));
    const example = (name: string) => {
      const input = guide.getByLabelText(name + " configuration example") as HTMLTextAreaElement;
      expect(input.readOnly).toBe(true);
      const template = JSON.parse(input.value);
      expect(template.secrets).toEqual({ enable_api: true });
      expect(template.secret_integrations.dynamic_providers).toHaveLength(1);
      return template.secret_integrations.dynamic_providers[0];
    };
    const common = { tenant_id: "t1", id: "orders", allowed_roles: ["reader"], max_ttl: "15m" };
    await user.selectOptions(kind, "redis");
    expect(rotation()).toBeNull();
    expect(example("Redis")).toEqual({
      ...common,
      type: "redis",
      addr: "REPLACE_HOST:6379",
      password_ref: "file:/REPLACE/redis-password",
      redis_tls_ca_ref: "file:/REPLACE/root.crt",
      redis_tls_server_name: "REPLACE_HOST",
      redis_acl_roles: { reader: { key_prefixes: ["REPLACE_PREFIX:"], commands: ["get"] } },
    });
    expect(guide.getByText(/ACL SAVE/)).toBeVisible();
    await user.selectOptions(kind, "mongodb");
    expect(guide.queryByLabelText("Redis configuration example")).toBeNull();
    expect(rotation()).not.toBeChecked();
    expect(example("MongoDB")).toEqual({
      ...common,
      type: "mongodb",
      database: "REPLACE_DATABASE",
      admin_dsn_ref: "file:/REPLACE/mongodb-uri",
      tls_ca_ref: "file:/REPLACE/root.crt",
    });
    expect(guide.getByText(/tls=true/)).toBeVisible();
    await user.click(guide.getByRole("checkbox", { name: "Include stored credential rotation" }));
    expect(example("MongoDB").allow_static_rotation).toBe(true);
    await user.selectOptions(kind, "redis");
    expect(example("Redis")).not.toHaveProperty("allow_static_rotation");
    await user.type(id, "/bad");
    expect(guide.queryByLabelText("Redis configuration example")).toBeNull();
    expect(apiMock.dynamicSecretProviders).not.toHaveBeenCalled();
    expect(apiMock.issueDynamicLease).not.toHaveBeenCalled();
    expect(apiMock.previewDynamicLease).not.toHaveBeenCalled();
  });

  it.each([
    ["redis", "Redis", ["addr", "password_ref", "redis_acl_roles", "redis_tls_ca_ref", "redis_tls_server_name"]],
    ["mongodb", "MongoDB", ["database", "admin_dsn_ref", "tls_ca_ref", "allow_static_rotation"]],
  ] as const)("offers %s examples only for a matching catalog, before registration", async (type, label, keys) => {
    const user = userEvent.setup();
    const base = await apiMock.dynamicSecretProviders();
    const requirements = keys.map((key) => ({
      key,
      label: key,
      kind: key.endsWith("_ref") ? "credential_reference" : "value",
      description: key,
      required: !["tls_ca_ref", "redis_tls_ca_ref", "allow_static_rotation"].includes(key),
    }));
    const source = { ...base.configured_providers[0], id: "orders", type, allowed_roles: ["reader"], static_rotation_roles: [] };
    const provider = { type, label, purpose: "Prepare a reader.", requirements };
    apiMock.dynamicSecretProviders.mockResolvedValue({ ...base, configured_providers: [source], supported_providers: [provider] });
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Add source" }));
    const guide = within(await screen.findByRole("region", { name: "Set up a temporary credential source" }));
    await user.selectOptions(guide.getByRole("combobox", { name: /Source type/ }), type);
    const id = guide.getByRole("textbox", { name: /Source ID/ });
    await user.type(id, "orders2");
    const example = () => guide.queryByLabelText(label + " configuration example") as HTMLTextAreaElement | null;
    const tpl = JSON.parse(example()?.value ?? "{}");
    expect(tpl).not.toHaveProperty("secrets");
    expect(tpl.secret_integrations.dynamic_providers[0]).toMatchObject({ type, id: "orders2", tenant_id: "t1" });
    await user.clear(id);
    await user.type(id, "orders");
    expect(example()).toBeNull();
    expect(guide.getByRole("button", { name: "Use this source" })).toBeEnabled();
    if (type === "redis") expect(guide.queryByText(/stored credential rotation/i)).toBeNull();
    await user.type(id, "3");
    expect(example()).not.toBeNull();
    const extra = { key: "required_option", label: "New required field", kind: "value", description: "Contact the administrator", required: true };
    apiMock.dynamicSecretProviders.mockResolvedValue({
      ...base,
      configured_providers: [],
      supported_providers: [{ ...provider, requirements: [...requirements, extra] }],
    });
    await user.click(guide.getByRole("button", { name: "Check running sources" }));
    await waitFor(() => expect(example()).toBeNull());
    expect(guide.getByText("New required field")).toBeVisible();
    expect(apiMock.issueDynamicLease).not.toHaveBeenCalled();
  });

  it("checks the running MySQL catalog before offering a template and does not replace a live source", async () => {
    const user = userEvent.setup();
    const base = await apiMock.dynamicSecretProviders();
    const mysql = {
      type: "mysql",
      label: "MySQL / MariaDB",
      purpose: "Scoped MySQL access.",
      requirements: ["admin_dsn_ref", "database", "addr", "account_host", "tls_ca_ref", "allow_static_rotation"].map((key) => ({
        key,
        label: key,
        kind: key.endsWith("_ref") ? "credential_reference" : "value",
        required: !["tls_ca_ref", "allow_static_rotation"].includes(key),
        description: key,
      })),
    };
    const source = { ...base.configured_providers[0], id: "payments", type: "mysql", allowed_roles: ["reader"], static_rotation_roles: ["reader"] };
    apiMock.dynamicSecretProviders.mockResolvedValue({ ...base, configured_providers: [source], supported_providers: [mysql] });
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Add source" }));
    const guide = within(await screen.findByRole("region", { name: "Set up a temporary credential source" }));
    await user.selectOptions(guide.getByRole("combobox", { name: /Source type/ }), "mysql");
    const id = guide.getByRole("textbox", { name: /Source ID/ });
    await user.type(id, "payments-east");
    const example = guide.getByLabelText("MySQL configuration example");
    expect(example).toHaveAttribute("readonly");
    const parsed = JSON.parse((example as HTMLTextAreaElement).value);
    expect(parsed.secrets).toBeUndefined();
    expect(parsed.secret_integrations.dynamic_providers[0]).toMatchObject({ tenant_id: "t1", type: "mysql", id: "payments-east" });
    expect(parsed.secret_integrations.dynamic_providers[0].allow_static_rotation).toBeUndefined();
    await user.clear(id);
    await user.type(id, "payments");
    expect(guide.queryByLabelText("MySQL configuration example")).toBeNull();
    expect(guide.getByText(/running source permits stored credential rotation/)).toBeVisible();
    expect(guide.getByRole("button", { name: "Use this source" })).toBeEnabled();
    expect(apiMock.issueDynamicLease).not.toHaveBeenCalled();
    expect(apiMock.runSecretRotation).not.toHaveBeenCalled();
  });

  it("takes Add source to a tenant-bound setup without requesting a credential or exposing infrastructure configuration", async () => {
    const user = userEvent.setup();
    const base = await apiMock.dynamicSecretProviders();
    apiMock.dynamicSecretProviders.mockResolvedValue({ ...base, configured_providers: [] });
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Add source" }));
    const panel = within(await screen.findByRole("region", { name: "Set up a temporary credential source" }));
    expect(panel.getByRole("heading", { name: "Set up a temporary credential source" })).toHaveFocus();
    const kind = panel.getByRole("combobox", { name: /Source type/ });
    expect((kind as HTMLSelectElement).options).toHaveLength(base.supported_providers.length + 1);
    await user.selectOptions(kind, "postgresql");
    const id = panel.getByRole("textbox", { name: /Source ID/ });
    await user.type(id, "orders-reports");
    expect(panel.getByText("trstctl prepare-source --tenant t1 --type postgresql --id orders-reports")).toBeVisible();
    expect(panel.getByText(/type add .*one restart/i)).toBeVisible();
    expect(panel.queryByText(/--enable-api/)).toBeNull();
    const json = panel.getByRole("textbox", { name: "PostgreSQL configuration example" });
    expect(json).toHaveAttribute("readonly");
    expect(json).toHaveClass("ui-input");
    const config = JSON.parse((json as HTMLTextAreaElement).value);
    expect(config.secret_integrations.dynamic_providers).toEqual([
      expect.objectContaining({
        type: "postgresql",
        tenant_id: "t1",
        id: "orders-reports",
        allowed_roles: ["reader"],
        max_ttl: "15m",
        admin_dsn_ref: "file:/REPLACE/postgres-dsn",
        tls_ca_ref: "file:/REPLACE/root.crt",
      }),
    ]);
    expect(panel.getByText(/trstctl --check-config/)).toBeInTheDocument();
    expect(panel.getByText(/one dynamic_providers array/)).toBeVisible();
    expect(panel.getByText(/cannot verify provider access/)).toBeVisible();
    expect(panel.getByText(/Restart the control plane/)).toBeInTheDocument();
    expect(panel.getByText(/No matching source is visible/)).toBeInTheDocument();
    expect(panel.queryByRole("button", { name: "Use this source" })).not.toBeInTheDocument();
    await user.selectOptions(kind, "mysql");
    expect(panel.queryByLabelText("PostgreSQL configuration example")).not.toBeInTheDocument();
    expect(panel.getByText("Issue short-lived mysql access.")).toBeInTheDocument();
    expect(panel.getByText("Credential reference")).toBeInTheDocument();
    expect(panel.getAllByRole("textbox")).toHaveLength(1);
    expect(apiMock.previewDynamicLease).not.toHaveBeenCalled();
    expect(apiMock.issueDynamicLease).not.toHaveBeenCalled();
  });

  it("keeps static PostgreSQL permission explicit and clears it when the example changes", async () => {
    const user = userEvent.setup();
    const base = await apiMock.dynamicSecretProviders();
    apiMock.dynamicSecretProviders.mockResolvedValue({ ...base, configured_providers: [] });
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Add source" }));
    const guide = within(await screen.findByRole("region", { name: "Set up a temporary credential source" }));
    const kind = guide.getByRole("combobox", { name: /Source type/ });
    const id = guide.getByRole("textbox", { name: /Source ID/ });
    await user.selectOptions(kind, "postgresql");
    await user.type(id, "reports-primary");
    const readExample = () =>
      JSON.parse((guide.getByLabelText("PostgreSQL configuration example") as HTMLTextAreaElement).value).secret_integrations.dynamic_providers[0];
    const option = () => guide.getByRole("checkbox", { name: "Include stored credential rotation" });
    expect(readExample().allow_static_rotation).toBeUndefined();
    expect(option()).not.toBeChecked();
    await user.click(option());
    expect(readExample()).toMatchObject({ allow_static_rotation: true, id: "reports-primary", allowed_roles: ["reader"], tenant_id: "t1" });
    expect(guide.getByText(/TRSTCTL_CONFIG_FILE=/)).toBeVisible();
    expect(guide.getByText("TRSTCTL_CONFIG_FILE=/etc/trstctl/config.json trstctl --check-config", { selector: "code" })).toBeVisible();
    expect(guide.getByText(/one dynamic_providers array/)).toBeVisible();
    expect(guide.getByText(/cannot verify provider access/)).toBeVisible();
    expect(guide.getByText(/Replace the example path with the service configuration file/)).toBeVisible();
    await user.type(id, "2");
    expect(option()).not.toBeChecked();
    expect(readExample().allow_static_rotation).toBeUndefined();
    await user.click(option());
    await user.selectOptions(kind, "mysql");
    expect(guide.queryByRole("checkbox")).toBeNull();
    await user.selectOptions(kind, "postgresql");
    expect(readExample().allow_static_rotation).toBeUndefined();
    expect(apiMock.issueDynamicLease).not.toHaveBeenCalled();
    expect(apiMock.runSecretRotation).not.toHaveBeenCalled();
  });
  it("distinguishes unknown static permission, a lease-only source and an authorized stored role", async () => {
    const user = userEvent.setup();
    const base = await apiMock.dynamicSecretProviders();
    const source = { ...base.configured_providers[0], id: "qa-primary", type: "postgresql", allowed_roles: ["reader", "temporary"] };
    apiMock.dynamicSecretProviders.mockResolvedValue({ ...base, configured_providers: [source] });
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Add source" }));
    const guide = within(await screen.findByRole("region", { name: "Set up a temporary credential source" }));
    await user.selectOptions(guide.getByRole("combobox", { name: /Source type/ }), "postgresql");
    await user.type(guide.getByRole("textbox", { name: /Source ID/ }), "qa-primary");
    expect(guide.getByText(/server did not report which roles/)).toBeVisible();
    const refresh = async (roles: string[]) => {
      apiMock.dynamicSecretProviders.mockResolvedValue({ ...base, configured_providers: [{ ...source, static_rotation_roles: roles }] });
      await user.click(guide.getByRole("button", { name: "Check running sources" }));
    };
    await refresh([]);
    expect(await guide.findByText(/Stored credential rotation is off/)).toBeVisible();
    await refresh(["reader"]);
    const summary = within(await guide.findByRole("region", { name: "Stored credential rotation" }));
    expect(await summary.findByText("reader")).toBeVisible();
    expect(summary.queryByText("temporary")).toBeNull();
    expect(summary.getByText(/Review rotation plan/)).toBeVisible();
    await refresh(["invisible"]);
    expect(await summary.findByText(/server did not report which roles/)).toBeVisible();
    expect(summary.queryByText("reader")).toBeNull();
    expect(summary.queryByText("invisible")).toBeNull();
    expect(apiMock.previewSecretRotation).not.toHaveBeenCalled();
    expect(apiMock.runSecretRotation).not.toHaveBeenCalled();
  });
  it("only hands a visible, matching source to the lease form after a refresh", async () => {
    const user = userEvent.setup();
    const base = await apiMock.dynamicSecretProviders();
    const earlier = base.configured_providers[0];
    const next = { ...earlier, id: "orders", type: "mysql", allowed_roles: ["reader"] };
    apiMock.dynamicSecretProviders.mockResolvedValue({ ...base, configured_providers: [earlier, next] });
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Add source" }));
    const panel = within(await screen.findByRole("region", { name: "Set up a temporary credential source" }));
    await user.selectOptions(panel.getByRole("combobox", { name: /Source type/ }), "postgresql");
    await user.type(panel.getByRole("textbox", { name: /Source ID/ }), "orders");
    expect(panel.getByText(/already used by another source type/)).toBeInTheDocument();
    expect(panel.queryByText(/Restart the control plane/)).not.toBeInTheDocument();
    expect(panel.queryByRole("button", { name: "Use this source" })).not.toBeInTheDocument();
    expect(panel.queryByLabelText("PostgreSQL configuration example")).not.toBeInTheDocument();
    const refresh = panel.getByRole("button", { name: "Check running sources" });
    apiMock.dynamicSecretProviders.mockResolvedValue({ ...base, configured_providers: [earlier, { ...next, type: "postgresql", ready: false }] });
    await user.click(refresh);
    expect(await panel.findByText(/cannot offer a lease/)).toBeInTheDocument();
    expect(panel.queryByRole("button", { name: "Use this source" })).not.toBeInTheDocument();
    apiMock.dynamicSecretProviders.mockResolvedValue({ ...base, configured_providers: [earlier, { ...next, type: "postgresql" }] });
    await user.click(refresh);
    await user.click(await panel.findByRole("button", { name: "Use this source" }));
    expect(screen.queryByRole("region", { name: "Set up a temporary credential source" })).not.toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: /Configured provider/ })).toHaveValue("orders");
    expect(screen.getByText("Configured source · orders")).toBeVisible();
    expect(screen.getByText(/To verify access, issue a short-lived credential/)).toBeVisible();
    expect(screen.queryByText(/Connected now/)).toBeNull();
    expect(screen.getByRole("combobox", { name: /Allowed role/ })).toHaveValue("reader");
    expect(apiMock.previewDynamicLease).not.toHaveBeenCalled();
    expect(apiMock.issueDynamicLease).not.toHaveBeenCalled();
  });

  it("keeps a one-time credential visible when copying fails and reports success only after a confirmed write", async () => {
    const user = userEvent.setup();
    const copy = vi
      .spyOn(navigator.clipboard, "writeText")
      .mockRejectedValueOnce(new DOMException("Denied", "NotAllowedError"))
      .mockResolvedValueOnce(undefined);
    try {
      render(
        <RevealPanel value="disposable" title="Temporary access" onDismiss={() => undefined}>
          Keep this private
        </RevealPanel>,
      );
      const action = screen.getByRole("button", { name: "Copy once" });
      await user.click(action);
      expect(await screen.findByRole("alert")).toHaveTextContent("Clipboard access failed");
      expect(screen.getByText("disposable")).toBeInTheDocument();
      expect(screen.queryByText("Copied from this reveal panel.")).not.toBeInTheDocument();
      await user.click(action);
      expect(await screen.findByText("Copied from this reveal panel.")).toBeInTheDocument();
      expect(screen.queryByRole("alert")).not.toBeInTheDocument();
      expect(copy).toHaveBeenCalledTimes(2);
    } finally {
      copy.mockRestore();
    }
  });

  it("takes the scanning primary action to the runnable local scan form", async () => {
    const user = userEvent.setup();
    renderSecrets("/secrets/scanning");

    expect(await screen.findByRole("heading", { name: "Find leaked secrets in code" })).toBeInTheDocument();
    await user.click(within(screen.getByRole("group", { name: "Do next" })).getByRole("button", { name: "Start a scan" }));
    expect(screen.getByRole("textbox", { name: "Path" })).toHaveFocus();
    expect(screen.getByRole("form", { name: "Run secret scan" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Discover" })).not.toBeInTheDocument();
  });

  it("opens with a served secrets risk cockpit instead of navigation-only KPI links", async () => {
    apiMock.secretRotationSchedules.mockResolvedValueOnce({
      items: [
        {
          id: "schedule-1",
          tenant_id: "t1",
          name: "payments-db",
          provider: "postgresql",
          key: "app/db/password",
          old_ref: "version:3",
          interval_seconds: 86400,
          enabled: true,
          next_run_at: new Date(Date.now() - 3_600_000).toISOString(),
          last_run_status: "delivery_failed",
          last_error: "destination did not confirm the new version",
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        },
      ],
    });
    renderSecrets();

    expect(await screen.findByRole("heading", { level: 1, name: "Secrets & Access" })).toBeInTheDocument();
    const health = await screen.findByRole("list", { name: "Secrets and access health" });
    expect(within(health).getByRole("link", { name: /1 leaked-secret finding/i })).toHaveAttribute("href", "/secrets/scanning");
    expect(within(health).getByRole("link", { name: /1 overdue rotation/i })).toHaveAttribute("href", "/secrets?focus=rotation");
    expect(within(health).getByRole("link", { name: /1 failed delivery/i })).toHaveAttribute("href", "/secrets/sync");
    expect(within(health).getByRole("link", { name: /0 secrets without an owner/i })).toHaveAttribute("href", "/secrets?owner=missing");

    const attention = screen.getByRole("list", { name: "Secrets and access attention" });
    expect(within(attention).getByText("payments-db")).toBeInTheDocument();
    expect(within(attention).getByText(/destination did not confirm/i)).toBeInTheDocument();
    expect(within(attention).getByRole("link", { name: "Repair delivery" })).toHaveAttribute("href", "/secrets/sync");
  });

  it("moves the three direct secrets jobs to their first safe field", async () => {
    const user = userEvent.setup();

    renderSecrets();
    await user.click(within(await screen.findByRole("group", { name: "Do next" })).getByRole("button", { name: "Add secret" }));
    expect(document.getElementById("secret-create-name")).toHaveFocus();

    cleanup();
    renderSecrets("/secrets/access");
    await user.click(within(await screen.findByRole("group", { name: "Do next" })).getByRole("button", { name: "Grant access" }));
    expect(screen.getByLabelText("Your signed-in subject")).toHaveFocus();

    cleanup();
    renderSecrets("/secrets/developer");
    await user.click(within(await screen.findByRole("group", { name: "Do next" })).getByRole("button", { name: "Plan access" }));
    expect(screen.getByLabelText("Secret name")).toHaveFocus();

    cleanup();
    renderSecrets("/secrets/sharing");
    await user.click(within(await screen.findByRole("group", { name: "Do next" })).getByRole("button", { name: "Create one-time share" }));
    expect(await screen.findByLabelText("Value to share")).toHaveFocus();
  });

  it("keeps advanced access closed and opens one secret-engine task at a time", async () => {
    const user = userEvent.setup();
    renderSecrets("/secrets/access");
    expect(await screen.findByRole("heading", { name: "Create a scoped access key" })).toBeInTheDocument();
    expect(screen.getByText("Machine login administration").closest("details")).not.toHaveAttribute("open");
    expect(screen.queryByRole("heading", { name: "Developer access" })).not.toBeInTheDocument();

    cleanup();
    renderSecrets("/secrets/developer");
    expect(await screen.findByRole("heading", { name: "Developer access" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Create a scoped access key" })).not.toBeInTheDocument();

    cleanup();
    renderSecrets("/secrets/engines");
    const chooser = (await screen.findByRole("heading", { name: "Choose what you want to do" })).closest("section") as HTMLElement;
    expect(screen.queryByRole("heading", { name: "Dynamic secrets" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "PKI as a secret" })).not.toBeInTheDocument();
    await user.click(within(chooser).getByRole("button", { name: "Open temporary credential" }));
    expect(screen.getByRole("heading", { name: "Temporary backend credentials" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "PKI as a secret" })).not.toBeInTheDocument();
    await user.click(within(chooser).getByRole("button", { name: "Open certificate request" }));
    expect(screen.queryByRole("heading", { name: "Dynamic secrets" })).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "PKI as a secret" })).toBeInTheDocument();
  });

  it("reviews an AWS decoy without effects, then binds the creation to that review", async () => {
    const user = userEvent.setup();
    const created = {
      id: "33333333-3333-4333-8333-333333333333",
      kind: "aws",
      name: "qa-bait",
      placement: "qa/trap",
      state: "active",
      created_at: "2026-10-03T00:00:00Z",
      aws_account_config_id: "qa-aws",
      aws_account_id: "123456789012",
      aws_access_key_id: "AKIAEXAMPLE00000001",
      access_key_id: "AKIAEXAMPLE00000001",
      secret_access_key: "one-time-bait-secret",
      aws_lease_id: "lease-qa",
      aws_regions: ["us-east-1"],
      aws_poll_interval_seconds: 60,
      alarm_generation: 0,
    };
    apiMock.createAWSHoneyToken.mockResolvedValue(created);
    apiMock.getAWSHoneyToken.mockResolvedValue({ ...created, secret_access_key: undefined, lease: { state: "active" }, monitoring: [], uses: [] });
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Open decoy credentials" }));
    const aws = within(await screen.findByRole("region", { name: "AWS IAM decoy keys" }));
    // The decoy workflows load on demand; the form follows its account list.
    await user.type(await aws.findByRole("textbox", { name: "Decoy name" }), " qa-bait ");
    await user.type(aws.getByRole("textbox", { name: "Intended placement" }), " qa/trap ");
    await user.clear(aws.getByRole("spinbutton", { name: "Key lifetime in seconds" }));
    await user.type(aws.getByRole("spinbutton", { name: "Key lifetime in seconds" }), "120");
    await user.click(aws.getByRole("button", { name: "Review AWS decoy creation" }));
    expect(await aws.findByRole("heading", { name: "Review IAM key and monitoring effects" })).toBeInTheDocument();
    expect(apiMock.createAWSHoneyToken).not.toHaveBeenCalled();
    expect(apiMock.previewAWSHoneyToken).toHaveBeenCalledWith({ account_id: "qa-aws", name: "qa-bait", placement: "qa/trap", ttl_seconds: 120 });
    await user.type(aws.getByRole("textbox", { name: "Decoy name" }), "changed");
    expect(aws.queryByRole("button", { name: "Create AWS decoy key" })).not.toBeInTheDocument();
    await user.clear(aws.getByRole("textbox", { name: "Decoy name" }));
    await user.type(aws.getByRole("textbox", { name: "Decoy name" }), " qa-bait ");
    await user.click(aws.getByRole("button", { name: "Review AWS decoy creation" }));
    expect(await aws.findByRole("button", { name: "Create AWS decoy key" })).toBeInTheDocument();
    expect(apiMock.previewAWSHoneyToken).toHaveBeenLastCalledWith({ account_id: "qa-aws", name: "qa-bait", placement: "qa/trap", ttl_seconds: 120 });
    await user.click(aws.getByRole("button", { name: "Create AWS decoy key" }));
    await waitFor(() =>
      expect(apiMock.createAWSHoneyToken).toHaveBeenCalledWith(
        { account_id: "qa-aws", name: "qa-bait", placement: "qa/trap", ttl_seconds: 120, preview_fingerprint: "sha256:qa-aws-reviewed" },
        expect.any(String),
      ),
    );
    expect(await aws.findByText("one-time-bait-secret")).toBeInTheDocument();
  });

  it("refuses to imply delivery when no secret destination is configured", async () => {
    const user = userEvent.setup();
    const catalog = syncTargetCatalogFixture();
    apiMock.secretSyncTargets.mockResolvedValueOnce({
      ...catalog,
      configured_targets: [],
      targets: catalog.targets.map((target) => ({ ...target, configured: false })),
    });

    renderSecrets("/secrets/sync");

    expect(await screen.findByText("No destination is set up yet")).toBeInTheDocument();
    expect(apiMock.secretSyncTargets).toHaveBeenCalledTimes(1);
    expect(apiMock.secretSyncWorkloadIdentitySources).toHaveBeenCalledTimes(1);
    expect(apiMock.workloadAttesterTrustSources).toHaveBeenCalledTimes(1);
    expect(screen.getByText(/will not accept a made-up target name/i)).toBeInTheDocument();
    expect(screen.queryByRole("form", { name: "Sync stored secret" })).not.toBeInTheDocument();
    await user.click(within(screen.getByRole("group", { name: "Do next" })).getByRole("button", { name: "Set up secret sync" }));
    const setup = screen.getByRole("region", { name: "Secret sync setup" });
    expect(setup).toHaveFocus();
    expect(within(setup).getByText(/secret_integrations.sync_targets/)).toBeInTheDocument();
    expect(within(setup).getByText(/Restart the control plane/)).toBeInTheDocument();
  });

  it("marks the sync targets whose pushes are signed (OD-12)", async () => {
    const catalog = syncTargetCatalogFixture();
    apiMock.secretSyncTargets.mockResolvedValueOnce({
      ...catalog,
      targets: catalog.targets.map((target) =>
        target.id === "ci" ? { ...target, capabilities: ["ci-secret", "generic-json", "signed-payload", "outbox-delivery"] } : target,
      ),
    });

    renderSecrets("/secrets/sync");

    const table = await screen.findByRole("table", { name: "Secret sync provider catalog" });
    expect(apiMock.secretSyncTargets).toHaveBeenCalledTimes(1);
    const signed = within(table).getAllByText("Signed: the receiver verifies X-Trstctl-Signature with the shared key");
    expect(signed).toHaveLength(1);
    const row = signed[0].closest("tr");
    expect(row).not.toBeNull();
    expect(within(row as HTMLElement).getByText("Generic CI secret endpoint")).toBeInTheDocument();
  });

  it.each(["rotate", "delete"] as const)("opens the %s controls with the selected name and a fresh confirmation", async (action) => {
    const user = userEvent.setup();
    renderSecrets();
    const table = await screen.findByRole("table", { name: "Native secret metadata" });
    const section = screen.getByText(/Rotate, schedule, or delete/).closest("details")!;
    const prepare = async () => {
      await user.click(within(table).getByRole("button", { name: /more actions for app\/db\/password/i }));
      await user.click(screen.getByRole("button", { name: new RegExp("prepare " + action, "i") }));
    };
    expect(section.open).toBe(false);
    await prepare();
    expect(section.open).toBe(true);
    const form = within(screen.getByRole("form", { name: new RegExp("^" + action + " secret$", "i") }));
    const name = form.getByLabelText(new RegExp("Secret to " + action, "i"));
    const entry = form.getByLabelText(action === "rotate" ? "Replacement value" : "Type the exact secret name");
    expect(entry).toHaveFocus();
    expect(name).toHaveValue("app/db/password");
    await user.type(entry, "pending-input");
    await user.clear(name);
    expect(entry).toHaveValue("");
    await user.type(name, "another/item");
    await user.type(entry, "another-input");
    await user.click(section.querySelector("summary")!);
    expect(section.open).toBe(false);
    await prepare();
    expect(section.open).toBe(true);
    expect(name).toHaveValue("app/db/password");
    expect(entry).toHaveValue("");
    expect(entry).toHaveFocus();
    expect(apiMock.rotateSecret).not.toHaveBeenCalled();
    expect(apiMock.deleteSecret).not.toHaveBeenCalled();
  });

  it("lists metadata, creates, reveals, rotates, and deletes native secrets without storage writes", async () => {
    const storageSpy = vi.spyOn(Storage.prototype, "setItem");
    const user = userEvent.setup();
    renderSecrets();

    expect(await screen.findByRole("heading", { name: "Secrets & Access" })).toBeInTheDocument();
    expect(await screen.findByRole("table", { name: "Native secret metadata" })).toBeInTheDocument();
    expect(screen.getByRole("searchbox", { name: "Search native secret metadata" })).toBeInTheDocument();
    expect(screen.getByText("app/db/password")).toBeInTheDocument();
    expect(screen.getByText("Payments platform")).toBeInTheDocument();
    expect(screen.getByText("production")).toBeInTheDocument();
    const metadataTable = screen.getByRole("table", { name: "Native secret metadata" });
    expect(within(metadataTable).getAllByRole("columnheader")).toHaveLength(5);
    expect(within(metadataTable).queryByRole("columnheader", { name: "Engine" })).not.toBeInTheDocument();
    expect(within(metadataTable).queryByRole("columnheader", { name: "Version" })).not.toBeInTheDocument();
    expect(within(metadataTable).queryByRole("columnheader", { name: "Created" })).not.toBeInTheDocument();
    expect(within(metadataTable).queryByText("native store")).not.toBeInTheDocument();
    expect(within(metadataTable).queryByText("v3")).not.toBeInTheDocument();
    expect(screen.getByRole("form", { name: "Run provider or connector rotation" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Scheduled rotations" })).toBeInTheDocument();
    expect(screen.queryByText("Scheduled rotation and downstream sync aren't in the console yet")).not.toBeInTheDocument();
    expect(screen.getByText("Secret-change approvals")).toBeInTheDocument();
    expect(screen.getByText("No pending secret changes captured in this browser session.")).toBeInTheDocument();
    expect(screen.queryByText("Secret-change approvals aren't in the console yet")).not.toBeInTheDocument();
    expect(screen.queryByText("SUPER-SECRET")).not.toBeInTheDocument();

    // Machine-login administration is a served console surface now (C-S4):
    // methods + session ledger render, and no dead-end text remains.
    cleanup();
    renderSecrets("/secrets/access");
    expect(await screen.findByRole("heading", { name: "Auth methods" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Issued sessions" })).toBeInTheDocument();
    expect(screen.getByRole("group", { name: "Scrollable columns for Issued sessions" })).toHaveAttribute("tabindex", "0");
    expect(repeatedRegionNames(document.body)).toEqual([]);
    expect(screen.getByText("Machine login administration").closest("details")).not.toHaveAttribute("open");
    expect(screen.queryByText(/isn't in the console yet/)).not.toBeInTheDocument();

    // Sync and platform-integration posture live on the Sync workspace tab.
    cleanup();
    renderSecrets("/secrets/sync");
    await waitFor(() => expect(apiMock.cloudSecretManagers).toHaveBeenCalled());
    expect(screen.queryByText("CAP-SEC-04")).not.toBeInTheDocument();
    expect(screen.getByText("4 discovery providers, 3 sync targets configured")).toBeInTheDocument();
    expect(screen.getAllByText("HashiCorp Vault KV").length).toBeGreaterThan(0);
    expect(screen.getByText("not supported")).toBeInTheDocument();
    await waitFor(() => expect(apiMock.kubernetesSecretOperator).toHaveBeenCalled());
    expect(screen.queryByText("CAP-SECR-04")).not.toBeInTheDocument();
    expect(screen.getByText("TrstctlSecretSync - served")).toBeInTheDocument();
    expect(screen.getAllByText("StatefulSet").length).toBeGreaterThan(0);
    await waitFor(() => expect(apiMock.secretWorkloadInjection).toHaveBeenCalled());
    expect(screen.queryByText("CAP-SECR-05")).not.toBeInTheDocument();
    expect(screen.getByText("TrstctlSecretInjection - served")).toBeInTheDocument();
    expect(screen.getByText("Shared-volume file injection")).toBeInTheDocument();
    await waitFor(() => expect(apiMock.unvaultedSecrets).toHaveBeenCalled());
    expect(screen.queryByText("CAP-SECR-07")).not.toBeInTheDocument();
    expect(screen.getByText("1 leaked findings, 4 vaults visible, 3 sync targets configured")).toBeInTheDocument();
    expect(screen.getByText("Git repository secret scanning: 1")).toBeInTheDocument();
    expect(screen.getAllByText("AWS Secrets Manager").length).toBeGreaterThan(0);

    cleanup();
    renderSecrets();
    await screen.findByText("app/db/password");
    await user.type(screen.getByRole("searchbox", { name: "Search native secret metadata" }), "cache");
    expect(screen.getByText("No secret metadata matches the current search.")).toBeInTheDocument();
    expect(screen.queryByText("app/db/password")).not.toBeInTheDocument();
    await user.clear(screen.getByRole("searchbox", { name: "Search native secret metadata" }));
    expect(screen.getByText("app/db/password")).toBeInTheDocument();

    const metadataRow = screen.getAllByRole("row", { name: /app\/db\/password/i })[0];
    expect(within(metadataRow).getAllByRole("button")).toHaveLength(3);
    expect(within(metadataRow).queryByRole("button", { name: /prepare rotate/i })).not.toBeInTheDocument();
    expect(within(metadataRow).queryByRole("button", { name: /prepare delete/i })).not.toBeInTheDocument();
    await user.click(within(metadataRow).getByRole("button", { name: /view metadata for app\/db\/password/i }));
    const drawer = screen.getByRole("dialog", { name: "Secret metadata" });
    expect(within(drawer).getByText("app/db/password")).toBeInTheDocument();
    expect(within(drawer).getByText("native store")).toBeInTheDocument();
    expect(within(drawer).getByText("v3")).toBeInTheDocument();
    expect(within(drawer).queryByText("SUPER-SECRET")).not.toBeInTheDocument();
    await user.click(within(drawer).getByRole("button", { name: /close/i }));

    expect(screen.queryByRole("form", { name: "Create secret" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Add secret" }));
    const createForm = within(screen.getByRole("form", { name: "Create secret" }));
    expect(createForm.getByLabelText("Secret name")).toHaveFocus();
    await user.type(createForm.getByLabelText("Secret name"), "app/cache/token");
    await user.type(createForm.getByLabelText("Secret value"), "new-secret-value");
    await user.selectOptions(createForm.getByLabelText("Owner"), "11111111-1111-4111-8111-111111111111");
    expect(createForm.queryByRole("button", { name: /create reviewed secret/i })).not.toBeInTheDocument();
    await user.click(createForm.getByRole("button", { name: /review exact plan/i }));

    await waitFor(() =>
      expect(apiMock.previewSecretCreate).toHaveBeenCalledWith({
        name: "app/cache/token",
        owner_id: "11111111-1111-4111-8111-111111111111",
        value: "new-secret-value",
      }),
    );
    const preview = await screen.findByRole("region", { name: "Native secret create review" });
    expect(within(preview).getByText("Exact create plan")).toBeInTheDocument();
    expect(within(preview).getByText(/preview made no writes/i)).toBeInTheDocument();
    expect(within(preview).getByText("Version 1", { selector: "dd" })).toBeInTheDocument();
    expect(within(preview).queryByText("new-secret-value")).not.toBeInTheDocument();
    expect(apiMock.createSecret).not.toHaveBeenCalled();

    await user.click(createForm.getByRole("button", { name: /previous/i }));
    await user.clear(createForm.getByLabelText("Secret value"));
    await user.type(createForm.getByLabelText("Secret value"), "changed-after-review");
    expect(createForm.getByText(/inputs changed after review/i)).toBeInTheDocument();
    expect(createForm.queryByRole("button", { name: /create reviewed secret/i })).not.toBeInTheDocument();
    await user.click(createForm.getByRole("button", { name: /review exact plan/i }));
    await waitFor(() => expect(apiMock.previewSecretCreate).toHaveBeenCalledTimes(2));

    await user.click(createForm.getByRole("button", { name: /create reviewed secret/i }));

    await waitFor(() =>
      expect(apiMock.createSecret).toHaveBeenCalledWith({
        name: "app/cache/token",
        owner_id: "11111111-1111-4111-8111-111111111111",
        value: "changed-after-review",
      }),
    );
    expect(await screen.findByText(/stored as version 1/i)).toBeInTheDocument();
    expect(screen.queryByText("new-secret-value")).not.toBeInTheDocument();
    expect(screen.queryByText("changed-after-review")).not.toBeInTheDocument();

    const row = screen.getAllByRole("row", { name: /app\/db\/password/i })[0];
    await user.click(within(row).getByRole("button", { name: /reveal value/i }));
    expect(await screen.findByText("SUPER-SECRET")).toBeInTheDocument();

    await user.click(within(row).getByRole("button", { name: /more actions for app\/db\/password/i }));
    await user.click(screen.getByRole("button", { name: /prepare rotate/i }));
    const rotateForm = within(screen.getByRole("form", { name: "Rotate secret" }));
    await user.type(rotateForm.getByLabelText("Replacement value"), "rotated-secret");
    await user.click(rotateForm.getByRole("button", { name: /rotate secret/i }));
    await waitFor(() => expect(apiMock.rotateSecret).toHaveBeenCalledWith("app/db/password", { value: "rotated-secret" }, expect.any(String)));
    expect(await screen.findByText(/rotated to version 4/i)).toBeInTheDocument();
    expect(screen.queryByText("rotated-secret")).not.toBeInTheDocument();

    const updatedRow = screen.getAllByRole("row", { name: /app\/db\/password/i })[0];
    await user.click(within(updatedRow).getByRole("button", { name: /more actions for app\/db\/password/i }));
    await user.click(screen.getByRole("button", { name: /prepare delete/i }));
    const deleteForm = within(screen.getByRole("form", { name: "Delete secret" }));
    await user.type(deleteForm.getByLabelText("Type the exact secret name"), "app/db/password");
    await user.click(deleteForm.getByRole("button", { name: /delete secret/i }));
    await waitFor(() => expect(apiMock.deleteSecret).toHaveBeenCalledWith("app/db/password", expect.any(String)));
    expect(await screen.findByText(/deleted from the native store/i)).toBeInTheDocument();

    expect(storageSpy).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("checks application reports only when the operator opens metadata and never requests the value", async () => {
    const user = userEvent.setup();
    const view = secretsRuntime(true);
    view.operations = [{ operation_id: "listSecretDeliveries", state: "scoped" }];
    renderSecretsWithRuntime(view);
    const row = await screen.findByRole("row", { name: /app\/db\/password/i });
    expect(apiMock.secretDeliveries).not.toHaveBeenCalled();
    await user.click(within(row).getByRole("button", { name: /view metadata for app\/db\/password/i }));
    const drawer = screen.getByRole("dialog", { name: "Secret metadata" });
    expect(await within(drawer).findByText(/No consumer has reported/)).toBeInTheDocument();
    expect(apiMock.secretDeliveries).toHaveBeenCalledWith("app/db/password", expect.any(AbortSignal));
    expect(apiMock.getSecret).not.toHaveBeenCalled();
  });

  it("keeps the native history usable when this deployment lacks the delivery operation", async () => {
    const user = userEvent.setup();
    renderSecretsWithRuntime(secretsRuntime(true));
    const row = await screen.findByRole("row", { name: /app\/db\/password/i });
    await user.click(within(row).getByRole("button", { name: /view metadata for app\/db\/password/i }));
    const drawer = screen.getByRole("dialog", { name: "Secret metadata" });
    expect(await within(drawer).findByText(/Delivery reports are unavailable/)).toBeInTheDocument();
    expect(within(drawer).getByText("version 3")).toBeInTheDocument();
    expect(apiMock.secretDeliveries).not.toHaveBeenCalled();
  });

  it("updates the open metadata drawer and history immediately after recovery", async () => {
    const user = userEvent.setup();
    apiMock.recoverSecret.mockResolvedValueOnce({
      name: "app/db/password",
      owner_id: "11111111-1111-4111-8111-111111111111",
      version: 4,
      created_at: "2026-06-18T10:00:00Z",
      updated_at: "2026-06-19T11:00:00Z",
    });
    renderSecrets();

    const row = await screen.findByRole("row", { name: /app\/db\/password/i });
    await user.click(within(row).getByRole("button", { name: /view metadata for app\/db\/password/i }));
    let drawer = screen.getByRole("dialog", { name: "Secret metadata" });
    expect(within(drawer).getByText("v3")).toBeInTheDocument();
    await user.type(within(drawer).getByRole("textbox", { name: "Recover to (timestamp)" }), "2026-06-19T10:30:00Z");
    await user.click(within(drawer).getByRole("button", { name: "Recover" }));

    expect(await within(drawer).findByText("Recovered to version 4.")).toBeInTheDocument();
    expect(within(drawer).getByText("v4")).toBeInTheDocument();
    expect(within(drawer).getByText("version 4")).toBeInTheDocument();
    await user.click(within(drawer).getByRole("button", { name: "Close" }));
    await user.click(within(row).getByRole("button", { name: /view metadata for app\/db\/password/i }));
    drawer = screen.getByRole("dialog", { name: "Secret metadata" });
    expect(within(drawer).getByText("v4")).toBeInTheDocument();
  });

  const commandID = "1a468235-1c34-4a6b-8722-c1087dcdc386";

  const reviewedKey = expect.stringMatching(/^(?:[0-9a-f]{8}-[0-9a-f-]{27}|idem-\d+-[0-9a-f]+)$/i);
  async function formForStatic() {
    const user = userEvent.setup();
    renderSecrets();
    await screen.findByText("app/db/password");
    await user.click(screen.getByText("Rotate, schedule, or delete"));
    const form = within(screen.getByRole("form", { name: "Run provider or connector rotation" }));
    await user.type(form.getByLabelText("Key"), "reader");
    await user.type(form.getByLabelText("Old reference"), "old-login");
    await user.type(form.getByLabelText("Provider"), "orders");
    return { user, form, review: () => user.click(form.getByRole("button", { name: /review rotation plan/i })) };
  }
  const terms = { key: "reader", old_ref: "old-login", provider: "orders" };
  const accepted = {
    ...terms,
    capability: "F37",
    ready: true,
    effect_free: true,
    rotation_phase: "two_phase",
    current_version: 2,
    next_version: 3,
    required_permission: "secrets:write",
    request_fingerprint: "sha256:request",
    blockers: [],
    preview_writes: [],
    preview_external_effects: [],
    execute_writes: [],
    execute_external_effects: [],
    recovery_steps: [],
    secret_data_handling: "Metadata only.",
  };
  it("distinguishes a blocked review from a failed rotation and clears the review warning on edit", async () => {
    const { user, form, review } = await formForStatic();
    await user.type(form.getByLabelText("Applications to confirm (one per line)"), "api");
    await review();
    expect(await screen.findByText(/Choose a deadline/)).toBeVisible();
    expect(screen.getByText("Rotation plan needs attention")).toBeVisible();
    expect(screen.queryByText("Secret rotation failed")).toBeNull();
    await user.type(form.getByLabelText("Retirement deadline in seconds"), "600");
    expect(screen.queryByText(/Choose a deadline/)).toBeNull();
    expect(apiMock.previewSecretRotation).not.toHaveBeenCalled();
    expect(apiMock.runSecretRotation).not.toHaveBeenCalled();
  });
  it("validates application labels and deadline, binds both to the review and retries the same command after a lost response", async () => {
    const { user, form, review } = await formForStatic();
    const apps = form.getByLabelText("Applications to confirm (one per line)");
    const deadline = form.getByLabelText("Retirement deadline in seconds");
    expect(apps).toHaveAccessibleDescription(/delivery reports/);
    expect(deadline).toHaveAccessibleDescription(/whichever happens first/);
    await user.type(apps, "api{Enter}api");
    await review();
    expect(await screen.findByText(/Use up to 32 distinct application labels/)).toBeVisible();
    await user.clear(apps);
    await user.type(apps, "api{Enter}sync");
    await review();
    expect(await screen.findByText(/Choose a deadline/)).toBeVisible();
    expect(apiMock.previewSecretRotation).not.toHaveBeenCalled();
    await user.type(deadline, "600");
    apiMock.previewSecretRotation.mockResolvedValueOnce(accepted).mockResolvedValueOnce(accepted);
    await review();
    const submit = () => screen.getByRole("button", { name: /run reviewed rotation/i });
    expect(submit()).toBeEnabled();
    expect(apiMock.previewSecretRotation).toHaveBeenCalledWith({ ...terms, consumers: ["api", "sync"], retire_after_seconds: 600 });
    await user.clear(deadline);
    expect(screen.queryByRole("button", { name: /run reviewed rotation/i })).toBeNull();
    await user.type(deadline, "700");
    await review();
    apiMock.runSecretRotation.mockRejectedValueOnce(new Error("lost response"));
    await user.click(submit());
    expect(await screen.findByText(/The result is uncertain/)).toBeVisible();
    expect(screen.getByText("Rotation result unknown")).toBeVisible();
    expect(screen.queryByText("Secret rotation failed")).toBeNull();
    expect(form.getByRole("button", { name: "Review rotation plan" })).toBeDisabled();
    const retryKey = apiMock.runSecretRotation.mock.calls[0]?.[1];
    expect(retryKey).toEqual(reviewedKey);
    await user.click(submit());
    const request = { ...terms, consumers: ["api", "sync"], retire_after_seconds: 700 };
    expect(apiMock.runSecretRotation.mock.calls).toEqual([
      [request, retryKey],
      [request, retryKey],
    ]);
  });
  it("uses an explicit second review for immediate invalidation and never transfers consent to a different role", async () => {
    const { user, form, review } = await formForStatic();
    const single = { ...accepted, rotation_phase: "single_phase" };
    apiMock.previewSecretRotation.mockResolvedValueOnce({ ...single, ready: false, blockers: ["Immediate replacement"] }).mockResolvedValueOnce(single);
    await review();
    expect(screen.queryByRole("button", { name: /run reviewed rotation/i })).toBeNull();
    const check = await form.findByRole("checkbox", { name: /I accept that the current credential stops working immediately/ });
    expect(check).not.toBeChecked();
    await user.click(check);
    expect(apiMock.runSecretRotation).not.toHaveBeenCalled();
    await review();
    expect(apiMock.previewSecretRotation).toHaveBeenLastCalledWith({ ...terms, acknowledge_single_phase: true });
    expect(screen.getByRole("button", { name: /run reviewed rotation/i })).toBeEnabled();
    await user.type(form.getByLabelText("Key"), "2");
    expect(form.queryByRole("checkbox", { name: /I accept/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /run reviewed rotation/i })).toBeNull();
    await review();
    expect(apiMock.previewSecretRotation).toHaveBeenLastCalledWith({ ...terms, key: "reader2" });
    expect(apiMock.runSecretRotation).not.toHaveBeenCalled();
  });
  it("explains a change of value form once and sends the acceptance only after it is checked", async () => {
    const { user, form, review } = await formForStatic();
    const blocked = {
      ...accepted,
      ready: false,
      value_form_change: true,
      current_value_form: "bare_value",
      new_value_form: "connection_url",
      new_value_description: "a complete connection URL (postgres://user:password@host/db)",
      blockers: ["the rotation writes another form of value; set accept_value_form_change to true in the request body to accept it"],
    };
    const ready = { ...blocked, ready: true, blockers: [] };
    apiMock.previewSecretRotation.mockResolvedValueOnce(blocked).mockResolvedValueOnce(ready);
    await review();
    expect(await form.findByText(/The stored value is a bare password or token\. This rotation writes a complete connection URL/)).toBeVisible();
    // The blocker that names the request field is not repeated beside the explanation.
    expect(screen.queryByText(/set accept_value_form_change to true/)).toBeNull();
    expect(screen.queryByRole("button", { name: /run reviewed rotation/i })).toBeNull();
    const check = await form.findByRole("checkbox", { name: "I accept the change of form" });
    expect(check).not.toBeChecked();
    await user.click(check);
    await review();
    expect(apiMock.previewSecretRotation).toHaveBeenLastCalledWith({ ...terms, accept_value_form_change: true });
    await user.click(await screen.findByRole("button", { name: /run reviewed rotation/i }));
    expect(apiMock.runSecretRotation).toHaveBeenCalledWith({ ...terms, accept_value_form_change: true }, reviewedKey);
  });
  it("names the cause, the attempt and the next try of a command that keeps failing", async () => {
    const retrying = {
      ...lastRotation,
      phase: "queued",
      terminal: false,
      credential_valid: false,
      attempts: 2,
      last_failure_cause: "target_refused_sign_in",
      next_attempt_at: "2026-12-18T10:40:00Z",
    };
    apiMock.secretRotations.mockResolvedValueOnce({ items: [retrying] });
    apiMock.secretRotation.mockResolvedValueOnce(retrying);
    const user = await openHistory();
    await user.click(await screen.findByRole("button", { name: "Review rotation for reader" }));
    expect(await screen.findByText(/Attempt 2 failed: The target refused the sign-in of the account\. Next attempt/)).toBeVisible();
  });
  it("shows the cause of a stopped command beside its error", async () => {
    const stopped = {
      ...lastRotation,
      phase: "failed",
      terminal: true,
      credential_valid: false,
      last_failure_cause: "target_unreachable",
      error: "verify_failed",
    };
    apiMock.secretRotations.mockResolvedValueOnce({ items: [stopped] });
    apiMock.secretRotation.mockResolvedValueOnce(stopped);
    const user = await openHistory();
    await user.click(await screen.findByRole("button", { name: "Review rotation for reader" }));
    expect(await screen.findByText(/Failed: The target could not be reached\./)).toBeVisible();
    expect(screen.getByText("verify_failed")).toBeVisible();
  });
  it("asks for another try of a pending retirement and reads the rotation again", async () => {
    const pending = { ...lastRotation, phase: "retire_pending", terminal: true };
    apiMock.secretRotations.mockResolvedValueOnce({ items: [pending] });
    apiMock.secretRotation.mockResolvedValueOnce(pending).mockResolvedValueOnce({ ...pending, phase: "verified", terminal: false });
    apiMock.retrySecretRotationRetirement.mockResolvedValueOnce({ ...pending, phase: "verified", terminal: false });
    const user = await openHistory();
    await user.click(await screen.findByRole("button", { name: "Review rotation for reader" }));
    await user.click(await screen.findByRole("button", { name: "Try retirement again" }));
    expect(apiMock.retrySecretRotationRetirement).toHaveBeenCalledWith(commandID, expect.any(String));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Try retirement again" })).toBeNull());
  });
  it("drops static retirement terms when switching to a connector and rejects a preview for another secret", async () => {
    const { user, form, review } = await formForStatic();
    await user.type(form.getByLabelText("Applications to confirm (one per line)"), "api");
    await user.type(form.getByLabelText("Retirement deadline in seconds"), "12");
    const provider = form.getByLabelText("Provider");
    await user.clear(provider);
    await user.type(provider, "connector:ci");
    expect(form.queryByLabelText("Retirement deadline in seconds")).toBeNull();
    apiMock.previewSecretRotation.mockResolvedValueOnce({ ...accepted, key: "wrong", provider: "connector:ci" });
    await review();
    expect(apiMock.previewSecretRotation).toHaveBeenLastCalledWith({ ...terms, provider: "connector:ci" });
    expect(await screen.findByText(/Could not match the preview/)).toBeVisible();
    expect(screen.queryByRole("button", { name: /run reviewed rotation/i })).toBeNull();
    expect(apiMock.runSecretRotation).not.toHaveBeenCalled();
  });
  const lastRotation = {
    id: commandID,
    key: "reader",
    provider: "orders-reports",
    old_ref: "old-login",
    new_ref: "current-login",
    phase: "completed",
    terminal: true,
    expected_version: 1,
    result_version: 2,
    restored_version: 0,
    credential_valid: true,
    verify_mode: "connected",
    consumers: ["payments", "inventory"],
    consumer_adoption: "pending",
    consumer_states: [
      { consumer: "payments", verified_version: 2, adopted: true },
      { consumer: "inventory", verified_version: 1, adopted: false },
    ],
    retire_after_seconds: 600,
    retire_not_before: "2026-12-18T10:30:00Z",
    created_at: "2026-12-18T10:00:00Z",
    updated_at: "2026-12-18T10:31:00Z",
  };
  async function openHistory() {
    const user = userEvent.setup();
    renderSecrets();
    await screen.findByText("app/db/password");
    await user.click(screen.getByText("Rotate, schedule, or delete"));
    await user.click(screen.getByRole("button", { name: "View rotation history" }));
    return user;
  }
  it("uses an earlier successful static rotation as a draft with the same applications, never automatic consent", async () => {
    const completed = { ...lastRotation, rotation_phase: "two_phase" };
    apiMock.secretRotations.mockResolvedValueOnce({ items: [completed] });
    apiMock.secretRotation.mockResolvedValueOnce(completed);
    const user = await openHistory();
    await user.click(await screen.findByRole("button", { name: "Review rotation for reader" }));
    await user.click(await screen.findByRole("button", { name: "Prepare next rotation" }));
    const form = within(screen.getByRole("form", { name: "Run provider or connector rotation" }));
    expect(form.getByLabelText("Key")).toHaveValue("reader");
    expect(form.getByLabelText("Old reference")).toHaveValue("current-login");
    expect(form.getByLabelText("Provider")).toHaveValue("orders-reports");
    expect(form.getByLabelText("Applications to confirm (one per line)")).toHaveValue("payments\ninventory");
    expect(form.getByLabelText("Retirement deadline in seconds")).toHaveValue(600);
    expect(apiMock.previewSecretRotation).not.toHaveBeenCalled();
    expect(apiMock.runSecretRotation).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: /run reviewed rotation/i })).toBeNull();
  });
  it("cannot reuse a failed rotation or replace an existing draft with a history entry", async () => {
    const failed = { ...lastRotation, phase: "rolled_back", restored_version: 3 };
    apiMock.secretRotations.mockResolvedValueOnce({ items: [failed] });
    apiMock.secretRotation.mockResolvedValueOnce(failed).mockResolvedValueOnce(lastRotation);
    const user = await openHistory();
    await user.click(await screen.findByRole("button", { name: "Review rotation for reader" }));
    await screen.findByText(/Rotation rolled back/);
    expect(screen.queryByRole("button", { name: "Prepare next rotation" })).toBeNull();
    const form = within(screen.getByRole("form", { name: "Run provider or connector rotation" }));
    await user.type(form.getByLabelText("Key"), "other");
    await user.click(screen.getByRole("button", { name: "Refresh rotation" }));
    await screen.findByText("Provider login succeeded.");
    expect(screen.queryByRole("button", { name: "Prepare next rotation" })).toBeNull();
    expect(form.getByLabelText("Key")).toHaveValue("other");
  });
  it("reports authenticated provider checks and flags incomplete application evidence without offering reuse", async () => {
    apiMock.secretRotations.mockResolvedValueOnce({ items: [lastRotation] });
    apiMock.secretRotation.mockResolvedValueOnce({ ...lastRotation, verify_mode: "authenticated", consumer_states: [] });
    const user = await openHistory();
    await user.click(await screen.findByRole("button", { name: "Review rotation for reader" }));
    expect(await screen.findByText("Provider login succeeded.")).toBeVisible();
    expect(screen.getByText("Application confirmation could not be verified.")).toBeVisible();
    expect(screen.queryByRole("button", { name: "Prepare next rotation" })).toBeNull();
  });
  it("requires new immediate-invalidation consent even on the same role after a successful submission", async () => {
    const { user, form, review } = await formForStatic();
    const single = { ...accepted, rotation_phase: "single_phase" };
    const blocked = { ...single, ready: false, blockers: ["Immediate replacement"] };
    apiMock.previewSecretRotation.mockResolvedValueOnce(blocked).mockResolvedValueOnce(single).mockResolvedValueOnce(blocked);
    await review();
    await user.click(await form.findByRole("checkbox", { name: /I accept that the current credential/ }));
    await review();
    await user.click(await screen.findByRole("button", { name: /Run reviewed rotation/ }));
    expect(apiMock.runSecretRotation).toHaveBeenCalledWith({ ...terms, acknowledge_single_phase: true }, reviewedKey);
    await review();
    expect(apiMock.previewSecretRotation).toHaveBeenLastCalledWith(terms);
    expect(await form.findByRole("checkbox", { name: /I accept that the current credential/ })).not.toBeChecked();
  });
  it("opens the rotation audit history with just the command identifier and the relevant event types", async () => {
    apiMock.secretRotations.mockResolvedValueOnce({ items: [lastRotation] });
    apiMock.secretRotation.mockResolvedValueOnce(lastRotation);
    const user = await openHistory();
    await user.click(await screen.findByRole("button", { name: "Review rotation for reader" }));
    const panel = within(await screen.findByRole("region", { name: "Rotation details" }));
    await panel.findByText("Provider login succeeded.");
    const link = panel.getByRole("link", { name: "View rotation audit history" });
    const to = new URL(link.getAttribute("href")!, "https://console.example");
    expect(to.pathname).toBe("/audit");
    expect(Object.fromEntries(to.searchParams)).toEqual({ type: "secret.static_rotation.queued,secret.static_rotation.advanced,secret.rotated", q: commandID });
    expect(apiMock.runSecretRotation).not.toHaveBeenCalled();
  });
  it("keeps the audit shortcut unavailable without audit read access", async () => {
    apiMock.secretRotation.mockResolvedValueOnce(lastRotation);
    render(
      <MemoryRouter>
        <RbacProvider permissions={["secrets:read"]}>
          <SecretRotationHistory submitted={lastRotation} />
        </RbacProvider>
      </MemoryRouter>,
    );
    const panel = within(await screen.findByRole("region", { name: "Rotation details" }));
    await panel.findByText("Provider login succeeded.");
    expect(panel.queryByRole("link", { name: "View rotation audit history" })).toBeNull();
    expect(apiMock.runSecretRotation).not.toHaveBeenCalled();
  });
  it("keeps the session refusal visible even with all applications confirmed until retirement completes", async () => {
    const job = {
      ...lastRotation,
      consumer_adoption: "adopted",
      consumer_states: lastRotation.consumer_states.map((row) => ({ ...row, verified_version: 2, adopted: true })),
      retirement_issue: "postgres_session_termination_denied",
    };
    const active = { ...job, terminal: false, phase: "verified" };
    apiMock.secretRotations.mockResolvedValueOnce({ items: [active] });
    apiMock.secretRotation
      .mockResolvedValueOnce(active)
      .mockResolvedValueOnce({ ...job, phase: "retire_pending" })
      .mockResolvedValueOnce(job);
    const user = await openHistory();
    await user.click(await screen.findByRole("button", { name: "Review rotation for reader" }));
    const detail = within(await screen.findByRole("region", { name: "Rotation details" }));
    expect(await detail.findByText(/PostgreSQL refused permission/)).toBeVisible();
    expect(detail.getByText(/2 of 2 applications confirmed/)).toBeVisible();
    expect(detail.getByText(/worker will retry/)).toBeVisible();
    expect(detail.getByText(/database operator/)).toBeVisible();
    expect(detail.queryByRole("button", { name: "Prepare next rotation" })).toBeNull();
    const refresh = () => user.click(detail.getByRole("button", { name: "Refresh rotation" }));
    await refresh();
    expect(await detail.findByText(/Automatic retries have stopped/)).toBeVisible();
    expect(detail.queryByText(/worker will retry/)).toBeNull();
    expect(detail.getByText(/PostgreSQL refused permission/)).toBeVisible();
    await refresh();
    expect(await detail.findByText("Rotation completed.")).toBeVisible();
    expect(detail.queryByText(/PostgreSQL refused permission/)).toBeNull();
    expect(apiMock.runSecretRotation).not.toHaveBeenCalled();
  });
  it("never displays arbitrary worker details as a PostgreSQL permission diagnosis", async () => {
    const job = { ...lastRotation, terminal: false, phase: "verified", retirement_issue: "private-test-fixture", error: "private-test-fixture" };
    apiMock.secretRotations.mockResolvedValueOnce({ items: [job] });
    apiMock.secretRotation.mockResolvedValueOnce(job);
    const user = await openHistory();
    await user.click(await screen.findByRole("button", { name: "Review rotation for reader" }));
    expect(await screen.findByText("Provider login succeeded.")).toBeVisible();
    expect(screen.queryByText(/PostgreSQL refused permission|private-test-fixture/)).toBeNull();
  });
  it("rejects history details with a different provider for the same job identifier", async () => {
    apiMock.secretRotations.mockResolvedValueOnce({ items: [lastRotation] });
    apiMock.secretRotation.mockResolvedValueOnce({ ...lastRotation, provider: "different" });
    const user = await openHistory();
    await user.click(await screen.findByRole("button", { name: "Review rotation for reader" }));
    expect(await screen.findByText(/Could not check this rotation/)).toBeVisible();
    expect(screen.queryByText("Provider login succeeded.")).toBeNull();
  });
  it("finds a previous job after reload and distinguishes provider proof from application adoption", async () => {
    apiMock.secretRotations.mockResolvedValueOnce({ items: [lastRotation] });
    apiMock.secretRotation.mockResolvedValueOnce(lastRotation);
    const user = await openHistory();
    await user.click(await screen.findByRole("button", { name: "Review rotation for reader" }));
    const detail = within(await screen.findByRole("region", { name: "Rotation details" }));
    expect(apiMock.secretRotation).toHaveBeenCalledWith(commandID);
    expect(detail.getByText("Provider login succeeded.")).toBeVisible();
    expect(detail.getByText("1 of 2 applications confirmed version 2 or later.")).toBeVisible();
    expect(detail.getByText(/Approved retirement deadline/)).toHaveTextContent(/10:30:00.*UTC/);
    expect(detail.getByText(/Last state change/)).toHaveTextContent(/10:31:00.*UTC/);
    expect(screen.getByText(/10:00:00.*UTC.*1a468235/)).toBeVisible();
    expect(detail.getByText("inventory")).toBeVisible();
    expect(detail.getByText("Still waiting")).toBeVisible();
    expect(detail.getByText(/Retirement finished without confirmation from every application/)).toBeVisible();
    expect(apiMock.runSecretRotation).not.toHaveBeenCalled();
    expect(apiMock.getSecret).not.toHaveBeenCalled();
  });
  it("keeps navigation through a filtered empty page and clears old evidence on a denied refresh", async () => {
    apiMock.secretRotations.mockResolvedValueOnce({ items: [], next_cursor: "more" }).mockResolvedValueOnce({ items: [lastRotation] });
    apiMock.secretRotation.mockResolvedValueOnce(lastRotation).mockRejectedValueOnce(new Error("private-data"));
    const user = await openHistory();
    await user.click(await screen.findByRole("button", { name: "Older rotations" }));
    expect(apiMock.secretRotations).toHaveBeenLastCalledWith({ limit: 10, cursor: "more" });
    await user.click(await screen.findByRole("button", { name: "Review rotation for reader" }));
    await screen.findByText("Provider login succeeded.");
    await user.click(screen.getByRole("button", { name: "Refresh rotation" }));
    expect(await screen.findByText(/Could not check this rotation/)).toBeVisible();
    expect(screen.queryByText("Provider login succeeded.")).not.toBeInTheDocument();
    expect(screen.queryByText("private-data")).not.toBeInTheDocument();
  });
  it("refuses evidence for another command and labels missing or contradictory application proof", async () => {
    apiMock.secretRotations.mockResolvedValueOnce({ items: [lastRotation] });
    apiMock.secretRotation
      .mockResolvedValueOnce({ ...lastRotation, id: "another-job" })
      .mockResolvedValueOnce({ ...lastRotation, consumer_adoption: "adopted", verify_mode: "not_available" });
    const user = await openHistory();
    await user.click(await screen.findByRole("button", { name: "Review rotation for reader" }));
    expect(await screen.findByText(/Could not check this rotation/)).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Refresh rotation" }));
    expect(await screen.findByText("Application confirmation could not be verified.")).toBeVisible();
    expect(screen.getByText("The provider has no independent login check.")).toBeVisible();
    expect(screen.queryByText("Provider login succeeded.")).not.toBeInTheDocument();
  });

  it("runs a reviewed dynamic-lease rotation with the lease TTL and names its command", async () => {
    const user = userEvent.setup();
    apiMock.runSecretRotation.mockResolvedValueOnce({
      key: "reporting",
      old_ref: "lease-1",
      new_ref: "",
      completed: false,
      queued: true,
      rolled_back: false,
      rollback_attempted: false,
      rollback_failed: false,
      command_id: "4f0c6a3e-8d2b-4c71-9a51-2b7d0e6f1c90",
      phase: "queued",
    });
    renderSecrets();
    await screen.findByText("app/db/password");
    const rotationForm = within(screen.getByRole("form", { name: "Run provider or connector rotation" }));
    await user.type(rotationForm.getByLabelText("Key"), "reporting");
    await user.type(rotationForm.getByLabelText("Old reference"), "lease-1");
    await user.type(rotationForm.getByLabelText("Provider"), "dynamic-lease:pg-leases");
    await user.type(rotationForm.getByLabelText("Lease TTL seconds (dynamic-lease only)"), "1800");
    await user.click(rotationForm.getByRole("button", { name: /review rotation plan/i }));
    const request = { key: "reporting", old_ref: "lease-1", provider: "dynamic-lease:pg-leases", ttl_seconds: 1800 };
    await waitFor(() => expect(apiMock.previewSecretRotation).toHaveBeenLastCalledWith(request));
    expect(apiMock.runSecretRotation).not.toHaveBeenCalled();
    await user.click(await screen.findByRole("button", { name: /run reviewed rotation/i }));
    await waitFor(() => expect(apiMock.runSecretRotation).toHaveBeenCalledWith(request, reviewedKey));
    expect(await screen.findByText(/command 4f0c6a3e-8d2b-4c71-9a51-2b7d0e6f1c90 runs in the background/i)).toBeInTheDocument();
  });

  // A201-L1: a dynamic-lease schedule asks for the lease TTL each run issues,
  // refuses to send without it, sends ttl_seconds with it, and the schedule
  // table names that lifetime.
  it("asks to accept a change of value form when the server refuses a schedule for it", async () => {
    apiMock.createSecretRotationSchedule
      .mockRejectedValueOnce(
        new ApiError(
          409,
          JSON.stringify({
            status: 409,
            detail: "another form",
            code: "value_form_change",
            current_value_form: "bare_value",
            new_value_form: "connection_url",
          }),
        ),
      )
      .mockResolvedValueOnce({ id: "s1", name: "orders-daily", next_run_at: "2026-12-19T00:00:00Z" });
    const user = userEvent.setup();
    renderSecrets();
    await screen.findByText("app/db/password");
    await user.click(screen.getByRole("button", { name: /new schedule/i }));
    const scheduleForm = within(screen.getByRole("form", { name: "Create rotation schedule" }));
    await user.type(scheduleForm.getByLabelText("Schedule name"), "orders-daily");
    await user.type(scheduleForm.getByLabelText("Key"), "db/orders");
    await user.type(scheduleForm.getByLabelText("Old reference"), "orders_app_a");
    await user.type(scheduleForm.getByLabelText("Provider"), "orders");
    await user.click(scheduleForm.getByRole("button", { name: /create schedule/i }));
    expect(await scheduleForm.findByText(/The stored value is a bare password or token\./)).toBeVisible();
    expect(scheduleForm.queryByText("another form")).toBeNull();
    await user.click(scheduleForm.getByRole("checkbox", { name: "I accept the change of form" }));
    await user.click(scheduleForm.getByRole("button", { name: /create schedule/i }));
    await waitFor(() =>
      expect(apiMock.createSecretRotationSchedule).toHaveBeenLastCalledWith({
        name: "orders-daily",
        key: "db/orders",
        old_ref: "orders_app_a",
        provider: "orders",
        interval_seconds: 86400,
        enabled: true,
        accept_value_form_change: true,
      }),
    );
  });
  it("schedules a dynamic-lease rotation with the lease TTL each run issues", async () => {
    apiMock.secretRotationSchedules.mockResolvedValue({
      items: [
        {
          id: "schedule-lease",
          tenant_id: "t1",
          name: "reporting-hourly",
          provider: "dynamic-lease:pg-leases",
          key: "reporting",
          old_ref: "lease-1",
          interval_seconds: 3600,
          ttl_seconds: 1200,
          enabled: true,
          next_run_at: new Date(Date.now() + 3_600_000).toISOString(),
          last_run_status: "",
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        },
      ],
    });
    const user = userEvent.setup();
    renderSecrets();
    await screen.findByText("app/db/password");
    expect(await screen.findByText("Lease TTL 1200 s")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /new schedule/i }));
    const scheduleForm = within(screen.getByRole("form", { name: "Create rotation schedule" }));
    expect(scheduleForm.queryByLabelText("Lease TTL seconds (dynamic-lease only)")).not.toBeInTheDocument();
    await user.type(scheduleForm.getByLabelText("Schedule name"), "reporting-hourly");
    await user.type(scheduleForm.getByLabelText("Key"), "reporting");
    await user.type(scheduleForm.getByLabelText("Old reference"), "lease-1");
    await user.type(scheduleForm.getByLabelText("Provider"), "dynamic-lease:pg-leases");
    const ttl = scheduleForm.getByLabelText("Lease TTL seconds (dynamic-lease only)");
    await user.click(scheduleForm.getByRole("button", { name: /create schedule/i }));
    expect(await scheduleForm.findByText("A dynamic-lease schedule needs a whole number of seconds for the lease each run issues.")).toBeInTheDocument();
    expect(apiMock.createSecretRotationSchedule).not.toHaveBeenCalled();

    await user.type(ttl, "1200");
    await user.click(scheduleForm.getByRole("button", { name: /create schedule/i }));
    await waitFor(() =>
      expect(apiMock.createSecretRotationSchedule).toHaveBeenCalledWith({
        name: "reporting-hourly",
        key: "reporting",
        old_ref: "lease-1",
        provider: "dynamic-lease:pg-leases",
        interval_seconds: 86400,
        enabled: true,
        ttl_seconds: 1200,
      }),
    );
  });

  it("keeps manual and scheduled rotation scope truthful and clears stale deferred evidence", async () => {
    const user = userEvent.setup();
    renderSecrets();
    await screen.findByText("app/db/password");

    const rotationForm = within(screen.getByRole("form", { name: "Run provider or connector rotation" }));
    expect(rotationForm.getByLabelText("Lease TTL seconds (dynamic-lease only)")).toBeInTheDocument();
    await user.type(rotationForm.getByLabelText("Key"), "app/db/password");
    await user.type(rotationForm.getByLabelText("Old reference"), "version:3");
    await user.type(rotationForm.getByLabelText("Provider"), "dynamic-lease:postgresql");
    await user.click(rotationForm.getByRole("button", { name: /review rotation plan/i }));
    expect(await screen.findByText(/ttl_seconds is required for dynamic-lease rotation/i)).toBeInTheDocument();
    expect(apiMock.runSecretRotation).not.toHaveBeenCalled();

    await user.clear(rotationForm.getByLabelText("Provider"));
    await user.type(rotationForm.getByLabelText("Provider"), "postgresql");
    await user.click(rotationForm.getByRole("button", { name: /review rotation plan/i }));
    expect(await screen.findByText(/this provider does not yet have a durable worker-owned rotation path/i)).toBeInTheDocument();
    expect(apiMock.runSecretRotation).not.toHaveBeenCalled();

    await user.clear(rotationForm.getByLabelText("Provider"));
    await user.type(rotationForm.getByLabelText("Provider"), "connector:ci");
    await user.type(rotationForm.getByLabelText("Sync target (optional)"), "ci");
    await user.type(rotationForm.getByLabelText("Remote key (optional)"), "DATABASE_PASSWORD");
    await user.click(rotationForm.getByRole("button", { name: /review rotation plan/i }));
    await waitFor(() =>
      expect(apiMock.previewSecretRotation).toHaveBeenLastCalledWith({
        key: "app/db/password",
        old_ref: "version:3",
        provider: "connector:ci",
        target: "ci",
        remote_key: "DATABASE_PASSWORD",
      }),
    );
    expect(apiMock.runSecretRotation).not.toHaveBeenCalled();
    expect(await screen.findByText(/preview made no writes and contacted no external systems/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /run reviewed rotation/i }));
    await waitFor(() =>
      expect(apiMock.runSecretRotation).toHaveBeenCalledWith(
        {
          key: "app/db/password",
          old_ref: "version:3",
          provider: "connector:ci",
          target: "ci",
          remote_key: "DATABASE_PASSWORD",
        },
        reviewedKey,
      ),
    );
    expect(await screen.findByText("Rotation queued for delivery")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /new schedule/i }));
    const scheduleForm = within(screen.getByRole("form", { name: "Create rotation schedule" }));
    await user.type(scheduleForm.getByLabelText("Schedule name"), "daily-ci");
    await user.type(scheduleForm.getByLabelText("Key"), "app/db/password");
    await user.type(scheduleForm.getByLabelText("Old reference"), "version:3");
    // A201-L1: a dynamic-lease schedule must name its provider; a bare
    // dynamic-lease: is refused before any request.
    await user.type(scheduleForm.getByLabelText("Provider"), "dynamic-lease:");
    await user.click(scheduleForm.getByRole("button", { name: /create schedule/i }));
    expect(await scheduleForm.findByText(/scheduled rotation requires a connector:<target> provider, a configured static provider/i)).toBeInTheDocument();
    expect(apiMock.createSecretRotationSchedule).not.toHaveBeenCalled();

    await user.clear(scheduleForm.getByLabelText("Provider"));
    await user.type(scheduleForm.getByLabelText("Provider"), "connector:ci");
    await user.click(scheduleForm.getByRole("button", { name: /create schedule/i }));
    await waitFor(() =>
      expect(apiMock.createSecretRotationSchedule).toHaveBeenCalledWith({
        name: "daily-ci",
        key: "app/db/password",
        old_ref: "version:3",
        provider: "connector:ci",
        interval_seconds: 86400,
        enabled: true,
      }),
    );

    await user.click(screen.getByRole("button", { name: "Run due now" }));
    await waitFor(() => expect(apiMock.runDueSecretRotations).toHaveBeenCalledTimes(1));
    expect(await screen.findByText("Ran 50 due rotations; deferred 1 of 51 scanned schedules.")).toBeInTheDocument();
    expect(screen.getByText(/full 50-run budget was consumed/i)).toBeInTheDocument();
    expect(screen.queryByText(/full 500-schedule scan budget was consumed/i)).not.toBeInTheDocument();
    expect(screen.getByText(/1 due schedules remain deferred; each exact due edge is listed below/i)).toBeInTheDocument();
    const deferredList = screen.getByRole("list", { name: "Deferred rotation schedule evidence" });
    const deferredRow = within(deferredList).getByRole("listitem");
    expect(within(deferredRow).getByText("77777777-7777-7777-7777-777777777777")).toBeInTheDocument();
    expect(within(deferredRow).getByText("Approval pending")).toBeInTheDocument();
    expect(within(deferredRow).getByText(/^Due Jun 19, 2026, 10:00 AM \S+$/)).toBeInTheDocument();
    expect(within(deferredRow).getByText("scheduled rotation is waiting for approval")).toBeInTheDocument();

    apiMock.runDueSecretRotations.mockRejectedValueOnce(
      new ApiError(
        503,
        JSON.stringify({
          ran: 1,
          scanned: 500,
          runs: [scheduledRunFixture(0)],
          deferred: [
            {
              schedule_id: "99999999-9999-4999-8999-999999999999",
              reason: "command_claimed",
              due_at: "2026-06-19T10:02:00Z",
              error: "scheduled rotation command is already in progress",
            },
          ],
          run_limit_reached: false,
          scan_limit_reached: true,
          complete: false,
          partial: true,
          failed_schedule_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
          system_error: "scheduler processing failed; retry this tick and inspect server logs",
        }),
      ),
    );
    await user.click(screen.getByRole("button", { name: "Run due now" }));
    await waitFor(() => expect(apiMock.runDueSecretRotations).toHaveBeenCalledTimes(2));
    expect(await screen.findByText("scheduler processing failed; retry this tick and inspect server logs")).toBeInTheDocument();
    expect(screen.getByText("app/partial/password")).toBeInTheDocument();
    const partialDeferredList = screen.getByRole("list", { name: "Deferred rotation schedule evidence" });
    expect(within(partialDeferredList).getByText("99999999-9999-4999-8999-999999999999")).toBeInTheDocument();
    expect(within(partialDeferredList).getByText("Due edge claimed by another runner")).toBeInTheDocument();
    expect(within(partialDeferredList).getByText("scheduled rotation command is already in progress")).toBeInTheDocument();
    expect(screen.getByText(/full 500-schedule scan budget was consumed/i)).toBeInTheDocument();
    expect(screen.queryByText(/full 50-run budget was consumed/i)).not.toBeInTheDocument();
    expect(screen.queryByText("77777777-7777-7777-7777-777777777777")).not.toBeInTheDocument();

    apiMock.runDueSecretRotations.mockRejectedValueOnce(
      new ApiError(
        503,
        JSON.stringify({
          detail: "malformed scheduler receipt",
          ran: 0,
          scanned: 2,
          runs: [],
          deferred: [
            {
              schedule_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
              reason: "constructor",
              due_at: "2026-06-19T10:03:00Z",
            },
            {
              schedule_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
              reason: "toString",
              due_at: "2026-06-19T10:04:00Z",
            },
          ],
          run_limit_reached: false,
          scan_limit_reached: false,
          complete: false,
          partial: true,
          system_error: "must not render inherited prototype keys as a deferred reason",
        }),
      ),
    );
    await user.click(screen.getByRole("button", { name: "Run due now" }));
    expect(await screen.findByText("Could not run due rotations")).toBeInTheDocument();
    await waitFor(() => expect(apiMock.runDueSecretRotations).toHaveBeenCalledTimes(3));
    expect(screen.queryByRole("list", { name: "Deferred rotation schedule evidence" })).not.toBeInTheDocument();
    expect(screen.queryByText("77777777-7777-7777-7777-777777777777")).not.toBeInTheDocument();
    expect(screen.queryByText("Approval pending")).not.toBeInTheDocument();
    expect(screen.queryByText("99999999-9999-4999-8999-999999999999")).not.toBeInTheDocument();
    expect(screen.queryByText("app/partial/password")).not.toBeInTheDocument();
    expect(screen.queryByRole("status", { name: "Scheduled rotation continuation notice" })).not.toBeInTheDocument();

    const maliciousSchedulerError = "credential=super-secret subject=alice@example.test remote=vault/alice";
    apiMock.runDueSecretRotations.mockRejectedValueOnce(
      new ApiError(
        503,
        JSON.stringify({
          ran: 0,
          scanned: 0,
          runs: [],
          deferred: [],
          run_limit_reached: false,
          scan_limit_reached: false,
          complete: false,
          partial: false,
          system_error: maliciousSchedulerError,
        }),
      ),
    );
    await user.click(screen.getByRole("button", { name: "Run due now" }));
    await waitFor(() => expect(apiMock.runDueSecretRotations).toHaveBeenCalledTimes(4));
    expect(await screen.findByText("Could not run due rotations")).toBeInTheDocument();
    expect(screen.queryByText(maliciousSchedulerError)).not.toBeInTheDocument();
  });

  it("stops waiting for a rotation that was denied and says the value stays", async () => {
    const user = userEvent.setup();
    const requestID = "019fec49-6641-7131-ae7f-17f7ea4b5e09";
    const digest = `sha256:${"d".repeat(64)}`;
    apiMock.rotateSecret.mockRejectedValueOnce(
      new ApiError(
        403,
        JSON.stringify({
          detail: `dual control: approval_required:secret:app/db/password request_id=${requestID} intent_digest=${digest}: awaits 2 distinct approvals`,
        }),
      ),
    );
    apiMock.approvalRequestHistory.mockResolvedValue({ items: [{ id: requestID, status: "denied" }] });
    renderSecrets();
    await screen.findByText("app/db/password");
    await user.click(
      within(screen.getAllByRole("row", { name: /app\/db\/password/i })[0]).getByRole("button", { name: /more actions for app\/db\/password/i }),
    );
    await user.click(screen.getByRole("button", { name: /prepare rotate/i }));
    const form = within(screen.getByRole("form", { name: "Rotate secret" }));
    await user.type(form.getByLabelText("Replacement value"), "denied-value");
    await user.click(form.getByRole("button", { name: /rotate secret/i }));
    const sentence = "The request to rotate app/db/password was denied. The secret keeps its present value.";
    expect((await screen.findAllByText(sentence, {}, { timeout: 30_000 })).length).toBeGreaterThan(0);
    expect(screen.queryByText(/Waiting for another person/)).not.toBeInTheDocument();
  });

  it("queues denied secret changes for distinct approval and retry completion", async () => {
    const user = userEvent.setup();
    const rotateID = "019fec49-6641-7131-ae7f-17f7ea4b5e01";
    const deleteID = "019fec49-6641-7131-ae7f-17f7ea4b5e02";
    const rotateDigest = `sha256:${"a".repeat(64)}`;
    const deleteDigest = `sha256:${"b".repeat(64)}`;
    apiMock.rotateSecret.mockRejectedValueOnce(
      new ApiError(
        403,
        JSON.stringify({
          detail: `dual control: approval_required:secret:app/db/password request_id=${rotateID} intent_digest=${rotateDigest}: awaits 2 distinct approvals`,
        }),
      ),
    );
    apiMock.deleteSecret
      .mockRejectedValueOnce(
        new ApiError(
          403,
          JSON.stringify({
            detail: `dual control: approval_required:secret:app/db/password request_id=${deleteID} intent_digest=${deleteDigest}: awaits 2 distinct approvals`,
          }),
        ),
      )
      .mockResolvedValueOnce(undefined);
    apiMock.approveSecretChange
      .mockResolvedValueOnce({ resource: "secret:app/db/password", action: "rotate", approver: "bob", approvals: 2 })
      .mockResolvedValueOnce({ resource: "secret:app/db/password", action: "delete", approver: "carol", approvals: 2 });
    apiMock.approvalRequests.mockResolvedValue([
      {
        id: "019fec49-6641-7131-ae7f-17f7ea4b5e00",
        intent_digest: `sha256:${"c".repeat(64)}`,
        resource_id: "secret:app/db/password",
        resource_name: "app/db/password",
        resource_kind: "secret",
        action: "rotate",
        requester: "alice",
        target_version: "secret:3",
        evidence_refs: [],
        approval_count: 0,
        required_approvals: 2,
        status: "pending",
        created_at: "2026-06-19T09:00:00Z",
        expires_at: "2026-06-19T11:00:00Z",
      },
      {
        id: rotateID,
        intent_digest: rotateDigest,
        resource_id: "secret:app/db/password",
        resource_name: "app/db/password",
        resource_kind: "secret",
        action: "rotate",
        requester: "alice",
        target_version: "secret:3",
        evidence_refs: [],
        approval_count: 1,
        required_approvals: 2,
        status: "pending",
        created_at: "2026-06-19T10:00:00Z",
        expires_at: "2026-06-19T11:00:00Z",
      },
      {
        id: deleteID,
        intent_digest: deleteDigest,
        resource_id: "secret:app/db/password",
        resource_name: "app/db/password",
        resource_kind: "secret",
        action: "delete",
        requester: "alice",
        target_version: "secret:3",
        evidence_refs: [],
        approval_count: 1,
        required_approvals: 2,
        status: "pending",
        created_at: "2026-06-19T10:00:00Z",
        expires_at: "2026-06-19T11:00:00Z",
      },
    ]);

    renderSecrets();
    await screen.findByText("app/db/password");

    const deniedRotateRow = screen.getAllByRole("row", { name: /app\/db\/password/i })[0];
    await user.click(within(deniedRotateRow).getByRole("button", { name: /more actions for app\/db\/password/i }));
    await user.click(screen.getByRole("button", { name: /prepare rotate/i }));
    const rotateForm = within(screen.getByRole("form", { name: "Rotate secret" }));
    await user.type(rotateForm.getByLabelText("Replacement value"), "approval-rotate-value");
    await user.click(rotateForm.getByRole("button", { name: /rotate secret/i }));

    await waitFor(() => expect(apiMock.rotateSecret).toHaveBeenNthCalledWith(1, "app/db/password", { value: "approval-rotate-value" }, expect.any(String)));
    // A wait is not a failure: the server writes the approved rotation, so nothing says "failed" and nothing needs a press.
    expect((await screen.findAllByText("Waiting for another person. When it is approved, the new version is written by itself.")).length).toBeGreaterThan(0);
    expect(screen.queryByText("Rotation failed")).not.toBeInTheDocument();
    expect(screen.getByText("Rotate/update - app/db/password")).toBeInTheDocument();
    expect(screen.queryByDisplayValue("approval-rotate-value")).not.toBeInTheDocument();

    let approvalList = screen.getByRole("list", { name: "Pending secret-change approvals" });
    await user.click(within(approvalList).getByRole("button", { name: /approve rotate\/update for app\/db\/password/i }));
    await waitFor(() =>
      expect(apiMock.approveSecretChange).toHaveBeenNthCalledWith(1, "app/db/password", {
        action: "rotate",
        request_id: rotateID,
        intent_digest: rotateDigest,
      }),
    );
    expect(await screen.findByText(/bob approved Rotate\/update for app\/db\/password/i)).toBeInTheDocument();

    approvalList = screen.getByRole("list", { name: "Pending secret-change approvals" });
    expect(within(approvalList).queryByRole("button", { name: /retry rotate\/update for app\/db\/password/i })).not.toBeInTheDocument();
    // Once the server has written the new version, the page shows it without a press.
    apiMock.secretPage.mockResolvedValue({ items: [{ name: "app/db/password", version: 4, updated_at: "2026-06-19T11:00:00Z" }] });
    expect(await screen.findByText(/rotated to version 4 after approval/i, {}, { timeout: 15000 })).toBeInTheDocument();
    expect(apiMock.rotateSecret).toHaveBeenCalledTimes(1);

    const deniedDeleteRow = screen.getAllByRole("row", { name: /app\/db\/password/i })[0];
    await user.click(within(deniedDeleteRow).getByRole("button", { name: /more actions for app\/db\/password/i }));
    await user.click(screen.getByRole("button", { name: /prepare delete/i }));
    const deleteForm = within(screen.getByRole("form", { name: "Delete secret" }));
    await user.type(deleteForm.getByLabelText("Type the exact secret name"), "app/db/password");
    await user.click(deleteForm.getByRole("button", { name: /delete secret/i }));

    await waitFor(() => expect(apiMock.deleteSecret).toHaveBeenNthCalledWith(1, "app/db/password", expect.any(String)));
    expect(await screen.findByText("Delete is waiting for secret-change approval.")).toBeInTheDocument();
    expect(screen.getByText("Delete - app/db/password")).toBeInTheDocument();

    approvalList = screen.getByRole("list", { name: "Pending secret-change approvals" });
    await user.click(within(approvalList).getByRole("button", { name: /approve delete for app\/db\/password/i }));
    await waitFor(() =>
      expect(apiMock.approveSecretChange).toHaveBeenNthCalledWith(2, "app/db/password", {
        action: "delete",
        request_id: deleteID,
        intent_digest: deleteDigest,
      }),
    );
    expect(await screen.findByText(/carol approved Delete for app\/db\/password/i)).toBeInTheDocument();

    approvalList = screen.getByRole("list", { name: "Pending secret-change approvals" });
    await user.click(within(approvalList).getByRole("button", { name: /retry delete for app\/db\/password/i }));
    await waitFor(() => expect(apiMock.deleteSecret).toHaveBeenCalledTimes(2));
    expect(apiMock.deleteSecret).toHaveBeenLastCalledWith("app/db/password", apiMock.deleteSecret.mock.calls[0][1]);
    expect(await screen.findByText(/deleted after approval/i)).toBeInTheDocument();
  });

  it("disables access planning even when the store is readable and only preview is denied", async () => {
    const view = secretsRuntime(true);
    view.operations.push({ operation_id: "previewSecretAccess", state: "denied" }, { operation_id: "getSecret", state: "allowed" });
    renderSecretsWithRuntime(view, "/secrets/developer");
    await screen.findByDisplayValue("app/db/password");
    expect(screen.getByRole("button", { name: "Plan access" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Review access plan" })).toBeDisabled();
    expect(screen.getByLabelText("Secret name")).toBeDisabled();
    const form = screen.getByRole("form", { name: "Review developer secret access" });
    act(() => {
      form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    });
    expect(apiMock.previewSecretAccess).not.toHaveBeenCalled();
    expect(apiMock.getSecret).not.toHaveBeenCalled();
  });

  it("allows scoped planning without offering a denied secret value test", async () => {
    const user = userEvent.setup();
    const view = secretsRuntime(true);
    view.operations.push({ operation_id: "previewSecretAccess", state: "scoped" }, { operation_id: "getSecret", state: "denied" });
    renderSecretsWithRuntime(view, "/secrets/developer");
    await screen.findByDisplayValue("app/db/password");
    await user.click(screen.getByRole("button", { name: "Review access plan" }));
    expect(await screen.findByText("trstctl-cli run --secret DB_PASSWORD=app/db/password -- ./service")).toBeInTheDocument();
    expect(screen.queryByText("Ready to test")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run reviewed access test" })).not.toBeInTheDocument();
    expect(apiMock.getSecret).not.toHaveBeenCalled();
  });

  it("discards a late read result after losing and regaining the secret access permission", async () => {
    const user = userEvent.setup();
    const tree = (state: "allowed" | "denied") => {
      const view = secretsRuntime(true);
      view.operations.push({ operation_id: "previewSecretAccess", state: "allowed" }, { operation_id: "getSecret", state });
      return (
        <CapabilityFixtureProvider view={view}>
          <MemoryRouter initialEntries={["/secrets/developer"]}>
            <AppQueryProvider>
              <Secrets />
            </AppQueryProvider>
          </MemoryRouter>
        </CapabilityFixtureProvider>
      );
    };
    const page = render(tree("allowed"));
    await screen.findByDisplayValue("app/db/password");
    await user.click(screen.getByRole("button", { name: "Review access plan" }));
    let finish!: () => void;
    apiMock.getSecret.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          finish = () => resolve({ name: "app/db/password", version: 3, value: "late-test-value" });
        }),
    );
    await user.click(await screen.findByRole("button", { name: "Run reviewed access test" }));
    expect(apiMock.getSecret).toHaveBeenCalledTimes(1);
    page.rerender(tree("denied"));
    expect(screen.queryByText("Ready to test")).not.toBeInTheDocument();
    page.rerender(tree("allowed"));
    await act(async () => {
      finish();
    });
    expect(screen.queryByText(/Verified app\/db\/password/)).not.toBeInTheDocument();
    expect(screen.queryByText("late-test-value")).not.toBeInTheDocument();
    expect(screen.queryByText("Ready to test")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Review access plan" }));
    expect(await screen.findByText("Ready to test")).toBeInTheDocument();
    expect(apiMock.previewSecretAccess).toHaveBeenCalledTimes(2);
  });

  it("reviews, executes, retries, and verifies the exact developer access plan without rendering the value", async () => {
    const storageSpy = vi.spyOn(Storage.prototype, "setItem");
    const user = userEvent.setup();
    renderSecrets("/secrets/developer");

    const reviewForm = within(await screen.findByRole("form", { name: "Review developer secret access" }));
    expect(screen.queryByText(/trstctl-cli run --secret/)).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Bulk secret import" })).toBeInTheDocument();
    expect(screen.getByLabelText("Choose JSON import file")).toBeEnabled();
    expect(screen.queryByText("SUPER-SECRET")).not.toBeInTheDocument();

    await user.click(reviewForm.getByRole("button", { name: "Review access plan" }));
    await waitFor(() =>
      expect(apiMock.previewSecretAccess).toHaveBeenCalledWith({
        name: "app/db/password",
        env_var: "DB_PASSWORD",
        resolve: false,
      }),
    );
    expect(await screen.findByText("Ready to test")).toBeInTheDocument();
    expect(screen.getByText("trstctl-cli run --secret DB_PASSWORD=app/db/password -- ./service")).toBeInTheDocument();
    expect(screen.getByText(/client\.secrets\.get\("app\/db\/password", \{ resolve: false \}\)/)).toBeInTheDocument();
    expect(screen.getByText("secrets:read")).toBeInTheDocument();
    expect(screen.getByText(/preview made no writes and no external calls/i)).toBeInTheDocument();

    apiMock.getSecret.mockRejectedValueOnce(new Error("tenant key domain is temporarily sealed"));
    await user.click(screen.getByRole("button", { name: "Run reviewed access test" }));
    expect(await screen.findByText(/tenant key domain is temporarily sealed/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry reviewed access test" })).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Retry reviewed access test" }));

    await waitFor(() => expect(apiMock.getSecret).toHaveBeenLastCalledWith("app/db/password", { resolve: false }));
    expect(await screen.findByText(/Verified app\/db\/password version 3/i)).toBeInTheDocument();
    expect(screen.getByText(/matched the reviewed plan/i)).toBeInTheDocument();
    expect(screen.queryByText("SUPER-SECRET")).not.toBeInTheDocument();
    expect(storageSpy.mock.calls.some((call) => JSON.stringify(call).includes("SUPER-SECRET"))).toBe(false);

    await user.clear(reviewForm.getByLabelText("Environment variable"));
    await user.type(reviewForm.getByLabelText("Environment variable"), "DATABASE_PASSWORD");
    expect(screen.getByText(/configuration changed after review/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run reviewed access test" })).not.toBeInTheDocument();
  });

  // A239-L6: the connected provider's panel says what revoking a lease does
  // there, from the provider's own configuration.
  it("says what revoking a lease does at the connected provider", async () => {
    const base = await apiMock.dynamicSecretProviders();
    apiMock.dynamicSecretProviders.mockResolvedValue({
      ...base,
      configured_providers: [
        { ...base.configured_providers[0], revocation: "confirmed" },
        {
          id: "partner-oauth",
          type: "oauth-client-credentials",
          label: "OAuth 2.0 client credentials",
          allowed_roles: ["orders-read"],
          maximum_ttl_seconds: 900,
          ready: true,
          configuration_revision: "runtime-revision-b",
          revocation: "ttl_only",
        },
        {
          id: "aws-sessions",
          type: "aws-sts",
          label: "AWS STS",
          allowed_roles: ["deployer"],
          maximum_ttl_seconds: 3600,
          ready: true,
          configuration_revision: "runtime-revision-c",
          revocation: "deny_policy",
        },
      ],
    });
    const user = userEvent.setup();
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Open temporary credential" }));
    expect(await screen.findByRole("heading", { name: "Temporary backend credentials" })).toBeInTheDocument();
    expect(await screen.findByText("When a lease is revoked")).toBeInTheDocument();
    expect(screen.getByText("The provider removes the credential, and the lease records its confirmation.")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Configured provider"), "partner-oauth");
    expect(await screen.findByText(/This provider cannot remove a credential early/)).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Configured provider"), "aws-sessions");
    expect(await screen.findByText(/attaches a deny policy that refuses the credential before it expires/)).toBeInTheDocument();
  });

  // A239-L2: an LDAP provider whose directory expires each lease's entry on
  // its own says so; a provider without that says nothing about it.
  it("says the directory itself ends an LDAP provider's leases (A239-L2)", async () => {
    const base = await apiMock.dynamicSecretProviders();
    apiMock.dynamicSecretProviders.mockResolvedValue({
      ...base,
      configured_providers: [
        { ...base.configured_providers[0], revocation: "confirmed" },
        {
          id: "lab-directory",
          type: "ldap",
          label: "LDAP directory and AD accounts",
          allowed_roles: ["readonly"],
          maximum_ttl_seconds: 3600,
          ready: true,
          configuration_revision: "runtime-revision-d",
          revocation: "confirmed",
          backend_expiry: "directory",
        },
      ],
    });
    const user = userEvent.setup();
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Open temporary credential" }));
    expect(await screen.findByText("When a lease is revoked")).toBeInTheDocument();
    expect(screen.queryByText("When a lease's time runs out")).not.toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Configured provider"), "lab-directory");
    expect(await screen.findByText("When a lease's time runs out")).toBeInTheDocument();
    expect(screen.getByText(/The directory deletes the lease's entry itself, even if trstctl is down/)).toBeInTheDocument();
  });

  // A239-L7: an OAuth provider says how its client signs in to the
  // authorization server and which roles draw on its refresh token.
  it("states an OAuth provider's client authentication and refresh-token roles (A239-L7)", async () => {
    const base = await apiMock.dynamicSecretProviders();
    const oauth = {
      type: "oauth-client-credentials",
      label: "OAuth access tokens",
      allowed_roles: ["reader", "writer"],
      maximum_ttl_seconds: 300,
      ready: true,
      revocation: "confirmed",
    };
    apiMock.dynamicSecretProviders.mockResolvedValue({
      ...base,
      configured_providers: [
        { ...base.configured_providers[0], revocation: "confirmed" },
        {
          ...oauth,
          id: "orders-jwt",
          configuration_revision: "runtime-revision-e",
          client_auth: "private_key_jwt",
          refresh_token_roles: ["reader"],
        },
        { ...oauth, id: "orders-basic", configuration_revision: "runtime-revision-f", client_auth: "client_secret_basic" },
      ],
    });
    const user = userEvent.setup();
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Open temporary credential" }));
    expect(await screen.findByText("When a lease is revoked")).toBeInTheDocument();
    expect(screen.queryByText("How the client signs in to the authorization server")).not.toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Configured provider"), "orders-jwt");
    expect(await screen.findByText("How the client signs in to the authorization server")).toBeInTheDocument();
    expect(screen.getByText(/signs with its private key for each request \(private_key_jwt\), so no secret is sent/)).toBeInTheDocument();
    expect(screen.getByText("Roles drawn with the provider's refresh token")).toBeInTheDocument();
    expect(screen.getByText(/^reader: each lease is an access token drawn with the refresh token/)).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Configured provider"), "orders-basic");
    expect(await screen.findByText("With its client secret, sent over HTTP Basic.")).toBeInTheDocument();
    expect(screen.queryByText("Roles drawn with the provider's refresh token")).not.toBeInTheDocument();
  });

  it("issues ephemeral API keys, runs secret scans, and drives leases", async () => {
    const storageSpy = vi.spyOn(Storage.prototype, "setItem");
    const user = userEvent.setup();
    renderSecrets("/secrets/sharing");

    await user.click(await screen.findByRole("button", { name: "Open temporary access" }));
    expect(await screen.findByRole("heading", { name: "Ephemeral API keys" })).toBeInTheDocument();
    expect(screen.getByText("What happens")).toBeInTheDocument();
    expect(screen.getByText(/Authenticate as the machine identity/)).toBeInTheDocument();
    const issueForm = within(screen.getByRole("form", { name: "Review ephemeral API key" }));
    expect(issueForm.getByLabelText("Your signed-in subject")).toHaveValue("wl-1111");
    await user.click(issueForm.getByRole("button", { name: "Review temporary key" }));

    await waitFor(() =>
      expect(apiMock.previewEphemeralAPIKey).toHaveBeenCalledWith({
        subject: "wl-1111",
        scopes: ["access:read"],
        ttl_seconds: 900,
      }),
    );
    expect(apiMock.issueEphemeralAPIKey).not.toHaveBeenCalled();
    await user.click(await screen.findByRole("button", { name: "Issue reviewed key" }));

    await waitFor(() =>
      expect(apiMock.issueEphemeralAPIKey).toHaveBeenCalledWith(
        {
          subject: "wl-1111",
          scopes: ["access:read"],
          ttl_seconds: 900,
          preview_fingerprint: "sha256:reviewed-f38",
        },
        expect.any(String),
      ),
    );
    expect(await screen.findByText("epk_live_reveal_once_123")).toBeInTheDocument();
    expect(screen.getByText(/33333333-3333-3333-3333-333333333333/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /dismiss/i }));
    expect(screen.queryByText("epk_live_reveal_once_123")).not.toBeInTheDocument();

    cleanup();
    renderSecrets("/secrets/scanning");
    expect(await screen.findByRole("heading", { name: "Code and CI secret scanning bridge" })).toBeInTheDocument();
    await waitFor(() => expect(apiMock.secretRepositoryScanning).toHaveBeenCalled());
    await waitFor(() => expect(apiMock.thirdPartySecretScanning).toHaveBeenCalled());
    expect(screen.queryByText("CAP-SCAN-01")).not.toBeInTheDocument();
    expect(screen.queryByText("CAP-SCAN-04")).not.toBeInTheDocument();
    expect(screen.getByText("GitHub")).toBeInTheDocument();
    expect(screen.getByText("GitLab")).toBeInTheDocument();
    expect(screen.getByText("Bitbucket")).toBeInTheDocument();
    expect(screen.getAllByText("Slack").length).toBeGreaterThan(0);
    expect(screen.getByText("/api/v1/secrets/scans/third-party/slack/ingest")).toBeInTheDocument();
    expect(screen.getByText("/api/v1/secrets/scans/repositories/github/webhook")).toBeInTheDocument();
    const thirdPartyForm = within(screen.getByRole("form", { name: "Queue third-party secret scan" }));
    await user.selectOptions(thirdPartyForm.getByLabelText("External source"), "slack");
    await user.type(thirdPartyForm.getByLabelText("Source ref"), "acme/slack");
    await user.type(thirdPartyForm.getByLabelText("Artifact path"), "/var/lib/trstctl/exports/slack.jsonl");
    await user.type(thirdPartyForm.getByLabelText("Event"), "message_export");
    await user.type(thirdPartyForm.getByLabelText("Provider signature path"), "/var/lib/trstctl/exports/slack.jsonl.sig");
    await user.type(thirdPartyForm.getByLabelText("Signer public key (PEM)"), "-----BEGIN PUBLIC KEY-----{enter}MFkw{enter}-----END PUBLIC KEY-----");
    await user.click(thirdPartyForm.getByLabelText("Refuse unsigned artifacts"));
    await user.click(thirdPartyForm.getByLabelText("Remove the artifact after the scan"));
    await user.click(thirdPartyForm.getByRole("button", { name: /queue scan/i }));
    await waitFor(() =>
      expect(apiMock.ingestThirdPartySecretScan).toHaveBeenCalledWith("slack", {
        source: "acme/slack",
        artifact_path: "/var/lib/trstctl/exports/slack.jsonl",
        event: "message_export",
        signature_path: "/var/lib/trstctl/exports/slack.jsonl.sig",
        signer_public_key_pem: "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----",
        require_signature: true,
        delete_artifact_after_scan: true,
      }),
    );
    expect(await screen.findByText(/slack scan queued as run 66666666-6666-6666-6666-666666666666/i)).toBeInTheDocument();
    await waitFor(() => expect(apiMock.getDiscoveryRun).toHaveBeenCalledWith("66666666-6666-6666-6666-666666666666"));
    expect(await screen.findByText("Succeeded")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Review scan findings" })).toHaveAttribute("href", "/discovery?run_id=66666666-6666-6666-6666-666666666666");
    const scanForm = within(screen.getByRole("form", { name: "Run secret scan" }));
    await user.type(scanForm.getByLabelText("Path"), "github.com/example/payments");
    await user.click(scanForm.getByRole("button", { name: /review scan/i }));
    await waitFor(() => expect(apiMock.previewSecretScan).toHaveBeenCalledWith({ path: "github.com/example/payments", mode: "workspace" }));
    expect(apiMock.scanSecrets).not.toHaveBeenCalled();
    await user.click(await screen.findByRole("button", { name: "Run reviewed scan" }));
    await waitFor(() =>
      expect(apiMock.scanSecrets).toHaveBeenCalledWith(
        { path: "github.com/example/payments", mode: "workspace", preview_fingerprint: "sha256:reviewed-f39" },
        expect.any(String),
      ),
    );
    expect(await screen.findByText("55555555-5555-5555-5555-555555555555")).toBeInTheDocument();
    expect(screen.getByText("entropy-rules")).toBeInTheDocument();
    expect(screen.getByText("generic-api-key")).toBeInTheDocument();
    expect(screen.getByText("config/ci.yml")).toBeInTheDocument();
    expect(screen.getByText("sha256:6e5a...91bb")).toBeInTheDocument();

    cleanup();
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Open temporary credential" }));
    expect(await screen.findByRole("heading", { name: "Temporary backend credentials" })).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Configured provider"), "payments-db");
    await user.clear(screen.getByLabelText("Lifetime in seconds"));
    await user.type(screen.getByLabelText("Lifetime in seconds"), "1200");
    await user.click(screen.getByRole("button", { name: "Review without creating" }));
    await waitFor(() => expect(apiMock.previewDynamicLease).toHaveBeenCalledWith({ provider: "payments-db", role: "readonly-reporting", ttl_seconds: 1200 }));
    expect(apiMock.issueDynamicLease).not.toHaveBeenCalled();
    await user.click(await screen.findByRole("button", { name: "Create reviewed credential" }));
    await waitFor(() =>
      expect(apiMock.issueDynamicLease).toHaveBeenCalledWith(
        { provider: "payments-db", role: "readonly-reporting", ttl_seconds: 1200, preview_fingerprint: "sha256:reviewed-f65" },
        expect.any(String),
      ),
    );
    expect(await screen.findByText("lease-postgres-1")).toBeInTheDocument();
    expect(screen.getByText("postgres://lease-secret")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /dismiss/i }));
    expect(screen.queryByText("postgres://lease-secret")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /renew lease/i }));
    await waitFor(() => expect(apiMock.renewDynamicLease).toHaveBeenCalledWith("lease-postgres-1", { extend_seconds: 300 }));
    await user.click(screen.getByRole("button", { name: /revoke lease/i }));
    await waitFor(() => expect(apiMock.revokeDynamicLease).toHaveBeenCalledWith("lease-postgres-1"));
    expect(await screen.findByText("Revocation queued; provider removal pending")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Renew lease" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Revoke lease" })).not.toBeInTheDocument();
    expect(screen.getByText("State")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /mint key|triage leak|rotate leaked/i })).not.toBeInTheDocument();
    expect(storageSpy).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("reuses a saved request and releases the source selector after confirmed recovery", async () => {
    const user = userEvent.setup();
    const catalog = await apiMock.dynamicSecretProviders();
    apiMock.dynamicSecretProviders.mockResolvedValue({
      ...catalog,
      configured_providers: [...catalog.configured_providers, { ...catalog.configured_providers[0], id: "orders-reader" }],
    });
    apiMock.issueDynamicLease.mockRejectedValueOnce(
      new ApiError(504, JSON.stringify({ code: "lease_request_pending", lease_id: "lease-postgres-1", detail: "Request saved" })),
    );
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Open temporary credential" }));
    await user.selectOptions(await screen.findByLabelText("Configured provider"), "payments-db");
    await user.clear(screen.getByLabelText("Lifetime in seconds"));
    await user.type(screen.getByLabelText("Lifetime in seconds"), "1200");
    await user.click(screen.getByRole("button", { name: "Review without creating" }));
    await user.click(await screen.findByRole("button", { name: "Create reviewed credential" }));
    await user.click(await screen.findByRole("button", { name: "Retry the exact request" }));
    expect(await screen.findByText("postgres://lease-secret")).toBeVisible();
    expect(apiMock.issueDynamicLease).toHaveBeenCalledTimes(2);
    expect(apiMock.issueDynamicLease.mock.calls[0][1]).toEqual(expect.any(String));
    expect(apiMock.issueDynamicLease.mock.calls[1]).toEqual(apiMock.issueDynamicLease.mock.calls[0]);
    await user.click(screen.getByRole("button", { name: /dismiss/i }));
    await user.click(screen.getByRole("button", { name: "Revoke lease" }));
    expect(await screen.findByText("Revocation queued; provider removal pending")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Create another credential" }));
    await user.click(screen.getByRole("button", { name: "Add source" }));
    const guide = within(await screen.findByRole("region", { name: "Set up a temporary credential source" }));
    await user.selectOptions(guide.getByRole("combobox", { name: "Source type" }), "postgresql");
    await user.type(guide.getByRole("textbox", { name: /Source ID/ }), "orders-reader");
    await user.click(guide.getByRole("button", { name: "Use this source" }));
    expect(screen.getByLabelText("Configured provider")).toHaveValue("orders-reader");
    expect(screen.queryByText(/Saved request lease-postgres-1/)).toBeNull();
    expect(apiMock.issueDynamicLease).toHaveBeenCalledTimes(2);
  });

  it.each([
    ["lost reply", new Error("offline")],
    ["refused", new ApiError(403, JSON.stringify({ detail: "Denied" }))],
  ] as const)("replaces preview readiness after a %s", async (state, cause) => {
    const user = userEvent.setup();
    apiMock.issueDynamicLease.mockRejectedValueOnce(cause);
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Open temporary credential" }));
    await user.selectOptions(await screen.findByLabelText("Configured provider"), "payments-db");
    await user.clear(screen.getByLabelText("Lifetime in seconds"));
    await user.type(screen.getByLabelText("Lifetime in seconds"), "1200");
    await user.click(screen.getByRole("button", { name: "Review without creating" }));
    expect(await screen.findByText("Ready to create one credential")).toBeVisible();
    await user.click(await screen.findByRole("button", { name: "Create reviewed credential" }));
    expect(await screen.findByText("Temporary credential needs attention")).toBeVisible();
    expect(screen.queryByText("Ready to create one credential")).toBeNull();
    if (state === "lost reply") {
      expect(screen.getByText("Credential result unknown")).toBeVisible();
      expect(screen.getByRole("button", { name: "Retry the exact request" })).toBeEnabled();
    } else {
      expect(screen.getByText("Request refused")).toBeVisible();
      expect(screen.queryByRole("button", { name: "Retry the exact request" })).toBeNull();
    }
  });

  it("finds a late grant after a new login without replaying the password and revokes that exact grant", async () => {
    const user = userEvent.setup();
    apiMock.myDynamicLeases.mockResolvedValue({
      items: [
        {
          id: "lease-postgres-1",
          provider: "payments-db",
          role: "readonly-reporting",
          requested_at: new Date().toISOString(),
          expires_at: new Date(Date.now() + 1200000).toISOString(),
          state: "active",
          revocation_status: "none",
        },
      ],
    });
    apiMock.issueDynamicLease.mockRejectedValueOnce(
      new ApiError(504, JSON.stringify({ code: "lease_request_pending", lease_id: "lease-postgres-1", detail: "Request saved" })),
    );
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Open temporary credential" }));
    await user.selectOptions(await screen.findByLabelText("Configured provider"), "payments-db");
    await user.clear(screen.getByLabelText("Lifetime in seconds"));
    await user.type(screen.getByLabelText("Lifetime in seconds"), "1200");
    await user.click(screen.getByRole("button", { name: "Review without creating" }));
    await user.click(await screen.findByRole("button", { name: "Create reviewed credential" }));
    expect(await screen.findByText(/Saved request lease-postgres-1/)).toBeInTheDocument();
    expect(screen.queryByText("Ready to create one credential")).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Request saved. Check for a late credential." })).toBeVisible();
    expect(screen.getByText("Awaiting confirmation")).toBeVisible();
    expect(screen.getByRole("button", { name: "Retry the exact request" })).toBeEnabled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    cleanup();
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Open temporary credential" }));
    await user.click(await screen.findByRole("button", { name: "My lease requests" }));
    await user.click(await screen.findByRole("button", { name: "Inspect lease-postgres-1" }));
    await user.click(await screen.findByRole("button", { name: "Revoke lease" }));
    expect(await screen.findByText("Revocation queued; provider removal pending")).toBeInTheDocument();
    expect(apiMock.revokeDynamicLease).toHaveBeenCalledWith("lease-postgres-1");
    expect(apiMock.issueDynamicLease).toHaveBeenCalledTimes(1);
    expect(screen.queryByText("postgres://lease-secret")).not.toBeInTheDocument();
  });

  it("reopens a third-party scan by URL after a fresh mount and shows only redacted finding fields", async () => {
    const runID = "77777777-7777-4777-8777-777777777777";
    apiMock.getDiscoveryRun.mockResolvedValue({ id: runID, status: "succeeded", discovered: 1 });
    apiMock.discoveryFindings.mockResolvedValue({
      items: [
        {
          id: "finding-1",
          run_id: runID,
          kind: "leaked_secret",
          ref: "rule=generic-api-key file=export.jsonl line=1 credential_ref=redacted",
          triage_status: "unmanaged",
          metadata: { secret_value: "MUST_NOT_APPEAR" },
        },
      ],
    });
    renderSecrets(`/secrets/scanning?third_party_run=${runID}`);
    await waitFor(() => expect(apiMock.getDiscoveryRun).toHaveBeenCalledWith(runID));
    await waitFor(() => expect(apiMock.discoveryFindings).toHaveBeenCalledWith({ runId: runID, limit: 50 }));
    expect(await screen.findByText("Succeeded")).toBeInTheDocument();
    expect(screen.getByText(/credential_ref=redacted/)).toBeInTheDocument();
    expect(screen.queryByText("MUST_NOT_APPEAR")).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Review scan findings", hidden: true })).toHaveAttribute("href", `/discovery?run_id=${runID}`);
  });

  it("keeps the failed F39 run visible and retries the exact reviewed request with one idempotency key", async () => {
    const user = userEvent.setup();
    apiMock.scanSecrets.mockRejectedValueOnce(new Error("temporary scanner failure"));
    renderSecrets("/secrets/scanning");

    const form = within(await screen.findByRole("form", { name: "Run secret scan" }));
    await user.type(form.getByLabelText("Path"), "github.com/example/payments");
    await user.click(form.getByRole("button", { name: "Review scan" }));
    await user.click(await screen.findByRole("button", { name: "Run reviewed scan" }));

    expect(await screen.findByText(/temporary scanner failure/i)).toBeInTheDocument();
    const firstKey = apiMock.scanSecrets.mock.calls[0]?.[1];
    expect(firstKey).toEqual(expect.any(String));
    await user.click(screen.getByRole("button", { name: "Retry reviewed scan" }));
    await waitFor(() => expect(apiMock.scanSecrets).toHaveBeenCalledTimes(2));
    expect(apiMock.scanSecrets.mock.calls[1]?.[1]).toBe(firstKey);
    expect(await screen.findByText("55555555-5555-5555-5555-555555555555")).toBeInTheDocument();
  });

  it("runs transit encrypt/decrypt and keeps secret sync disclosure scoped", async () => {
    const storageSpy = vi.spyOn(Storage.prototype, "setItem");
    const user = userEvent.setup();
    renderSecrets("/secrets/engines");

    await user.click(await screen.findByRole("button", { name: "Open encryption and signing" }));
    expect(await screen.findByRole("heading", { name: "Transit and KMIP" })).toBeInTheDocument();
    expect(await screen.findByText("Sealed restore ready")).toBeInTheDocument();
    expect(screen.getByText("KMIP not configured")).toBeInTheDocument();
    expect(await screen.findByText("transit.key.rotated")).toBeInTheDocument();

    const keyForm = within(screen.getByRole("form", { name: "Create a Transit key" }));
    await user.type(keyForm.getByLabelText("Key name"), "payments-pii");
    await user.selectOptions(keyForm.getByLabelText("Key purpose"), "aead");
    await user.click(keyForm.getByRole("button", { name: "Create key" }));
    await waitFor(() => expect(apiMock.createTransitKey).toHaveBeenCalledWith({ name: "payments-pii", kind: "aead" }));

    await user.type(keyForm.getByLabelText("Key name"), "payments-integrity");
    await user.selectOptions(keyForm.getByLabelText("Key purpose"), "hmac");
    await user.click(keyForm.getByRole("button", { name: "Create key" }));
    await waitFor(() => expect(apiMock.createTransitKey).toHaveBeenCalledWith({ name: "payments-integrity", kind: "hmac" }));

    await user.type(keyForm.getByLabelText("Key name"), "payments-signing");
    await user.selectOptions(keyForm.getByLabelText("Key purpose"), "sign");
    await user.click(keyForm.getByRole("button", { name: "Create key" }));
    await waitFor(() => expect(apiMock.createTransitKey).toHaveBeenCalledWith({ name: "payments-signing", kind: "sign" }));

    const transitForm = within(screen.getByRole("form", { name: "Transit encrypt and decrypt" }));
    expect(transitForm.getByLabelText("Encryption key")).toHaveValue("payments-pii");
    await user.type(transitForm.getByLabelText("Plaintext"), "hello transit");
    await user.type(transitForm.getByLabelText("AAD"), "tenant-a");
    await user.click(transitForm.getByRole("button", { name: /encrypt/i }));
    await waitFor(() =>
      expect(apiMock.encryptTransit).toHaveBeenCalledWith({
        key: "payments-pii",
        plaintext: "aGVsbG8gdHJhbnNpdA==",
        aad: "dGVuYW50LWE=",
      }),
    );
    expect(transitForm.getByLabelText("Plaintext")).toHaveValue("");
    expect(screen.getAllByText("trst:v1:ciphertext").length).toBeGreaterThan(0);
    expect(screen.getByText("v4")).toBeInTheDocument();
    await user.click(transitForm.getByRole("button", { name: /decrypt/i }));
    await waitFor(() =>
      expect(apiMock.decryptTransit).toHaveBeenCalledWith({
        key: "payments-pii",
        ciphertext: "trst:v1:ciphertext",
        aad: "dGVuYW50LWE=",
      }),
    );
    expect(await screen.findByText("hello transit")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /dismiss/i }));
    expect(screen.queryByText("hello transit")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Rotate payments-pii" }));
    await waitFor(() => expect(apiMock.rotateTransitKey).toHaveBeenCalledWith({ name: "payments-pii" }));
    expect(await screen.findByText("Version 2")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Rotate payments-integrity" }));
    await waitFor(() => expect(apiMock.rotateTransitKey).toHaveBeenCalledWith({ name: "payments-integrity" }));
    await user.click(screen.getByRole("button", { name: "Rotate payments-signing" }));
    await waitFor(() => expect(apiMock.rotateTransitKey).toHaveBeenCalledWith({ name: "payments-signing" }));
    await user.type(screen.getByLabelText("Message"), "receipt body");
    await user.click(screen.getByRole("button", { name: /compute hmac/i }));
    await waitFor(() =>
      expect(apiMock.hmacTransit).toHaveBeenCalledWith({
        key: "payments-integrity",
        data: "cmVjZWlwdCBib2R5",
      }),
    );
    await user.click(screen.getByRole("button", { name: /sign message/i }));
    await waitFor(() =>
      expect(apiMock.signTransit).toHaveBeenCalledWith({
        key: "payments-signing",
        message: "cmVjZWlwdCBib2R5",
      }),
    );
    expect(await screen.findByDisplayValue("signature-base64")).toBeInTheDocument();
    expect(screen.getByDisplayValue("public-der-base64")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Verify signature" }));
    await waitFor(() =>
      expect(apiMock.verifyTransit).toHaveBeenCalledWith({
        message: "cmVjZWlwdCBib2R5",
        signature: "signature-base64",
        public_der: "public-der-base64",
      }),
    );
    expect(await screen.findByText("Valid signature")).toBeInTheDocument();
    expect(await screen.findByText("Version 2 (current)")).toBeInTheDocument();

    cleanup();
    renderSecrets("/secrets/sync");
    expect(await screen.findByRole("heading", { name: "Secret sync and platform integrations" })).toBeInTheDocument();
    // The section heading renders outside the lazy workflow's Suspense boundary,
    // and the secret name arrives with the stored-secret list. Wait for the
    // form and for its prefilled value instead of assuming both came with the heading.
    const syncForm = within(await screen.findByRole("form", { name: "Sync stored secret" }));
    await waitFor(() => expect(syncForm.getByLabelText("Secret name")).toHaveValue("app/db/password"));
    await user.selectOptions(syncForm.getByLabelText("Target"), "github-actions");
    await user.type(syncForm.getByLabelText("Name at destination"), "Secret/payments-db/password");
    await user.click(syncForm.getByRole("button", { name: /review sync/i }));
    await waitFor(() =>
      expect(apiMock.previewSecretSync).toHaveBeenCalledWith({
        name: "app/db/password",
        target: "github-actions",
        remote_key: "Secret/payments-db/password",
      }),
    );
    expect(apiMock.syncSecret).not.toHaveBeenCalled();
    expect(await screen.findByText("Version 3 stays encrypted until the outbox worker delivers it.")).toBeInTheDocument();
    expect(screen.getByText("No preview writes or outside calls")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /queue reviewed sync/i }));
    await waitFor(() =>
      expect(apiMock.syncSecret).toHaveBeenCalledWith(
        {
          name: "app/db/password",
          target: "github-actions",
          remote_key: "Secret/payments-db/password",
          preview_fingerprint: "sha256:f68-sync-preview-fixture",
        },
        expect.stringMatching(/^secret-sync-/),
      ),
    );
    expect(await screen.findByText("Queued")).toBeInTheDocument();
    expect(await screen.findByText("Delivered")).toBeInTheDocument();
    expect(apiMock.secretSyncJob).toHaveBeenCalledWith("sync-test-job");
    expect(screen.getAllByText("Secret/payments-db/password").length).toBeGreaterThan(0);
    expect(screen.queryByText(/raw target token|BEGIN .* PRIVATE KEY/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /push|rollback/i })).not.toBeInTheDocument();
    expect(storageSpy).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("reopens a secret-sync receipt from its URL and explains terminal failure", async () => {
    apiMock.secretSyncJob.mockResolvedValue({
      job_id: "sync-test-job",
      name: "app/db/password",
      secret_version: 3,
      target: "github-actions",
      remote_key: "Secret/payments-db/password",
      status: "failed",
      attempts: 2,
      requested_at: "2026-09-30T00:00:00Z",
      updated_at: "2026-09-30T00:00:01Z",
    });
    renderSecrets("/secrets/sync?job_id=sync-test-job");
    expect(await screen.findByText("Delivery failed")).toBeInTheDocument();
    expect(screen.getByText(/Check the target and audit events/)).toBeInTheDocument();
    expect(apiMock.secretSyncJob).toHaveBeenCalledWith("sync-test-job");
    expect(apiMock.syncSecret).not.toHaveBeenCalled();
  });

  it("opens the earlier delivery from a blocked receipt and returns to the waiting job", async () => {
    apiMock.secretSyncJob.mockImplementation(async (id: string) => ({
      job_id: id,
      name: "app/db/password",
      secret_version: id === "sync-prior" ? 5 : 6,
      target: "ci",
      remote_key: "DB_PASSWORD",
      status: id === "sync-prior" ? "delivered" : "pending",
      attempts: id === "sync-prior" ? 2 : 0,
      requested_at: "2026-10-20T00:00:00Z",
      updated_at: "2026-10-20T00:00:03Z",
      blocked_by_job_id: id === "sync-prior" ? undefined : "sync-prior",
      receiver_effect_state: id === "sync-prior" ? "effect_possible" : "none",
      receiver_io_starts: id === "sync-prior" ? 2 : 0,
      reconcilable: false,
    }));
    const user = userEvent.setup();
    renderSecrets("/secrets/sync?job_id=sync-next");
    expect(await screen.findByText("Pending delivery")).toBeInTheDocument();
    expect(screen.getByText(/Waiting behind job sync-prior/)).toBeInTheDocument();
    await user.click(screen.getByRole("link", { name: /review earlier delivery/i }));
    expect(await screen.findByText("Delivered")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reconcile with destination" })).toBeDisabled();
    await user.click(screen.getByRole("link", { name: /return to waiting delivery/i }));
    expect(await screen.findByText("Pending delivery")).toBeInTheDocument();
    expect(apiMock.syncSecret).not.toHaveBeenCalled();
    expect(apiMock.reconcileSecretSync).not.toHaveBeenCalled();
  });

  it("requires a fresh observation when the operator looks up a different sync job", async () => {
    apiMock.secretSyncJob.mockImplementation(async (id: string) => ({
      job_id: id,
      name: "app/db/password",
      secret_version: id === "sync-a" ? 5 : 6,
      target: "ci",
      remote_key: "DB_PASSWORD",
      status: "delivered",
      attempts: 2,
      requested_at: "2026-10-20T00:00:00Z",
      updated_at: "2026-10-20T00:00:03Z",
      receiver_effect_state: "effect_possible",
      receiver_io_starts: 2,
      reconcilable: false,
    }));
    const user = userEvent.setup();
    renderSecrets("/secrets/sync?job_id=sync-a");
    await user.selectOptions(await screen.findByLabelText("What you saw at the destination"), "value_present");
    const field = screen.getByLabelText("Job ID");
    await user.clear(field);
    await user.type(field, "sync-b{enter}");
    expect(await screen.findByText("sync-b")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reconcile with destination" })).toBeDisabled();
    expect(screen.getByLabelText("What you saw at the destination")).toHaveValue("");
    expect(apiMock.reconcileSecretSync).not.toHaveBeenCalled();
  });
  it("requires a new observation after another receiver attempt on the same delivery", async () => {
    let attempts = 2;
    apiMock.secretSyncJob.mockImplementation(async (id: string) => ({
      job_id: id,
      name: "app/db/password",
      secret_version: 8,
      target: "ci",
      remote_key: "DB_PASSWORD",
      status: "pending",
      attempts,
      requested_at: "2026-10-20T00:00:00Z",
      updated_at: "2026-10-20T00:00:03Z",
      receiver_effect_state: "effect_possible",
      receiver_io_starts: attempts,
      reconcilable: false,
    }));
    const user = userEvent.setup();
    renderSecrets("/secrets/sync?job_id=sync-retry");
    await user.selectOptions(await screen.findByLabelText("What you saw at the destination"), "value_absent");
    expect(screen.getByRole("button", { name: "Reconcile with destination" })).toBeEnabled();
    attempts++;
    await user.click(screen.getByRole("button", { name: "Refresh delivery" }));
    expect(await screen.findByText("Delivery attempts: 3")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reconcile with destination" })).toBeDisabled();
    expect(screen.getByLabelText("What you saw at the destination")).toHaveValue("");
    expect(apiMock.reconcileSecretSync).not.toHaveBeenCalled();
  });

  it("keeps a late confirmation attached to the job the operator checked", async () => {
    let finish!: () => void;
    const pending = new Promise<void>((resolve) => {
      finish = resolve;
    });
    apiMock.secretSyncJob.mockImplementation(async (id: string) => ({
      job_id: id,
      name: "app/db/password",
      secret_version: id === "sync-first" ? 6 : 7,
      target: "ci",
      remote_key: "DB_PASSWORD",
      status: "delivered",
      attempts: 2,
      requested_at: "2026-10-20T00:00:00Z",
      updated_at: "2026-10-20T00:00:03Z",
      receiver_effect_state: "effect_possible",
      receiver_io_starts: 2,
      reconcilable: false,
    }));
    apiMock.reconcileSecretSync.mockImplementation(async () => {
      await pending;
      return { outcome: "settled", detail: "earlier delivery confirmed" };
    });
    const user = userEvent.setup();
    renderSecrets("/secrets/sync?job_id=sync-first");
    await user.selectOptions(await screen.findByLabelText("What you saw at the destination"), "value_present");
    await user.click(screen.getByRole("button", { name: "Reconcile with destination" }));
    const field = screen.getByLabelText("Job ID");
    await user.clear(field);
    await user.type(field, "sync-second{enter}");
    expect(await screen.findByText("Secret version 7")).toBeInTheDocument();
    finish();
    await user.click(screen.getByRole("button", { name: "Refresh delivery" }));
    expect(screen.queryByText(/earlier delivery confirmed/)).not.toBeInTheDocument();
    expect(screen.getByLabelText("What you saw at the destination")).toHaveValue("");
    expect(apiMock.reconcileSecretSync).toHaveBeenCalledTimes(1);
  });

  it("retries the same decision with one public HTTP key and separates different observations and receiver attempts", async () => {
    const id = "e2649260-4c70-4468-8fe6-7d190faa25ba";
    let attempts = 2;
    apiMock.secretSyncJob.mockImplementation(async () => ({
      job_id: id,
      name: "app/db/password",
      secret_version: 5,
      target: "ci",
      remote_key: "DB_PASSWORD",
      status: "pending",
      attempts,
      requested_at: "2026-10-20T00:00:00Z",
      updated_at: "2026-10-20T00:00:03Z",
      receiver_effect_state: "effect_possible",
      receiver_io_starts: attempts,
      reconcilable: false,
    }));
    apiMock.reconcileSecretSync.mockRejectedValue(new Error("Interrupted response"));
    const user = userEvent.setup();
    renderSecrets(`/secrets/sync?job_id=${id}`);
    const field = await screen.findByLabelText("What you saw at the destination");
    const confirm = screen.getByRole("button", { name: "Reconcile with destination" });
    await user.selectOptions(field, "value_present");
    await user.click(confirm);
    await user.click(confirm);
    await user.selectOptions(field, "value_absent");
    await user.click(confirm);
    attempts++;
    await user.click(screen.getByRole("button", { name: "Refresh delivery" }));
    expect(await screen.findByText("Delivery attempts: 3")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("What you saw at the destination"), "value_absent");
    await user.click(screen.getByRole("button", { name: "Reconcile with destination" }));
    const keys = apiMock.reconcileSecretSync.mock.calls.map((call) => call[2]);
    expect(keys).toHaveLength(4);
    for (const key of keys) expect(key).toMatch(/^[a-z0-9_-]+$/);
    expect(keys[0]).toBe(keys[1]);
    expect(new Set(keys).size).toBe(3);
    expect(apiMock.syncSecret).not.toHaveBeenCalled();
  });

  it("settles a delivered sync whose receiver outcome could not be read back", async () => {
    let current = {
      job_id: "sync-test-job",
      name: "app/db/password",
      secret_version: 5,
      target: "ci",
      remote_key: "DB_PASSWORD",
      status: "delivered",
      attempts: 2,
      requested_at: "2026-10-20T00:00:00Z",
      updated_at: "2026-10-20T00:00:03Z",
      delivered_at: "2026-10-20T00:00:03Z",
      receiver_effect_state: "effect_possible",
      receiver_io_starts: 2,
      reconcilable: false,
    };
    apiMock.secretSyncJob.mockImplementation(async () => current);
    apiMock.reconcileSecretSync.mockImplementation(async () => {
      current = { ...current, receiver_effect_state: "effect_settled" };
      return { outcome: "settled", detail: "operator verified at the destination that this command's value is present", job: current };
    });
    const user = userEvent.setup();
    renderSecrets("/secrets/sync?job_id=sync-test-job");
    expect(await screen.findByText("Delivered")).toBeInTheDocument();
    expect(screen.getByText("Receiver authority: effect_possible after 2 receiver start(s).")).toBeInTheDocument();
    const reconcileButton = screen.getByRole("button", { name: "Reconcile with destination" });
    expect(reconcileButton).toBeDisabled();
    await user.selectOptions(screen.getByLabelText("What you saw at the destination"), "value_present");
    await user.click(reconcileButton);
    await waitFor(() =>
      expect(apiMock.reconcileSecretSync).toHaveBeenCalledWith(
        "sync-test-job",
        { operator_verified: true, observed: "value_present" },
        "secret-sync-reconcile-sync-test-job-value_present-2-2",
      ),
    );
    expect(await screen.findByRole("status")).toHaveTextContent("Reconciled: settled.");
    await waitFor(() => expect(screen.getByText("Receiver authority: effect_settled after 2 receiver start(s).")).toBeInTheDocument());
    expect(screen.queryByRole("button", { name: "Reconcile with destination" })).not.toBeInTheDocument();
    expect(apiMock.syncSecret).not.toHaveBeenCalled();
  });

  it("looks up an existing pending delivery after navigation even when its target is gone", async () => {
    apiMock.secretSyncTargets.mockResolvedValueOnce({ ...syncTargetCatalogFixture(), configured_targets: [] });
    apiMock.secretSyncJob.mockResolvedValue({
      job_id: "sync-queued-after-restart",
      name: "app/db/password",
      secret_version: 6,
      target: "retired-ci",
      remote_key: "DB_PASSWORD",
      status: "pending",
      attempts: 0,
      requested_at: "2026-10-11T02:31:23Z",
      updated_at: "2026-10-11T02:31:23Z",
    });
    const user = userEvent.setup();
    renderSecrets("/secrets/sync");

    const setup = within(await screen.findByRole("region", { name: "Secret sync setup" }));
    expect(setup.getByText("No destination is set up yet")).toBeInTheDocument();
    const lookup = within(setup.getByRole("heading", { name: "Check a previous delivery" }).closest("div")!.parentElement!);
    await user.type(lookup.getByLabelText("Job ID"), "sync-queued-after-restart{enter}");

    expect(await screen.findByText("Pending delivery")).toBeInTheDocument();
    expect(screen.getByText("Delivery attempts: 0")).toBeInTheDocument();
    expect(apiMock.secretSyncJob).toHaveBeenCalledWith("sync-queued-after-restart");
    expect(apiMock.syncSecret).not.toHaveBeenCalled();
  });

  it("keeps a focused sync name empty when inventory arrives during editing", async () => {
    let release!: (page: unknown) => void;
    apiMock.secretPage.mockImplementationOnce(() => new Promise((resolve) => (release = resolve)));
    const user = userEvent.setup();
    renderSecrets("/secrets/sync");
    const form = within(await screen.findByRole("form", { name: "Sync stored secret" }));
    const name = form.getByLabelText("Secret name");
    await user.click(name);
    expect(name).toHaveFocus();
    await act(async () => {
      release({ items: [{ name: "other/app", version: 1 }] });
    });
    await waitFor(() => expect(form.getByLabelText("Target")).toHaveValue("aws-secrets-manager"));
    expect(name).toHaveValue("");
    expect(form.getByRole("button", { name: "Review sync" })).toBeDisabled();
    await user.type(name, "app/db/password");
    await user.selectOptions(form.getByLabelText("Target"), "github-actions");
    await user.click(form.getByRole("button", { name: "Review sync" }));
    expect(apiMock.previewSecretSync).toHaveBeenCalledExactlyOnceWith({ name: "app/db/password", target: "github-actions" });
    expect(apiMock.syncSecret).not.toHaveBeenCalled();
  });

  it("leaves a cleared sync source or destination empty until the operator replaces it", async () => {
    const user = userEvent.setup();
    renderSecrets("/secrets/sync");
    const form = within(await screen.findByRole("form", { name: "Sync stored secret" }));
    const name = form.getByLabelText("Secret name");
    const target = form.getByLabelText("Target");
    await waitFor(() => expect(name).toHaveValue("app/db/password"));
    await user.clear(name);
    expect(name).toHaveValue("");
    expect(form.getByRole("button", { name: "Review sync" })).toBeDisabled();
    await user.type(name, "another/app");
    await user.selectOptions(target, "");
    expect(target).toHaveValue("");
    expect(form.getByRole("button", { name: "Review sync" })).toBeDisabled();
    expect(apiMock.previewSecretSync).not.toHaveBeenCalled();
    expect(apiMock.syncSecret).not.toHaveBeenCalled();
  });

  it("fails F68 closed when the server describes a preview with effects", async () => {
    apiMock.previewSecretSync.mockResolvedValueOnce({
      capability: "F68",
      operation: "sync_secret",
      ready: true,
      effect_free: false,
      name: "app/db/password",
      secret_version: 3,
      target: "github-actions",
      remote_key: "DB_PASSWORD",
      required_permission: "secrets:write",
      request_fingerprint: "sha256:must-not-execute",
      blockers: [],
      preview_reads: [],
      preview_writes: ["unexpected write"],
      preview_external_effects: [],
      execute_writes: [],
      execute_external_effects: [],
      recovery_steps: [],
      verification_steps: [],
      cli_argv: [],
      secret_data_handling: "metadata only",
    });
    const user = userEvent.setup();
    renderSecrets("/secrets/sync");

    const form = within(await screen.findByRole("form", { name: "Sync stored secret" }));
    await user.selectOptions(form.getByLabelText("Target"), "github-actions");
    await user.click(form.getByRole("button", { name: /review sync/i }));

    expect(await screen.findByText("The server did not prove this review was effect-free. Nothing was queued.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /queue reviewed sync/i })).not.toBeInTheDocument();
    expect(apiMock.syncSecret).not.toHaveBeenCalled();
  });

  it("turns an uncertain Transit operation into an explicit proof-first recovery journey", async () => {
    apiMock.transitKeys.mockResolvedValue({ items: [{ name: "payments-signing", kind: "sign", version: 2 }] });
    apiMock.signTransit.mockRejectedValueOnce(new Error("the response ended before the outcome was confirmed"));
    const user = userEvent.setup();
    renderSecrets("/secrets/engines");

    await user.click(await screen.findByRole("button", { name: "Open encryption and signing" }));
    await user.type(await screen.findByLabelText("Message"), "receipt body");
    await user.click(screen.getByRole("button", { name: "Sign message" }));

    expect(await screen.findByText("Transit operation failed")).toBeInTheDocument();
    expect(screen.getByText(/Refresh server status, version history, and audit evidence before retrying/)).toBeInTheDocument();
    expect(apiMock.signTransit).toHaveBeenCalledTimes(1);

    const postureCalls = apiMock.transitPosture.mock.calls.length;
    const versionCalls = apiMock.transitKeyVersions.mock.calls.length;
    const auditCalls = apiMock.auditEvents.mock.calls.length;
    await user.click(screen.getByRole("button", { name: "Refresh recovery proof" }));
    await waitFor(() => {
      expect(apiMock.transitPosture.mock.calls.length).toBeGreaterThan(postureCalls);
      expect(apiMock.transitKeyVersions.mock.calls.length).toBeGreaterThan(versionCalls);
      expect(apiMock.auditEvents.mock.calls.length).toBeGreaterThan(auditCalls);
    });
    expect(apiMock.signTransit).toHaveBeenCalledTimes(1);
  });

  it("shows the latest matching Transit audit receipts instead of the oldest page", async () => {
    apiMock.transitKeys.mockResolvedValue({ items: [{ name: "payments-integrity", kind: "hmac", version: 1 }] });
    apiMock.auditEvents
      .mockResolvedValueOnce([{ sequence: 42, tenant_id: "tenant-a", time: "2026-09-03T12:00:00Z", type: "transit.key.created" }])
      .mockResolvedValue([{ sequence: 43, tenant_id: "tenant-a", time: "2026-09-03T12:01:00Z", type: "transit.hmac" }]);
    const user = userEvent.setup();
    renderSecrets("/secrets/engines");

    await user.click(await screen.findByRole("button", { name: "Open encryption and signing" }));
    expect(await screen.findByText("transit.key.created")).toBeInTheDocument();
    expect(apiMock.auditEvents).toHaveBeenCalledWith(expect.objectContaining({ limit: 8, window: "latest" }));
    await user.type(screen.getByLabelText("Message"), "local audit probe");
    await user.click(screen.getByRole("button", { name: "Compute HMAC" }));
    expect(await screen.findByText("transit.hmac")).toBeInTheDocument();
    expect(apiMock.auditEvents).toHaveBeenCalledTimes(2);
  });

  it("issues PKI secrets, tests machine login, and creates/redeems one-time shares once", async () => {
    const storageSpy = vi.spyOn(Storage.prototype, "setItem");
    apiMock.previewPKISecret.mockResolvedValueOnce({
      capability: "F67",
      operation: "issue_certificate",
      ready: true,
      effect_free: true,
      custody_mode: "requester_csr",
      common_name: "svc.internal",
      dns_names: ["svc.internal", "api.svc.internal"],
      requested_ttl_seconds: 600,
      effective_ttl_seconds: 600,
      profile: "secrets-api",
      ca_certificate_sha256: "sha256:ca",
      csr_sha256: "sha256:csr",
      subject_key_algorithm: "ECDSA",
      subject_key_bits: 256,
      required_permission: "secrets:write",
      request_fingerprint: "sha256:reviewed-csr",
      vault_path: "/v1/pki/sign/default",
      prerequisites: [{ id: "issuing_ca", ready: true, detail: "Issuing CA connected." }],
      blockers: [],
      preview_writes: [],
      preview_external_effects: [],
      execute_writes: ["record the issued serial"],
      execute_external_effects: ["ask the signer to sign one certificate"],
      recovery_steps: ["revoke the exact issued serial"],
      verification_steps: ["verify the returned certificate"],
      cli_argv: ["trstctl-cli", "secrets", "pki", "-f", "pki-request.json"],
      secret_data_handling: "The private key stays with the requester.",
    });
    apiMock.issuePKISecret.mockResolvedValueOnce({
      serial: "pki-csr-01",
      common_name: "svc.internal",
      certificate: "-----BEGIN CERTIFICATE-----\nCSR-CERT\n-----END CERTIFICATE-----",
    });
    apiMock.redeemShare
      .mockResolvedValueOnce({ value: "redeemed-secret" })
      .mockRejectedValueOnce(new ApiError(410, JSON.stringify({ detail: "share already redeemed" })));
    const user = userEvent.setup();
    renderSecrets("/secrets/engines");

    await user.click(await screen.findByRole("button", { name: "Open certificate request" }));
    const pkiForm = within(await screen.findByRole("form", { name: "Issue PKI secret" }));
    expect(pkiForm.getByLabelText("Key custody")).toHaveValue("csr");
    await user.type(
      pkiForm.getByLabelText("Certificate signing request (PKCS#10)"),
      "-----BEGIN CERTIFICATE REQUEST-----\nCSR\n-----END CERTIFICATE REQUEST-----",
    );
    await user.clear(pkiForm.getByLabelText("TTL seconds"));
    await user.type(pkiForm.getByLabelText("TTL seconds"), "600");
    await user.click(pkiForm.getByRole("button", { name: /review without issuing/i }));

    await waitFor(() =>
      expect(apiMock.previewPKISecret).toHaveBeenCalledWith({
        csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\nCSR\n-----END CERTIFICATE REQUEST-----",
        ttl_seconds: 600,
      }),
    );
    expect(await pkiForm.findByText("Ready to issue")).toBeInTheDocument();
    expect(pkiForm.getByText("Issuing CA connected.")).toBeInTheDocument();
    expect(pkiForm.getByText("svc.internal, api.svc.internal")).toBeInTheDocument();
    expect(apiMock.issuePKISecret).not.toHaveBeenCalled();
    await user.click(pkiForm.getByRole("button", { name: /issue reviewed certificate/i }));

    await waitFor(() =>
      expect(apiMock.issuePKISecret).toHaveBeenCalledWith({
        csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\nCSR\n-----END CERTIFICATE REQUEST-----",
        ttl_seconds: 600,
        preview_fingerprint: "sha256:reviewed-csr",
      }),
    );
    expect(await screen.findByText(/PKI bundle pki-csr-01/i)).toBeInTheDocument();
    expect(screen.getByText(/Its private key remains where you generated the CSR/i)).toBeInTheDocument();
    expect(screen.queryByText(/BEGIN PRIVATE KEY/)).not.toBeInTheDocument();

    cleanup();
    renderSecrets("/secrets/engines");
    await user.click(await screen.findByRole("button", { name: "Open certificate request" }));
    const legacyForm = within(await screen.findByRole("form", { name: "Issue PKI secret" }));
    apiMock.previewPKISecret.mockResolvedValueOnce({
      capability: "F67",
      operation: "issue_certificate",
      ready: true,
      effect_free: true,
      custody_mode: "deprecated_server_keygen",
      common_name: "legacy.internal",
      dns_names: [],
      requested_ttl_seconds: 900,
      effective_ttl_seconds: 900,
      profile: "secrets-api",
      ca_certificate_sha256: "sha256:ca",
      subject_key_algorithm: "ECDSA",
      subject_key_bits: 256,
      required_permission: "secrets:write",
      request_fingerprint: "sha256:reviewed-legacy",
      vault_path: "/v1/pki/issue/default",
      prerequisites: [{ id: "durable_deprecation_evidence", ready: true, detail: "Audit evidence is available." }],
      blockers: [],
      preview_writes: [],
      preview_external_effects: [],
      execute_writes: ["record durable deprecation evidence"],
      execute_external_effects: ["ask the signer to sign one certificate"],
      recovery_steps: ["revoke the exact issued serial"],
      verification_steps: ["verify the returned certificate"],
      cli_argv: ["trstctl-cli", "secrets", "pki", "-f", "pki-request.json"],
      secret_data_handling: "The control plane returns the private key once.",
    });
    await user.selectOptions(legacyForm.getByLabelText("Key custody"), "legacy");
    await user.type(legacyForm.getByLabelText("Common name"), "legacy.internal");
    expect(legacyForm.getByRole("link", { name: /Review every legacy use in Audit/i })).toHaveAttribute("href", "/audit?type=issuance.server_side_keygen");
    await user.click(legacyForm.getByRole("button", { name: /review without issuing/i }));
    expect(await legacyForm.findByText("Audit evidence is available.")).toBeInTheDocument();
    await user.click(legacyForm.getByRole("button", { name: /issue reviewed certificate/i }));
    await waitFor(() =>
      expect(apiMock.issuePKISecret).toHaveBeenCalledWith({
        common_name: "legacy.internal",
        ttl_seconds: 900,
        preview_fingerprint: "sha256:reviewed-legacy",
      }),
    );
    expect(await screen.findByText(/PKI bundle pki-01/i)).toBeInTheDocument();
    expect(screen.getByText(/BEGIN PRIVATE KEY/)).toBeInTheDocument();

    cleanup();
    renderSecrets("/secrets/access");
    const loginForm = within(await screen.findByRole("form", { name: "Machine login test" }));
    await user.click(loginForm.getByRole("button", { name: "Review login test" }));
    await loginForm.findByText("sha256:reviewed-machine-login");
    await user.type(loginForm.getByLabelText("Credential"), "tenant-bound-machine-token");
    await user.click(loginForm.getByRole("button", { name: "Test reviewed login" }));

    await waitFor(() =>
      expect(apiMock.machineLogin).toHaveBeenCalledWith({
        method: "token",
        credential: "tenant-bound-machine-token",
        preview_fingerprint: "sha256:reviewed-machine-login",
      }),
    );
    expect(screen.getByText("sess-1")).toBeInTheDocument();
    expect(screen.getByText("svc-api")).toBeInTheDocument();
    expect(loginForm.queryByLabelText("Credential")).not.toBeInTheDocument();
    expect(screen.queryByText("tenant-bound-machine-token")).not.toBeInTheDocument();

    cleanup();
    renderSecrets("/secrets/sharing");
    await user.click(await screen.findByRole("button", { name: "Open one-time sharing" }));
    const shareForm = within(await screen.findByRole("form", { name: "Create one-time share" }));
    await user.type(shareForm.getByLabelText("Value to share"), "share-this-once");
    await user.click(shareForm.getByRole("button", { name: /review without creating/i }));
    await waitFor(() => expect(apiMock.previewShare).toHaveBeenCalledWith({ ttl_seconds: 300 }));
    await user.click(shareForm.getByRole("button", { name: /create reviewed share/i }));
    await waitFor(() =>
      expect(apiMock.createShare).toHaveBeenCalledWith(
        { value: "share-this-once", ttl_seconds: 300, preview_fingerprint: "sha256:reviewed-share" },
        expect.any(String),
      ),
    );
    expect(await screen.findByText(/\/secrets\/sharing#share=SHARE-TOKEN-1$/)).toBeInTheDocument();
    expect(screen.queryByText("share-this-once")).not.toBeInTheDocument();

    const redeemForm = within(screen.getByRole("form", { name: "Redeem one-time share" }));
    await user.type(redeemForm.getByLabelText("Share token"), "SHARE-TOKEN-1");
    await user.click(redeemForm.getByRole("button", { name: /redeem share/i }));
    await waitFor(() => expect(apiMock.redeemShare).toHaveBeenCalledWith({ token: "SHARE-TOKEN-1" }, expect.any(String)));
    expect(await screen.findByText("redeemed-secret")).toBeInTheDocument();

    await user.click(redeemForm.getByRole("button", { name: /redeem share/i }));
    expect(await screen.findByText("share already redeemed")).toBeInTheDocument();

    expect(storageSpy).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("separates an installed recorder from mandatory approval in the share preview", async () => {
    const user = userEvent.setup();
    const plan = await apiMock.previewShare();
    apiMock.previewShare.mockClear().mockResolvedValue({ ...plan, secret_change_approval_required: false });
    renderSecrets("/secrets/sharing");
    await user.click(await screen.findByRole("button", { name: "Open one-time sharing" }));
    const form = within(await screen.findByRole("form", { name: "Create one-time share" }));
    await user.type(form.getByLabelText("Value to share"), "disposable");
    await user.click(form.getByRole("button", { name: "Review without creating" }));
    expect(await form.findByText("Stored secret changes can take effect without approval.")).toBeInTheDocument();
    expect(form.queryByText("Sensitive secret changes use the configured dual-control approval queue.")).not.toBeInTheDocument();
    expect(apiMock.createShare).not.toHaveBeenCalled();
  });

  it("reviews sharing without sending the value and reuses one recovery key after an ambiguous create", async () => {
    const user = userEvent.setup();
    apiMock.createShare
      .mockRejectedValueOnce(new TypeError("network connection interrupted"))
      .mockResolvedValueOnce({ token: "SHARE-TOKEN-RECOVERED", expires_at: "2026-06-19T13:30:00Z" });
    renderSecrets("/secrets/sharing");
    await user.click(await screen.findByRole("button", { name: "Open one-time sharing" }));
    const form = within(await screen.findByRole("form", { name: "Create one-time share" }));
    await user.type(form.getByLabelText("Value to share"), "recover-this-without-leaking");

    await user.click(form.getByRole("button", { name: "Review without creating" }));
    await waitFor(() => expect(apiMock.previewShare).toHaveBeenCalledWith({ ttl_seconds: 300 }));
    expect(apiMock.createShare).not.toHaveBeenCalled();
    expect(await form.findByText("Nothing has been stored or sent yet.")).toBeInTheDocument();
    expect(form.getByText("Sensitive secret changes use the configured dual-control approval queue.")).toBeInTheDocument();

    await user.click(form.getByRole("button", { name: "Create reviewed share" }));
    expect(await form.findByText(/The server may have created the share/)).toBeInTheDocument();
    expect(apiMock.createShare).toHaveBeenCalledTimes(1);
    const firstRecoveryKey = apiMock.createShare.mock.calls[0]?.[1];
    expect(firstRecoveryKey).toEqual(expect.any(String));

    await user.click(form.getByRole("button", { name: "Retry same reviewed share" }));
    await waitFor(() => expect(apiMock.createShare).toHaveBeenCalledTimes(2));
    expect(apiMock.createShare.mock.calls[1]?.[1]).toBe(firstRecoveryKey);
    expect(apiMock.createShare.mock.calls[1]?.[0]).toEqual({
      value: "recover-this-without-leaking",
      ttl_seconds: 300,
      preview_fingerprint: "sha256:reviewed-share",
    });
    expect(await screen.findByText(/\/secrets\/sharing#share=SHARE-TOKEN-RECOVERED$/)).toBeInTheDocument();
    expect(screen.queryByText("recover-this-without-leaking")).not.toBeInTheDocument();
    expect(screen.getByText("Secret-change approvals")).toBeInTheDocument();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("finds a secret without an owner on a later page of the stored secrets", async () => {
    const owned = {
      name: "app/db/password",
      owner_id: "11111111-1111-4111-8111-111111111111",
      version: 3,
      created_at: "2026-06-18T10:00:00Z",
      updated_at: "2026-06-19T10:00:00Z",
    };
    apiMock.secretPage.mockImplementation(async (options?: { cursor?: string }) =>
      options?.cursor
        ? { items: [{ name: "late/no-owner", version: 1, created_at: "2026-06-18T10:00:00Z", updated_at: "2026-06-19T10:00:00Z" }] }
        : { items: [owned], next_cursor: "page-2" },
    );
    renderSecrets();

    const health = await screen.findByRole("list", { name: "Secrets and access health" });
    expect(await within(health).findByRole("link", { name: /1 secret without an owner/i })).toHaveAttribute("href", "/secrets?owner=missing");
    expect(screen.queryByRole("heading", { name: "No urgent secrets work" })).not.toBeInTheDocument();
  });

  it("shows the fail-closed disabled state when secrets API or KEK is unavailable", async () => {
    apiMock.secretPage.mockRejectedValueOnce(new ApiError(503, JSON.stringify({ detail: "secrets.enable_api disabled or KEK missing" })));
    renderSecrets();

    expect(await screen.findByText("Secrets API unavailable or disabled")).toBeInTheDocument();
    expect(screen.getByText(/secrets.enable_api disabled or KEK missing/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /add secret/i })).toBeDisabled();
    expect(screen.queryByRole("form", { name: /create secret/i })).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Secret urgency is not fully known" })).toBeInTheDocument();
    expect(screen.getByText(/Retry before treating this workspace as healthy/)).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Some secret checks are turned off" })).not.toBeInTheDocument();
    expect(await screen.findByText("Leaked-secret findings")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "No urgent secrets work" })).not.toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Secrets and access health" })).not.toBeInTheDocument();
  });

  it("explains the disabled store and how to verify the host change without attempting a read", async () => {
    renderSecretsWithRuntime(secretsRuntime(false));
    expect(await screen.findByText("Secret store is off")).toBeInTheDocument();
    expect(screen.getByText(/set secrets\.enable_api to true/)).toHaveTextContent(/validate.*restart.*refresh.*empty inventory/i);
    expect(screen.queryByText(/TRSTCTL_SECRETS_ENABLE_API/)).not.toBeInTheDocument();
    expect(screen.queryByText("Secrets API unavailable or disabled")).not.toBeInTheDocument();
    expect(apiMock.secretPage).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: /add secret/i })).toBeDisabled();
  });

  it.each(["denied", "unknown", "not_attached"] as const)("keeps %s listing separate from host setup", async (state) => {
    const view = secretsRuntime(true);
    const actions = view.items[0].actions;
    actions.allowed = [];
    if (state === "denied") actions.denied = ["listSecrets"];
    if (state === "not_attached") actions.unavailable = [{ operation_id: "listSecrets", code: "not_attached", detail: "The list route is absent." }];
    renderSecretsWithRuntime(view);
    const note =
      state === "denied"
        ? /secrets:read/
        : state === "not_attached"
          ? /Secret inventory is missing from this server/
          : /Could not confirm access to the secret store/;
    expect(await screen.findByText(note)).toBeInTheDocument();
    expect(screen.queryByText(/TRSTCTL_SECRETS_ENABLE_API/)).not.toBeInTheDocument();
    expect(screen.queryByText(/set secrets\.enable_api/)).not.toBeInTheDocument();
    expect(apiMock.secretPage).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: /add secret/i })).toBeDisabled();
    expect(screen.queryByText("Some secret checks are turned off")).not.toBeInTheDocument();
  });

  it.each([401, 403, 503])("handles a list request returning %s without recommending server enablement", async (status) => {
    apiMock.secretPage.mockRejectedValueOnce(new ApiError(status, JSON.stringify({ detail: "request failed" })));
    renderSecretsWithRuntime(secretsRuntime(true));
    expect(
      await screen.findByText(
        status === 401 ? /Sign in again to view the secret inventory/ : status === 403 ? /secrets:read/ : /Check service health and refresh/,
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText(/TRSTCTL_SECRETS_ENABLE_API/)).not.toBeInTheDocument();
    expect(screen.queryByText(/set secrets\.enable_api/)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /add secret/i })).toBeDisabled();
    expect(apiMock.secretPage).toHaveBeenCalledTimes(1);
  });

  it("does not restore an obsolete inventory after its access check changes", async () => {
    let release!: (page: unknown) => void;
    apiMock.secretPage.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          release = resolve;
        }),
    );
    const tree = (view: CapabilityView) => (
      <CapabilityFixtureProvider view={view}>
        <MemoryRouter initialEntries={["/secrets"]}>
          <AppQueryProvider>
            <Secrets />
          </AppQueryProvider>
        </MemoryRouter>
      </CapabilityFixtureProvider>
    );
    const page = render(tree(secretsRuntime(true)));
    await waitFor(() => expect(apiMock.secretPage).toHaveBeenCalledTimes(1));
    const blocked = secretsRuntime(true);
    blocked.items[0].actions.allowed = [];
    blocked.items[0].actions.denied = ["listSecrets"];
    page.rerender(tree(blocked));
    await act(async () => {
      release({ items: [{ name: "stale-store-name", version: 1 }] });
    });
    expect(await screen.findByText(/secrets:read/)).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("stale-store-name");
    expect(screen.getByRole("button", { name: /add secret/i })).toBeDisabled();
  });

  it("avoids the seven refused background reads and import control for a restricted viewer", async () => {
    const view = secretsRuntime(true);
    view.items[0].actions.allowed = [];
    view.items[0].actions.denied = ["listSecrets"];
    view.operations = [...independentReads, "importSecrets", "createSecret", "previewSecretCreate"].map((operation_id) => ({ operation_id, state: "denied" }));
    view.operations.push({ operation_id: "listOwners", state: "allowed" });
    renderSecretsWithRuntime(view);
    expect(await screen.findByText(/This account cannot list secrets/)).toBeInTheDocument();
    await waitFor(() => expect(apiMock.owners).toHaveBeenCalled());
    expect(apiMock.secretPage).not.toHaveBeenCalled();
    for (const client of postureClients) expect(apiMock[client]).not.toHaveBeenCalled();
    expect(document.querySelector('input[type="file"]')).toBeNull();
    expect(screen.getByRole("button", { name: "Add secret" })).toBeDisabled();
  });

  it("separates scoped, unavailable, denied and missing operations on the same page", async () => {
    const view = secretsRuntime(true);
    view.operations = [
      { operation_id: "getSecretRepositoryScanning", state: "scoped" },
      { operation_id: "listSecretSyncTargets", state: "allowed" },
      { operation_id: "getUnvaultedSecretPosture", state: "unavailable", code: "dependency_not_configured", detail: "Unavailable in this lab." },
      { operation_id: "getSecretWorkloadInjection", state: "denied" },
      { operation_id: "importSecrets", state: "denied" },
      { operation_id: "createSecret", state: "denied" },
    ];
    renderSecretsWithRuntime(view);
    expect(await screen.findByText("app/db/password")).toBeInTheDocument();
    expect(apiMock.secretRepositoryScanning).toHaveBeenCalledTimes(1);
    expect(apiMock.secretSyncTargets).toHaveBeenCalledTimes(1);
    for (const client of postureClients.filter((name) => !["secretRepositoryScanning", "secretSyncTargets"].includes(name)))
      expect(apiMock[client]).not.toHaveBeenCalled();
    expect(document.querySelector('input[type="file"]')).toBeNull();
    expect(screen.getByRole("button", { name: "Add secret" })).toBeDisabled();
    expect(screen.queryByText("No urgent secrets work")).not.toBeInTheDocument();
  });

  it("keeps import out of the developer workspace when access to files is denied", async () => {
    const view = secretsRuntime(true);
    view.operations.push({ operation_id: "importSecrets", state: "denied" });
    renderSecretsWithRuntime(view, "/secrets/developer");
    await screen.findByRole("heading", { name: "Use secrets in apps", level: 1 });
    expect(screen.getByRole("button", { name: "Plan access" })).toBeDisabled();
    expect(document.querySelector('input[type="file"]')).toBeNull();
    expect(apiMock.importSecrets).not.toHaveBeenCalled();
  });

  it("drops stale owner and leak evidence when a live capability change removes access", async () => {
    const tree = (view: CapabilityView) => (
      <CapabilityFixtureProvider view={view}>
        <MemoryRouter initialEntries={["/secrets"]}>
          <AppQueryProvider>
            <Secrets />
          </AppQueryProvider>
        </MemoryRouter>
      </CapabilityFixtureProvider>
    );
    const view = secretsRuntime(true);
    view.operations.push({ operation_id: "importSecrets", state: "scoped" });
    const posture = unvaultedSecretPostureFixture();
    posture.summary.leaked_secret_findings = 2;
    apiMock.unvaultedSecrets.mockResolvedValue(posture);
    const page = render(tree(view));
    expect(await screen.findByLabelText("Choose JSON import file")).toBeInTheDocument();
    expect(await screen.findByText("Payments platform")).toBeInTheDocument();
    expect(await screen.findByText("Leaked-secret findings")).toBeInTheDocument();
    const changed = secretsRuntime(true);
    changed.operations = view.operations.map((op) =>
      ["getUnvaultedSecretPosture", "listOwners", "importSecrets"].includes(op.operation_id) ? { ...op, state: "denied" } : op,
    );
    page.rerender(tree(changed));
    expect(screen.queryByText("Payments platform")).not.toBeInTheDocument();
    expect(screen.queryByText("Leaked-secret findings")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Choose JSON import file")).not.toBeInTheDocument();
    expect(screen.getByText("Unknown owner")).toBeInTheDocument();
    expect(screen.queryByText(/No accountable owner is recorded/)).not.toBeInTheDocument();
    expect(screen.queryByText("No urgent secrets work")).not.toBeInTheDocument();
    expect(apiMock.owners).toHaveBeenCalledTimes(1);
    expect(apiMock.unvaultedSecrets).toHaveBeenCalledTimes(1);
  });

  it("withdraws previous scan results and an unsent secret when refreshing permissions fails", async () => {
    const user = userEvent.setup();
    const view = secretsRuntime(true);
    for (const operation_id of ["createSecret", "previewSecretCreate", "importSecrets"]) {
      view.operations.push({ operation_id, state: "allowed" });
    }
    const tree = (error: boolean) => (
      <CapabilityFixtureProvider view={view} error={error}>
        <MemoryRouter initialEntries={["/secrets"]}>
          <AppQueryProvider>
            <Secrets />
          </AppQueryProvider>
        </MemoryRouter>
      </CapabilityFixtureProvider>
    );
    const page = render(tree(false));
    expect(await screen.findByText("Leaked-secret findings")).toBeInTheDocument();
    expect(await screen.findByLabelText("Choose JSON import file")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Add secret" }));
    await user.type(screen.getByLabelText("Secret value"), "sample-draft");
    page.rerender(tree(true));
    expect(screen.queryByText("Leaked-secret findings")).not.toBeInTheDocument();
    expect(screen.queryByText("Payments platform")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Choose JSON import file")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Secret value")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add secret" })).toBeDisabled();
    expect(screen.queryByText("No urgent secrets work")).not.toBeInTheDocument();
    const fresh = unvaultedSecretPostureFixture();
    fresh.summary.leaked_secret_findings = 3;
    apiMock.unvaultedSecrets.mockResolvedValueOnce(fresh);
    page.rerender(tree(false));
    expect(screen.queryByText("1 findings need triage and revocation proof.")).not.toBeInTheDocument();
    expect(await screen.findByText("3 findings need triage and revocation proof.")).toBeInTheDocument();
    expect(await screen.findByText("Leaked-secret findings")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Add secret" }));
    expect(screen.getByLabelText("Secret value")).toHaveValue("");
    expect(apiMock.createSecret).not.toHaveBeenCalled();
    expect(apiMock.unvaultedSecrets).toHaveBeenCalledTimes(2);
  });

  it("does not describe unavailable checks as live when the native store is off", async () => {
    const view = secretsRuntime(false);
    view.operations = [{ operation_id: "listOwners", state: "allowed" }];
    renderSecretsWithRuntime(view);
    await screen.findByText("Secret store is off");
    expect(screen.queryByText(/The leak and integration checks shown here are still live/)).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Secret urgency is not fully known" })).toBeInTheDocument();
    for (const client of postureClients) expect(apiMock[client]).not.toHaveBeenCalled();
  });

  it("preflights unavailable optional Secrets APIs while preserving independent posture reads", async () => {
    const unvaulted = unvaultedSecretPostureFixture();
    unvaulted.summary.leaked_secret_findings = 0;
    apiMock.unvaultedSecrets.mockResolvedValueOnce(unvaulted);
    renderSecretsWithRuntime(secretsRuntime(false));

    expect((await screen.findAllByText(/native secret store is turned off/i)).length).toBeGreaterThan(0);
    await waitFor(() => {
      expect(apiMock.secretRepositoryScanning).toHaveBeenCalledTimes(1);
      expect(apiMock.thirdPartySecretScanning).toHaveBeenCalledTimes(1);
      expect(apiMock.secretSyncTargets).toHaveBeenCalledTimes(1);
      expect(apiMock.cloudSecretManagers).toHaveBeenCalledTimes(1);
      expect(apiMock.kubernetesSecretOperator).toHaveBeenCalledTimes(1);
      expect(apiMock.secretWorkloadInjection).toHaveBeenCalledTimes(1);
      expect(apiMock.unvaultedSecrets).toHaveBeenCalledTimes(1);
    });
    expect(apiMock.secretPage).not.toHaveBeenCalled();
    expect(apiMock.secretRotationSchedules).not.toHaveBeenCalled();
    expect(apiMock.machineAuthMethods).not.toHaveBeenCalled();
    expect(apiMock.machineSessions).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: /add secret/i })).toBeDisabled();
    expect(screen.getByRole("heading", { name: "Some secret checks are turned off" })).toBeInTheDocument();
    expect(screen.getByText(/The leak and integration checks shown here are still live/)).toBeInTheDocument();
    expect(screen.queryByText(/Retry before treating this workspace as healthy/)).not.toBeInTheDocument();
    expect(document.body.textContent).not.toContain("secrets.. Secret");
  });

  it("restores each optional Secrets read when the runtime capability view allows it", async () => {
    renderSecretsWithRuntime(secretsRuntime(true));

    await waitFor(() => {
      expect(apiMock.secretPage).toHaveBeenCalledTimes(1);
      expect(apiMock.secretRotationSchedules).toHaveBeenCalledTimes(1);
      expect(apiMock.machineAuthMethods).toHaveBeenCalledTimes(1);
      expect(apiMock.machineSessions).toHaveBeenCalledTimes(1);
    });
    expect(await screen.findByText("app/db/password")).toBeInTheDocument();
    expect(screen.queryByText(nativeStoreUnavailableDetail)).not.toBeInTheDocument();
  });

  it("keeps independently served ephemeral API keys usable when the native secret store is unavailable", async () => {
    const user = userEvent.setup();
    apiMock.secretPage.mockRejectedValueOnce(new ApiError(503, JSON.stringify({ detail: "secrets.enable_api disabled or KEK missing" })));
    renderSecrets("/secrets/sharing");

    expect(await screen.findByText("Secrets API unavailable or disabled")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Open temporary access" }));
    expect(await screen.findByText(/Temporary API keys use the access service/)).toBeInTheDocument();

    const form = within(screen.getByRole("form", { name: "Review ephemeral API key" }));
    const submit = form.getByRole("button", { name: "Review temporary key" });
    expect(submit).toBeEnabled();
    expect(form.getByLabelText("Your signed-in subject")).toHaveValue("wl-1111");
    await user.click(submit);

    await waitFor(() =>
      expect(apiMock.previewEphemeralAPIKey).toHaveBeenCalledWith({
        subject: "wl-1111",
        scopes: ["access:read"],
        ttl_seconds: 900,
      }),
    );
    await user.click(await screen.findByRole("button", { name: "Issue reviewed key" }));
    await waitFor(() => expect(apiMock.issueEphemeralAPIKey).toHaveBeenCalled());
    expect(await screen.findByText("epk_live_reveal_once_123")).toBeInTheDocument();
  });

  it("keeps independently served Transit encryption usable when the native secret store is unavailable", async () => {
    const user = userEvent.setup();
    apiMock.secretPage.mockRejectedValueOnce(new ApiError(503, JSON.stringify({ detail: "secrets.enable_api disabled or KEK missing" })));
    renderSecrets("/secrets/engines");

    expect(await screen.findByText("Secrets API unavailable or disabled")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Open encryption and signing" }));
    expect(await screen.findByText(/Transit uses the encryption service/)).toBeInTheDocument();

    const keyForm = within(screen.getByRole("form", { name: "Create a Transit key" }));
    await user.type(keyForm.getByLabelText("Key name"), "payments-pii");
    await user.click(keyForm.getByRole("button", { name: "Create key" }));
    await waitFor(() => expect(apiMock.createTransitKey).toHaveBeenCalledWith({ name: "payments-pii", kind: "aead" }));

    const form = within(screen.getByRole("form", { name: "Transit encrypt and decrypt" }));
    await user.type(form.getByLabelText("Plaintext"), "hello transit");
    const encrypt = form.getByRole("button", { name: /encrypt/i });
    expect(encrypt).toBeEnabled();
    await user.click(encrypt);

    await waitFor(() =>
      expect(apiMock.encryptTransit).toHaveBeenCalledWith({
        key: "payments-pii",
        plaintext: "aGVsbG8gdHJhbnNpdA==",
      }),
    );
    expect((await screen.findAllByText("trst:v1:ciphertext")).length).toBeGreaterThan(0);
  });

  it("renders the shared grid empty state for an enabled store with no metadata", async () => {
    apiMock.secretPage.mockResolvedValueOnce({ items: [] });
    renderSecrets();

    expect(await screen.findByText("No secrets stored yet")).toBeInTheDocument();
    expect(screen.getByText(/Only the name and version return/)).toBeInTheDocument();
  });
});

// ------------------------------------------------------------------ C-S1 ----
// DA-02 interim: Job 2 — create, grant, verify — completes in-console with
// zero backend changes. The grant console mints scoped credentials over the
// existing idempotent /access and /ephemeral endpoints, lists and revokes
// them, and the old "isn't in the console yet" dead-end shrinks to the
// method/session half that genuinely waits for C-S2..C-S4.

describe("secrets access grant console (C-S1 / DA-02 interim)", () => {
  beforeEach(() => primeSecretsMocks());

  async function openAccessTab() {
    const user = userEvent.setup();
    renderSecrets("/secrets/access");
    await screen.findByRole("heading", { name: "Create a scoped access key" });
    return user;
  }

  it("mints a scoped standing token for the signed-in subject and reveals it once", async () => {
    const user = await openAccessTab();
    const grant = within(await screen.findByRole("form", { name: "Create a scoped access key" }));

    const subject = grant.getByLabelText("Your signed-in subject");
    expect(subject).toHaveValue("wl-1111");
    expect(subject).toHaveAttribute("readonly");
    await user.click(grant.getByLabelText(/Time-bound/));
    // Scopes default to secrets:read — the least-privilege Job 2 grant.
    expect(grant.getByLabelText(/Scopes/)).toHaveValue("secrets:read");
    await user.click(grant.getByRole("button", { name: "Grant access" }));

    await waitFor(() => expect(apiMock.createAPIToken).toHaveBeenCalledWith({ subject: "wl-1111", scopes: ["secrets:read"] }));
    expect(await screen.findByText("trst_REVEAL_ONCE_abc")).toBeInTheDocument();
    expect(screen.getByText(/never shown again/i)).toBeInTheDocument();
    // Ledger refreshes after the mint.
    expect(apiMock.apiTokens.mock.calls.length).toBeGreaterThan(1);
  });

  it("verifies the minted bearer token with a real scoped secret read and never renders the value", async () => {
    const storageSpy = vi.spyOn(Storage.prototype, "setItem");
    const user = await openAccessTab();
    const grant = within(await screen.findByRole("form", { name: "Create a scoped access key" }));

    await user.click(grant.getByLabelText(/Time-bound/));
    await user.click(grant.getByRole("button", { name: "Grant access" }));
    await user.type(await screen.findByLabelText("Secret to verify"), "app/db/password");
    await user.click(await screen.findByRole("button", { name: "Verify scoped read" }));

    await waitFor(() => expect(apiMock.getSecretWithToken).toHaveBeenCalledWith("app/db/password", "trst_REVEAL_ONCE_abc"));
    expect(await screen.findByText(/Scoped read passed for app\/db\/password; version 3/)).toBeInTheDocument();
    expect(screen.queryByText("WORKLOAD-SECRET")).not.toBeInTheDocument();
    expect(storageSpy).not.toHaveBeenCalled();
  });

  it("requires an explicit secret choice instead of verifying the first metadata row", async () => {
    apiMock.getSecretWithToken.mockResolvedValue({ name: "qa/application/password", value: "QA-SECRET", version: 1 });
    const user = await openAccessTab();
    const grant = within(await screen.findByRole("form", { name: "Create a scoped access key" }));
    await user.click(grant.getByLabelText(/Time-bound/));
    await user.click(grant.getByRole("button", { name: "Grant access" }));

    const verify = await screen.findByRole("button", { name: "Verify scoped read" });
    expect(verify).toBeDisabled();
    expect(apiMock.getSecretWithToken).not.toHaveBeenCalled();
    const name = screen.getByLabelText("Secret to verify");
    expect(name).toHaveValue("");
    await user.type(name, "qa/application/password");
    await user.click(verify);

    await waitFor(() => expect(apiMock.getSecretWithToken).toHaveBeenCalledWith("qa/application/password", "trst_REVEAL_ONCE_abc"));
    expect(await screen.findByText(/Scoped read passed for qa\/application\/password; version 1/)).toBeInTheDocument();
    expect(screen.queryByText("QA-SECRET")).not.toBeInTheDocument();
    await user.clear(name);
    expect(screen.queryByText(/Scoped read passed/)).not.toBeInTheDocument();
    expect(verify).toBeDisabled();
  });

  it("pins the subject to the authenticated identity", async () => {
    await openAccessTab();
    const subject = await screen.findByLabelText("Your signed-in subject");
    expect(subject).toHaveValue("wl-1111");
    expect(subject).toHaveAttribute("readonly");
    expect(subject).not.toHaveAttribute("list");
  });

  it("clears the revealed credential and its read evidence when that token is revoked", async () => {
    apiMock.apiTokens.mockResolvedValue({ items: [{ id: "tok-3", subject: "wl-1111", scopes: ["secrets:read"], created_at: "2026-07-14T00:00:00Z" }] });
    const user = await openAccessTab();
    const grant = within(await screen.findByRole("form", { name: "Create a scoped access key" }));
    await user.click(grant.getByLabelText(/Time-bound/));
    await user.click(grant.getByRole("button", { name: "Grant access" }));
    await user.type(await screen.findByLabelText("Secret to verify"), "app/db/password");
    await user.click(screen.getByRole("button", { name: "Verify scoped read" }));
    expect(await screen.findByText(/Scoped read passed/)).toBeInTheDocument();
    await user.click(within(screen.getByRole("table", { name: "Granted access tokens" })).getByRole("button", { name: "Revoke" }));
    expect(apiMock.revokeAPIToken).not.toHaveBeenCalled();
    const review = within(screen.getByRole("alertdialog", { name: "Revoke this access key?" }));
    expect(review.getByText("tok-3")).toBeInTheDocument();
    expect(review.queryByText("trst_REVEAL_ONCE_abc")).not.toBeInTheDocument();
    await user.click(review.getByRole("button", { name: "Confirm revocation" }));
    await waitFor(() => expect(apiMock.revokeAPIToken).toHaveBeenCalledWith("tok-3"));
    expect(screen.queryByText("trst_REVEAL_ONCE_abc")).not.toBeInTheDocument();
    expect(screen.queryByText(/Scoped read passed/)).not.toBeInTheDocument();
  });

  it("mints a TTL-bound ephemeral key for the signed-in identity", async () => {
    const user = await openAccessTab();
    const grant = within(await screen.findByRole("form", { name: "Create a scoped access key" }));

    await user.clear(grant.getByLabelText("TTL seconds"));
    await user.type(grant.getByLabelText("TTL seconds"), "900");
    await user.click(grant.getByRole("button", { name: "Grant access" }));

    await waitFor(() => expect(apiMock.issueEphemeralAPIKey).toHaveBeenCalledWith({ subject: "wl-1111", scopes: ["secrets:read"], ttl_seconds: 900 }));
    expect(await screen.findByText("epk_live_reveal_once_123")).toBeInTheDocument();
    expect(apiMock.createAPIToken).not.toHaveBeenCalled();
  });

  it("does not let the operator rename the subject of either key type", async () => {
    const user = await openAccessTab();
    const grant = within(await screen.findByRole("form", { name: "Create a scoped access key" }));
    const subject = grant.getByLabelText("Your signed-in subject");
    await user.type(subject, "other-person");
    expect(subject).toHaveValue("wl-1111");
    await user.click(grant.getByLabelText(/Time-bound/));
    await user.click(grant.getByRole("button", { name: "Grant access" }));
    await waitFor(() => expect(apiMock.createAPIToken).toHaveBeenCalledWith({ subject: "wl-1111", scopes: ["secrets:read"] }));
  });

  it("does not advertise a stale key as active when the accepted revocation is missing from the reread", async () => {
    const user = await openAccessTab();
    const entry = await screen.findByText("tok-1");
    const row = within(entry.closest("tr") as HTMLTableRowElement);
    await user.click(row.getByRole("button", { name: "Revoke" }));
    await user.click(screen.getByRole("button", { name: "Confirm revocation" }));
    expect(await screen.findByText(/Revocation of key tok-1 was accepted/)).toBeInTheDocument();
    expect(row.getByText("Awaiting confirmation")).toBeInTheDocument();
    expect(row.queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
    expect(row.queryByText(/^active$/i)).not.toBeInTheDocument();
    expect(apiMock.revokeAPIToken).toHaveBeenCalledExactlyOnceWith("tok-1");
  });

  it("distinguishes expired access from keys that can be revoked", async () => {
    apiMock.apiTokens.mockResolvedValue({
      items: [{ id: "expired-key", subject: "wl-1111", scopes: ["secrets:read"], created_at: "2001-01-01T10:00:00Z", expires_at: "2001-01-01T11:00:00Z" }],
    });
    await openAccessTab();
    const row = within((await screen.findByText("expired-key")).closest("tr") as HTMLTableRowElement);
    expect(row.getByText("Expired")).toBeInTheDocument();
    expect(row.queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
  });

  it("lists granted tokens and revokes one", async () => {
    const user = await openAccessTab();
    // Ledger renders both rows, revoked one labeled as such.
    expect(await screen.findByText("wl-1111")).toBeInTheDocument();
    expect(screen.getByText("old-bot")).toBeInTheDocument();

    const row = screen.getByText("wl-1111").closest("tr") as HTMLTableRowElement;
    expect(within(row).getByText("tok-1")).toBeInTheDocument();
    const region = screen.getByRole("group", { name: "Granted access tokens" });
    expect(region).toHaveClass("overflow-x-auto");
    expect(region).toHaveAttribute("tabindex", "0");
    expect(within(region).getByRole("table", { name: "Granted access tokens" })).toContainElement(row);
    within(row).getByRole("button", { name: "Revoke" }).focus();
    await user.tab({ shift: true });
    expect(region).toHaveFocus();
    await user.tab();
    expect(within(row).getByRole("button", { name: "Revoke" })).toHaveFocus();
    expect(within(screen.getByText("tok-2").closest("tr") as HTMLTableRowElement).queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
    await user.click(within(row).getByRole("button", { name: "Revoke" }));
    expect(apiMock.revokeAPIToken).not.toHaveBeenCalled();
    const review = within(screen.getByRole("alertdialog", { name: "Revoke this access key?" }));
    expect(review.getByText("tok-1")).toBeInTheDocument();
    expect(review.queryByText("trst_REVEAL_ONCE_abc")).not.toBeInTheDocument();
    await user.click(review.getByRole("button", { name: "Confirm revocation" }));
    await waitFor(() => expect(apiMock.revokeAPIToken).toHaveBeenCalledWith("tok-1"));
  });

  it("contains zero 'isn't in the console yet' text (C-S4 exit gate)", async () => {
    await openAccessTab();
    await screen.findByRole("heading", { name: "Auth methods" });
    expect(screen.queryByText(/isn't in the console yet/)).not.toBeInTheDocument();
  });

  it("keeps the login verify step working beside the grant flow", async () => {
    const user = await openAccessTab();
    const loginForm = within(screen.getByRole("form", { name: "Machine login test" }));
    await user.click(loginForm.getByRole("button", { name: "Review login test" }));
    await loginForm.findByText("sha256:reviewed-machine-login");
    await user.type(loginForm.getByLabelText("Credential"), "cred-1");
    await user.click(loginForm.getByRole("button", { name: "Test reviewed login" }));
    await waitFor(() =>
      expect(apiMock.machineLogin).toHaveBeenCalledWith({
        method: "token",
        credential: "cred-1",
        preview_fingerprint: "sha256:reviewed-machine-login",
      }),
    );
    expect(await screen.findByText("sess-1")).toBeInTheDocument();
  });
});

// ------------------------------------------------------------------ C-S4 ----
// DA-02 faithful: the auth-method console over the C-S2/C-S3 endpoints. All
// four promised sub-surfaces exist (methods, audience rules, session ledger,
// revoked view) and the placeholder class is dead.

describe("secrets auth-method console (C-S4 / DA-02)", () => {
  beforeEach(() => primeSecretsMocks());

  async function openAccessTab() {
    const user = userEvent.setup();
    renderSecrets("/secrets/access");
    await screen.findByRole("heading", { name: "Create a scoped access key" });
    return user;
  }

  it("renders the configured methods with issuer, audience, source, and overlay state", async () => {
    await openAccessTab();
    expect(await screen.findByText("ci-jwt")).toBeInTheDocument();
    expect(screen.getByText("https://ci.example.test")).toBeInTheDocument();
    expect(screen.getByText("builtin")).toBeInTheDocument();
    // The overlay state renders per method: ci-jwt is disabled in the fixture.
    const jwtRow = screen.getByText("ci-jwt").closest("tr") as HTMLTableRowElement;
    expect(within(jwtRow).getByText("disabled")).toBeInTheDocument();
    const tokenRow = screen.getAllByText("token")[0].closest("tr") as HTMLTableRowElement;
    expect(within(tokenRow).getByText("enabled")).toBeInTheDocument();
    // A238-L8: a method that lets the same token log in again says so; a
    // single-use one carries no such note.
    const kubernetesRow = screen.getByText("https://kubernetes.default.svc.cluster.local").closest("tr") as HTMLTableRowElement;
    expect(within(kubernetesRow).getByText("Token reuse allowed: the same token logs in again until it expires")).toBeInTheDocument();
    expect(within(jwtRow).queryByText(/Token reuse allowed/)).not.toBeInTheDocument();
  });

  // M4-L4: a method whose subject tokens may make several token exchanges
  // says how many; a single-exchange method says nothing.
  it("says how many token exchanges a method's subject token may make (M4-L4)", async () => {
    const base = await apiMock.machineAuthMethods();
    apiMock.machineAuthMethods.mockResolvedValue({
      ...base,
      items: base.items.map((method: { name: string }) =>
        method.name === "kubernetes" ? { ...method, exchange_uses: 3, exchange_audiences: [{ subject: "ci-*", audiences: ["https://a.example"] }] } : method,
      ),
    });
    await openAccessTab();
    const kubernetesRow = (await screen.findByText("https://kubernetes.default.svc.cluster.local")).closest("tr") as HTMLTableRowElement;
    expect(within(kubernetesRow).getByText("Token exchanges: one subject token may make 3 before it expires")).toBeInTheDocument();
    const jwtRow = screen.getByText("ci-jwt").closest("tr") as HTMLTableRowElement;
    expect(within(jwtRow).queryByText(/Token exchanges:/)).not.toBeInTheDocument();
    expect(within(kubernetesRow).getByText("Token exchange: ci-* may ask for https://a.example")).toBeInTheDocument();
    expect(within(jwtRow).getByText("Token exchange: any audience")).toBeInTheDocument();
  });

  it("reviews one exact method before accepting a credential, executes it once, and verifies the durable session", async () => {
    const user = await openAccessTab();
    const loginForm = within(screen.getByRole("form", { name: "Machine login test" }));

    expect(loginForm.getByLabelText("Method")).toHaveValue("token");
    expect(loginForm.queryByLabelText("Credential")).not.toBeInTheDocument();
    await user.click(loginForm.getByRole("button", { name: "Review login test" }));

    await waitFor(() => expect(apiMock.previewMachineLogin).toHaveBeenCalledWith({ method: "token" }));
    expect(await loginForm.findByText("The credential and issued session are bound to this tenant.")).toBeInTheDocument();
    expect(loginForm.getByText("The token method accepts new logins.")).toBeInTheDocument();
    expect(loginForm.getByText(/Preview never receives a credential/)).toBeInTheDocument();
    expect(loginForm.getByText("sha256:reviewed-machine-login")).toBeInTheDocument();

    const credential = loginForm.getByLabelText("Credential");
    await user.type(credential, "tenant-bound-machine-token");
    await user.click(loginForm.getByRole("button", { name: "Test reviewed login" }));
    await waitFor(() =>
      expect(apiMock.machineLogin).toHaveBeenCalledWith({
        method: "token",
        credential: "tenant-bound-machine-token",
        preview_fingerprint: "sha256:reviewed-machine-login",
      }),
    );
    expect(await loginForm.findByText("sess-1")).toBeInTheDocument();
    expect(loginForm.getByText("svc-api")).toBeInTheDocument();
    const bearer = await loginForm.findByText("trst_MACHINE_SESSION_REVEAL_ONCE");
    const reveal = bearer.closest(".ui-panel") as HTMLElement;
    expect(within(reveal).getByText("One-time machine session bearer")).toBeInTheDocument();
    await user.click(within(reveal).getByRole("button", { name: "Dismiss" }));
    expect(loginForm.queryByText("trst_MACHINE_SESSION_REVEAL_ONCE")).not.toBeInTheDocument();
    expect(loginForm.getByText("sess-1")).toBeInTheDocument();
    expect(screen.queryByText("tenant-bound-machine-token")).not.toBeInTheDocument();
    expect(apiMock.machineSessions.mock.calls.length).toBeGreaterThan(1);
  });

  it("shows a disabled method's exact blockers without accepting or sending a credential", async () => {
    apiMock.previewMachineLogin.mockResolvedValueOnce({
      capability: "F58",
      operation: "test_machine_login",
      ready: false,
      effect_free: true,
      method: { name: "ci-jwt", type: "jwt", source: "config", jwks_configured: true, disabled: true },
      tenant_binding: "The credential and issued session are bound to this tenant.",
      credential_format: "A signed JWT with the configured issuer, audience, expiry, and tenant claim.",
      single_use: true,
      credential_reuse: "Single-use: each token logs in once. The same token is refused a second time, so mint a fresh one for every login.",
      session_ttl_seconds: 3600,
      required_permission: "secrets:read",
      request_fingerprint: "sha256:blocked-machine-login",
      prerequisites: [
        { id: "method_configured", ready: true, detail: "The ci-jwt method is configured." },
        {
          id: "method_enabled",
          ready: false,
          detail: "The ci-jwt method is disabled and refuses new sessions.",
          remediation: "Enable ci-jwt, then preview again.",
        },
      ],
      blockers: ["Method ci-jwt is disabled. Enable it before testing a credential."],
      preview_reads: ["read the tenant-scoped method projection"],
      preview_writes: [],
      preview_external_effects: [],
      execute_writes: [],
      execute_external_effects: [],
      recovery_steps: ["Enable ci-jwt, then build a new review."],
      verification_steps: ["Confirm no session was issued while the method was disabled."],
      cli_argv: ["trstctl-cli", "secrets", "login", "preview", "-f", "machine-login.json"],
      secret_data_handling: "Preview never receives a credential.",
    });
    const user = await openAccessTab();
    const loginForm = within(screen.getByRole("form", { name: "Machine login test" }));
    await user.selectOptions(loginForm.getByLabelText("Method"), "ci-jwt");
    await user.click(loginForm.getByRole("button", { name: "Review login test" }));

    expect(await loginForm.findByText("This method is blocked")).toBeInTheDocument();
    expect(loginForm.getByText("Method ci-jwt is disabled. Enable it before testing a credential.")).toBeInTheDocument();
    // M4-L1: the review says a JWT logs in once.
    expect(loginForm.getByText("Can the credential log in again")).toBeInTheDocument();
    expect(
      loginForm.getByText("Single-use: each token logs in once. The same token is refused a second time, so mint a fresh one for every login."),
    ).toBeInTheDocument();
    expect(loginForm.queryByLabelText("Credential")).not.toBeInTheDocument();
    expect(loginForm.queryByRole("button", { name: "Test reviewed login" })).not.toBeInTheDocument();
    expect(apiMock.machineLogin).not.toHaveBeenCalled();
  });

  it("clears a rejected credential, preserves a usable review, and succeeds after correction", async () => {
    apiMock.machineLogin.mockRejectedValueOnce(new ApiError(401, JSON.stringify({ detail: "machine login failed" })));
    const user = await openAccessTab();
    const loginForm = within(screen.getByRole("form", { name: "Machine login test" }));
    await user.click(loginForm.getByRole("button", { name: "Review login test" }));
    const credential = await loginForm.findByLabelText("Credential");
    await user.type(credential, "rejected-credential");
    await user.click(loginForm.getByRole("button", { name: "Test reviewed login" }));

    await waitFor(() => expect(apiMock.machineLogin).toHaveBeenCalledTimes(1));
    expect(loginForm.getByLabelText("Credential")).toHaveValue("");
    expect(loginForm.getByText("sha256:reviewed-machine-login")).toBeInTheDocument();
    expect(screen.queryByText("rejected-credential")).not.toBeInTheDocument();

    await user.type(loginForm.getByLabelText("Credential"), "corrected-credential");
    await user.click(loginForm.getByRole("button", { name: "Test reviewed login" }));
    await waitFor(() => expect(apiMock.machineLogin).toHaveBeenCalledTimes(2));
    expect(await loginForm.findByText("sess-1")).toBeInTheDocument();
  });

  it("invalidates a server-rejected stale review before another credential can be entered", async () => {
    apiMock.machineLogin.mockRejectedValueOnce(
      new ApiError(409, JSON.stringify({ detail: "the reviewed machine-login plan changed; review the method again" })),
    );
    const user = await openAccessTab();
    const loginForm = within(screen.getByRole("form", { name: "Machine login test" }));
    await user.click(loginForm.getByRole("button", { name: "Review login test" }));
    await user.type(await loginForm.findByLabelText("Credential"), "stale-plan-credential");
    await user.click(loginForm.getByRole("button", { name: "Test reviewed login" }));

    expect(await loginForm.findByText("The method changed. Review the new method before entering a credential.")).toBeInTheDocument();
    expect(loginForm.queryByLabelText("Credential")).not.toBeInTheDocument();
    expect(loginForm.getByRole("button", { name: "Review login test" })).toBeInTheDocument();
    expect(screen.queryByText("stale-plan-credential")).not.toBeInTheDocument();
  });

  it("disables and re-enables a method through the overlay endpoints", async () => {
    const user = await openAccessTab();
    const tokenRow = (await screen.findByText("builtin")).closest("tr") as HTMLTableRowElement;
    await user.click(within(tokenRow).getByRole("button", { name: "Disable" }));
    await waitFor(() => expect(apiMock.disableMachineAuthMethod).toHaveBeenCalledWith("token"));
    // The projection refreshes after the action.
    expect(apiMock.machineAuthMethods.mock.calls.length).toBeGreaterThan(1);

    const jwtRow = screen.getByText("ci-jwt").closest("tr") as HTMLTableRowElement;
    await user.click(within(jwtRow).getByRole("button", { name: "Enable" }));
    await waitFor(() => expect(apiMock.enableMachineAuthMethod).toHaveBeenCalledWith("ci-jwt"));
  });

  it("renders the issued-session ledger with the revoked view inline", async () => {
    await openAccessTab();
    expect(await screen.findByText("payments-bot")).toBeInTheDocument();
    const revokedRow = screen.getByText("retired-bot").closest("tr") as HTMLTableRowElement;
    expect(within(revokedRow).getByText("revoked")).toBeInTheDocument();
    // Revoked rows carry no revoke action; active rows do.
    expect(within(revokedRow).queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
  });

  it("says who ended a revoked session, and when it ended itself (A238-L7)", async () => {
    await openAccessTab();
    const revokedRow = (await screen.findByText("retired-bot")).closest("tr") as HTMLTableRowElement;
    expect(within(revokedRow).getByText("Revoked by operator-1")).toBeInTheDocument();
    const endedRow = screen.getByText("system:serviceaccount:payments:api").closest("tr") as HTMLTableRowElement;
    expect(within(endedRow).getByText("Ended itself")).toBeInTheDocument();
    expect(within(endedRow).queryByText(/Revoked by/)).not.toBeInTheDocument();
    expect(within(endedRow).queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
  });

  it("revokes an active session and refreshes the ledger", async () => {
    const user = await openAccessTab();
    expect(screen.getByText(/Revoking a current session denies its exact bearer before the event is published/)).toBeInTheDocument();
    const activeRow = (await screen.findByText("payments-bot")).closest("tr") as HTMLTableRowElement;
    await user.click(within(activeRow).getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(apiMock.revokeMachineSession).toHaveBeenCalledWith("sess-active-1"));
    expect(apiMock.machineSessions.mock.calls.length).toBeGreaterThan(1);
  });

  it("degrades honestly when the ledger endpoints are not served", async () => {
    apiMock.machineAuthMethods.mockRejectedValue(new ApiError(404, "not enabled"));
    apiMock.machineSessions.mockRejectedValue(new ApiError(404, "not enabled"));
    await openAccessTab();
    expect(await screen.findByText(/Method projection unavailable/)).toBeInTheDocument();
    expect(screen.getByText(/Session ledger unavailable/)).toBeInTheDocument();
  });
});

describe("third-party secret scan providers (OD-4)", () => {
  beforeEach(() => primeSecretsMocks());

  it("offers Teams and Confluence and queues a Teams export scan", async () => {
    const user = userEvent.setup();
    apiMock.thirdPartySecretScanning.mockRejectedValue(new Error("posture unavailable"));
    apiMock.ingestThirdPartySecretScan.mockResolvedValue({
      capability: "CAP-SCAN-04",
      provider: "teams",
      source: "ops/teams",
      source_id: "secret-third-party:teams:ops-teams",
      run_id: "77777777-7777-7777-7777-777777777777",
      queued: true,
      status: "queued",
      outbox_destination: "discovery.run",
      scanner: "gitleaks v8.30.1",
      discovery_run_path: "/api/v1/discovery/runs/77777777-7777-7777-7777-777777777777",
    });
    renderSecrets("/secrets/scanning");
    const thirdPartyForm = within(await screen.findByRole("form", { name: "Queue third-party secret scan" }));
    const source = thirdPartyForm.getByLabelText("External source");
    expect(within(source).getByRole("option", { name: "Microsoft Teams channel messages" })).toBeInTheDocument();
    expect(within(source).getByRole("option", { name: "Confluence content" })).toBeInTheDocument();
    await user.selectOptions(source, "teams");
    await user.type(thirdPartyForm.getByLabelText("Source ref"), "ops/teams");
    await user.type(thirdPartyForm.getByLabelText("Artifact path"), "/var/lib/trstctl/exports/teams");
    await user.click(thirdPartyForm.getByRole("button", { name: /queue scan/i }));
    await waitFor(() =>
      expect(apiMock.ingestThirdPartySecretScan).toHaveBeenCalledWith("teams", {
        source: "ops/teams",
        artifact_path: "/var/lib/trstctl/exports/teams",
      }),
    );
  });
});
