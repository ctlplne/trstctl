import { useRef, useState } from "react";
import { initialTransfer, safeRowContinuation, transferArgs, TransferFields, TransferReadFields } from "./AssistantTransfers";
import { initialProject, projectArgs, ProjectPreviewFields, ProjectReadFields } from "./AssistantProjectPreview";
import { initialEvidence, evidenceArgs, EvidenceSelectors, EvidenceFields } from "./AssistantEvidence";
import { AssistantReadFields } from "./AssistantReadFields";
import { RoutePreviewFields, initialRoutePreview, routePreviewArgs } from "./notifications/RoutePreviewFields";
import { Wrench } from "lucide-react";
import { backendLabels } from "@/lib/backendReview";
import { Link } from "react-router-dom";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/lib/access";
import { api, ApiError } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import type { MessageKey } from "@/i18n/messages";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MCPFinding, MCPToolCall, MCPToolList, MCPToolResult } from "@/lib/api-types.gen";

type Mode =
  | "evidence"
  | "secretProject"
  | "transfer"
  | "rotations"
  | "rotation"
  | "deliveries"
  | "schedule"
  | "rotationPreview"
  | "lease"
  | "leasePreview"
  | "inbox"
  | "notice"
  | "noArgs"
  | "channel"
  | "route"
  | "routePreview"
  | "routeDraft"
  | "history"
  | "exceptions"
  | "owners"
  | "owner"
  | "certificates"
  | "identities"
  | "certificate"
  | "identity"
  | "fingerprint"
  | "requests"
  | "request"
  | "result"
  | "crypto"
  | "page"
  | "issuer"
  | "accessChange"
  | "scenario"
  | "run"
  | "subject";
const tools = new Map<string, { mode: Mode; help: MessageKey }>([
  ["rest_list_connector_targets", { mode: "evidence", help: "assistant.evidence.targetsHelp" }],
  ["rest_get_connector_target", { mode: "evidence", help: "assistant.evidence.targetHelp" }],
  ["rest_list_verification_address_suggestions", { mode: "evidence", help: "assistant.evidence.verificationHelp" }],
  ["rest_list_agents", { mode: "evidence", help: "assistant.evidence.agentHelp" }],
  ["rest_search_audit", { mode: "evidence", help: "assistant.evidence.auditHelp" }],
  ["rest_get_certificate_health", { mode: "evidence", help: "assistant.evidence.healthHelp" }],
  ["rest_list_crl_distributions", { mode: "evidence", help: "assistant.evidence.crlHelp" }],
  ["rest_get_identity_revocation_report", { mode: "evidence", help: "assistant.evidence.revokeHelp" }],
  ["rest_get_secret_project", { mode: "evidence", help: "assistant.evidence.projectHelp" }],
  ["rest_get_application_estate", { mode: "evidence", help: "assistant.evidence.estateHelp" }],
  ["rest_list_ownership_attribution", { mode: "evidence", help: "assistant.evidence.ownersHelp" }],
  ["rest_list_owner_remediation_actions", { mode: "evidence", help: "assistant.evidence.actionsHelp" }],
  ["rest_list_approval_requests", { mode: "evidence", help: "assistant.evidence.approvalHelp" }],
  ["rest_preview_secret_restore", { mode: "secretProject", help: "assistant.project.restoreHelp" }],
  ["rest_preview_secret_promotion", { mode: "secretProject", help: "assistant.project.promoteHelp" }],
  ["rest_list_static_secret_rotations", { mode: "rotations", help: "assistant.records.rotationHelp" }],
  ["rest_get_static_secret_rotation", { mode: "rotation", help: "assistant.records.jobHelp" }],
  ["rest_list_secret_deliveries", { mode: "deliveries", help: "assistant.records.deliveryHelp" }],
  ["rest_list_secret_rotation_schedules", { mode: "owners", help: "assistant.records.scheduleHelp" }],
  ["rest_get_secret_rotation_schedule", { mode: "schedule", help: "assistant.records.timingHelp" }],
  ["rest_preview_static_secret_rotation", { mode: "rotationPreview", help: "assistant.records.planRotationHelp" }],
  ["rest_list_dynamic_secret_providers", { mode: "noArgs", help: "assistant.records.sourcesHelp" }],
  ["rest_list_my_dynamic_secret_leases", { mode: "owners", help: "assistant.records.myLeases" }],
  ["rest_get_dynamic_secret_lease", { mode: "lease", help: "assistant.records.leaseHelp" }],
  ["rest_preview_dynamic_secret_lease", { mode: "leasePreview", help: "assistant.records.planHelp" }],
  ["rest_preview_notification_routing", { mode: "routePreview", help: "assistant.records.effectiveRoute" }],
  ["rest_preview_notification_routing_policy", { mode: "routeDraft", help: "assistant.records.draftRoute" }],
  ["rest_list_notification_channels", { mode: "noArgs", help: "assistant.records.channels" }],
  ["rest_get_notification_channel", { mode: "channel", help: "assistant.records.channel" }],
  ["rest_list_notification_routing_policies", { mode: "noArgs", help: "assistant.records.rules" }],
  ["rest_get_notification_routing_policy", { mode: "route", help: "assistant.records.rule" }],
  ["rest_list_notifications", { mode: "inbox", help: "assistant.records.inbox" }],
  ["rest_get_notification", { mode: "notice", help: "assistant.records.notice" }],
  ["rest_list_switching_imports", { mode: "transfer", help: "assistant.transfer.listImports" }],
  ["rest_get_switching_import", { mode: "transfer", help: "assistant.transfer.getImport" }],
  ["rest_list_switching_import_rows", { mode: "transfer", help: "assistant.transfer.rowsHelp" }],
  ["rest_preview_switching_import", { mode: "transfer", help: "assistant.transfer.importHelp" }],
  ["rest_list_switching_waves", { mode: "transfer", help: "assistant.transfer.listWaves" }],
  ["rest_get_switching_wave", { mode: "transfer", help: "assistant.transfer.getWave" }],
  ["rest_preview_switching_wave", { mode: "transfer", help: "assistant.transfer.waveHelp" }],
  ["rest_list_cbom_assets", { mode: "page", help: "assistant.records.readListCbomAssets" }],
  ["crypto_inventory", { mode: "crypto", help: "assistant.records.readCryptoInventory" }],
  ["rest_get_tenant_setup_checklist", { mode: "noArgs", help: "assistant.records.readGetTenantSetupChecklist" }],
  ["rest_get_single_operator", { mode: "noArgs", help: "assistant.records.readGetSingleOperator" }],
  ["rest_get_control_plane_keygen", { mode: "noArgs", help: "assistant.records.readGetControlPlaneKeygen" }],
  ["rest_get_expiry_coverage", { mode: "noArgs", help: "assistant.records.readGetExpiryCoverage" }],
  ["rest_list_issuers", { mode: "page", help: "assistant.records.readListIssuers" }],
  ["rest_get_issuer", { mode: "issuer", help: "assistant.records.readGetIssuer" }],
  ["rest_list_issuance_request_issuers", { mode: "noArgs", help: "assistant.records.readListIssuanceRequestIssuers" }],
  ["rest_list_ca_authorities", { mode: "noArgs", help: "assistant.records.readListCaAuthorities" }],
  ["rest_list_issuer_capabilities", { mode: "noArgs", help: "assistant.records.readListIssuerCapabilities" }],
  ["rest_list_access_change_requests", { mode: "page", help: "assistant.records.readListAccessChangeRequests" }],
  ["rest_get_access_change_request", { mode: "accessChange", help: "assistant.records.readGetAccessChangeRequest" }],
  ["rest_list_rehearsal_scenarios", { mode: "noArgs", help: "assistant.records.readListRehearsalScenarios" }],
  ["rest_get_rehearsal_scenario", { mode: "scenario", help: "assistant.records.readGetRehearsalScenario" }],
  ["rest_list_rehearsal_runs", { mode: "scenario", help: "assistant.records.readListRehearsalRuns" }],
  ["rest_get_rehearsal_run", { mode: "run", help: "assistant.records.readGetRehearsalRun" }],
  ["rest_list_certificates", { mode: "certificates", help: "assistant.read.certificates" }],
  ["rest_get_certificate", { mode: "certificate", help: "assistant.read.certificate" }],
  ["rest_get_certificate_by_fingerprint", { mode: "fingerprint", help: "assistant.read.fingerprint" }],
  ["query_credentials", { mode: "identities", help: "assistant.read.identities" }],
  ["rest_list_identities", { mode: "identities", help: "assistant.read.identities" }],
  ["rest_get_identity", { mode: "identity", help: "assistant.read.identity" }],
  ["rest_list_owners", { mode: "owners", help: "assistant.read.owners" }],
  ["rest_list_unowned_identities", { mode: "owners", help: "assistant.read.gaps" }],
  ["rest_list_ownership_conflicts", { mode: "owners", help: "assistant.read.conflicts" }],
  ["rest_get_identity_application_view", { mode: "identity", help: "assistant.records.applicationView" }],
  ["rest_list_identity_application_alerts", { mode: "history", help: "assistant.records.applicationAlerts" }],
  ["rest_list_identity_application_approvals", { mode: "history", help: "assistant.records.applicationApprovals" }],
  ["rest_list_ownership_exceptions", { mode: "exceptions", help: "assistant.read.exceptions" }],
  ["rest_get_cmdb_reconcile_schedule", { mode: "noArgs", help: "assistant.read.schedule" }],
  ["rest_get_owner", { mode: "owner", help: "assistant.read.owner" }],
  ["rest_list_issuance_requests", { mode: "requests", help: "assistant.read.requests" }],
  ["rest_get_issuance_request", { mode: "request", help: "assistant.read.request" }],
  ["rest_get_identity_issuance_result", { mode: "result", help: "assistant.read.result" }],
]);
const statuses = { requested: "awaiting", approved: "approved", denied: "denied", expired: "expired", cancelled: "cancelled", issued: "done" } as const;
const inboxStatuses = { dead: "noticeFailed", pending: "noticePending", sent: "noticeSent", read: "noticeRead" } as const;
const noticeValues = new Map<string, MessageKey>([
  ["channel_source:tenant", "assistant.records.channelTenant"],
  ["channel_source:process", "assistant.records.channelProcess"],
  ["kind:ownership.reattestation_requested", "assistant.records.noticeOwnership"],
  ["kind:ownership.handoff", "assistant.records.noticeHandoff"],
  ["kind:certificate.expiry", "assistant.records.noticeExpiry"],
  ["kind:identity.renewal_failed", "assistant.records.noticeRenewal"],
  ["response_state:waiting", "assistant.records.noticeWait"],
  ["response_state:accepted", "assistant.records.noticeTaken"],
  ["response_state:handed_off", "assistant.records.noticeHanded"],
  ["response_state:escalated", "assistant.records.noticeEscalated"],
  ["response_state:changed", "assistant.records.noticeChange"],
  ["response_state:exhausted", "assistant.records.noticeExhausted"],
  ["response_state:resolved", "assistant.records.noticeResolved"],
  ["failure_class:notification_destination_blocked", "assistant.records.noticeBlocked"],
  ["failure_class:notification_expiry_contact_changed", "assistant.records.noticeContact"],
  ["failure_class:notification_receipt_binding_conflict", "assistant.records.noticeConflict"],
  ["failure_class:external_delivery_timeout", "assistant.records.noticeTimeout"],
  ["failure_class:external_delivery_canceled", "assistant.records.noticeCanceled"],
  ["failure_class:delivery_deferred", "assistant.records.noticeDeferred"],
  ["failure_class:external_delivery_failed", "assistant.records.noticeProvider"],
  ["failure_class:notification_receiver_not_configured", "notifications.failure.missing"],
  ["failure_class:notification_test_destination_changed", "notifications.failure.changed"],
]);
function noticeMeaning(key: string, value: string): MessageKey | undefined {
  if ((key === "status" || key === "delivery_status") && Object.prototype.hasOwnProperty.call(inboxStatuses, value)) {
    return `assistant.records.${inboxStatuses[value as keyof typeof inboxStatuses]}`;
  }
  return noticeValues.get(key + ":" + value);
}

const kinds = {
  x509_certificate: "x509",
  ssh_certificate: "sshCert",
  ssh_key: "sshKey",
  secret: "secret",
  api_key: "apiKey",
  workload_identity: "workload",
} as const;
const labels = {
  secret_name: "secretName",
  rotation_id: "jobID",
  rotation_state: "jobState",
  ready: "ready",
  rotation_model: "rotationModel",
  credential_valid: "validCredential",
  terminal: "jobEnd",
  result_version: "jobVersion",
  restored_version: "oldVersion",
  consumer_adoption: "adoption",
  applications_requested: "wantedApps",
  applications_confirmed: "doneApps",
  applications_waiting: "waitingApps",
  retirement_issue: "retirementIssue",
  retire_not_before: "retirementAt",
  retire_after_seconds: "deadlineSeconds",
  terminal_at: "jobFinished",
  consumer: "consumer",
  application_state: "appState",
  current_version: "storedVersion",
  next_version: "newVersion",
  injected_version: "loadedVersion",
  verified_version: "checkedVersion",
  injected_at: "loadedTime",
  verified_at: "checkedTime",
  schedule_id: "scheduleID",
  schedule_name: "scheduleName",
  schedule_state: "timing",
  last_run_status: "lastOutcome",
  next_run_at: "nextRun",
  retired_at: "ended",
  lease_id: "leaseID",
  provider: "leaseSource",
  provider_type: "sourceType",
  role: "leaseRole",
  allowed_roles: "leaseRoles",
  lease_state: "leaseState",
  revocation_status: "providerOutcome",
  revocation_method: "providerMethod",
  revocation_completed_at: "providerFinished",
  requested_at: "leaseRequested",
  minimum_ttl_seconds: "minimumSeconds",
  maximum_ttl_seconds: "maximumSeconds",
  effective_ttl_seconds: "ttlSeconds",
  hard_expires_at: "latestExpiry",
  native_expires_at: "sourceExpiry",
  revocation: "sourceRevocation",
  backend_id: "reviewedServer",
  server_state: "observedState",
  target_id: "boundTarget",
  target_enabled: "targetEnabled",
  renewal_due: "renewalDue",
  next_action: "nextAutomated",
  blockers: "blockedBy",
  observed_fingerprint: "observedLeaf",
  observed_from: "observedFrom",
  observed_at: "observedAt",
  matches_current: "observedMatch",
  backend_state: "backendState",
  backend_direction: "backendDirection",
  backend_expected: "backendExpected",
  backend_verified: "backendVerified",
  backend_as_of: "backendAsOf",
  expected_fingerprint: "reviewGoal",
  approval_id: "approvalId",
  approval_action: "approvalAction",
  changed_fields: "approvalChanged",
  approval_status: "decision",
  channel_id: "channelID",
  channel_ref: "channelRef",
  channel_source: "channelSource",
  endpoint_configured: "endpointSet",
  server_fallback_configured: "hasFallback",
  effective_channels: "selectedChannels",
  missing_channels: "missingChannels",
  delivery_ready: "deliveryReady",
  matched: "matched",
  save_ready: "saveReady",
  effect_free: "effectFree",
  routing_policy_id: "routeID",
  route_owner_set: "routeHasOwner",
  route_contact_set: "routeHasContact",
  scope_kind: "routeScope",
  default_channels: "routeDefault",
  low_channels: "routeLow",
  informational_channels: "routeInfo",
  warning_channels: "routeWarning",
  critical_channels: "routeCritical",
  digest_interval_seconds: "routeDigest",
  updated_at: "routeChanged",
  notification_id: "noticeID",
  severity: "noticeSeverity",
  failure_class: "noticeFailure",
  has_retry_history: "noticeAttempted",
  delivered_at: "noticeDelivered",
  read_at: "noticeOpened",
  response_state: "noticeResponse",
  assigned_to_you: "noticeAssignee",
  response_due_at: "noticeDue",
  accepted_at: "noticeAccepted",
  subject: "subject",
  name: "name",
  kind: "kind",
  status: "status",
  state: "signing",
  issuance_status: "signing",
  inventory_state: "inventory",
  issuance_failure_code: "failure",
  delivery_status: "delivery",
  attempts: "attempts",
  retry_allowed: "retry",
  certificate_status: "certificateStatus",
  issuer: "issuer",
  issuer_id: "issuerId",
  issuer_source: "issuerSource",
  profile: "profile",
  owner_id: "owner",
  ownership_gap: "gap",
  field: "field",
  change_refused: "refused",
  active: "active",
  granted_at: "granted",
  revoked_at: "revoked",
  coverage_status: "sync",
  configured: "configured",
  enabled: "enabled",
  interval_seconds: "interval",
  coverage_complete: "complete",
  has_error: "hasError",
  read_count: "recordsRead",
  expected_count: "recordsExpected",
  changed_count: "recordsChanged",
  removed_count: "recordsRemoved",
  pages_completed: "pagesRead",
  last_run_at: "lastRun",
  last_attempt_at: "lastAttempt",
  sweep_started_at: "started",
  ownership_complete: "ownershipComplete",
  ownership_attested: "ownershipAttested",
  ownership_current: "ownershipCurrent",
  ownership_attestation_due_at: "ownershipDue",
  expiry_readiness: "expiryReadiness",
  primary_eligible: "primaryEligible",
  backup_eligible: "backupEligible",
  identity_id: "identity",
  certificate_id: "certificateId",
  key_algorithm: "algorithm",
  serial: "serial",
  fingerprint: "fingerprint",
  not_after: "expires",
  expires_at: "expires",
  source: "source",
  lifecycle_status: "lifecycle",
  revocation_pending: "pending",
  created_at: "created",
  decided_at: "decided",
  issued_at: "issued",
} as const;

const gapReasons = new Map<string, MessageKey>([
  ["no_owner", "owners.cockpit.reason.noOwner"],
  ["owner_missing_application_model", "owners.cockpit.reason.missingScope"],
  ["ownership_never_attested", "owners.cockpit.reason.neverReviewed"],
  ["ownership_attestation_stale", "owners.cockpit.reason.staleReview"],
] as const);
const syncStates = new Map<string, MessageKey>([
  ["not_configured", "assistant.records.not_configured"],
  ["not_started", "assistant.records.not_started"],
  ["in_progress", "assistant.records.in_progress"],
  ["paused", "assistant.records.paused"],
  ["complete", "assistant.records.completed"],
  ["failed", "assistant.records.failed"],
] as const);

function Evidence({ tool, finding, answer }: { tool: string; finding: MCPFinding; answer: string }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const attrs = finding.attributes ?? {};
  return (
    <li className="min-w-0 rounded-control border border-border p-3">
      {answer !== finding.summary && <p className="break-all text-body font-semibold">{finding.summary}</p>}
      <dl className="mt-3 grid min-w-0 gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {tools.get(tool)?.mode === "evidence" ? (
          <EvidenceFields tool={tool} finding={finding} canReadIdentity={hasPermission(user, "identities:read")} />
        ) : tools.get(tool)?.mode === "secretProject" ? (
          <ProjectReadFields tool={tool} finding={finding} />
        ) : tools.get(tool)?.mode === "transfer" ? (
          <TransferReadFields tool={tool} finding={finding} />
        ) : (
          <>
            <AssistantReadFields tool={tool} finding={finding} />
            {Object.entries(labels).map(([key, label]) => {
              const value = attrs[key];
              if (typeof value !== "string" || !value) return null;
              const notice = finding.kind === "notification" || finding.kind === "application_alert";
              const meaning =
                key === "server_state"
                  ? Object.prototype.hasOwnProperty.call(backendLabels, value)
                    ? backendLabels[value as keyof typeof backendLabels]
                    : "identities.backends.unknown"
                  : notice || finding.kind === "notification_channel"
                    ? noticeMeaning(key, value)
                    : key === "ownership_gap"
                      ? gapReasons.get(value)
                      : key === "coverage_status"
                        ? syncStates.get(value)
                        : undefined;
              const display =
                finding.kind === "secret_rotation_schedule" && key === "last_run_at"
                  ? "lastScheduleRun"
                  : finding.kind === "secret_rotation" && key === "updated_at"
                    ? "jobTime"
                    : notice && key === "status"
                      ? "noticeStatus"
                      : notice && key === "kind"
                        ? "noticeType"
                        : key === "kind" && finding.kind === "owner"
                          ? "ownerKind"
                          : key === "status" && finding.kind === "issuance_request"
                            ? "decision"
                            : label;
              return (
                <div key={key} className={key === "fingerprint" || key.endsWith("_fingerprint") || key === "owner_id" ? "col-span-full min-w-0" : "min-w-0"}>
                  <dt className="text-caption text-muted-foreground">{t(`assistant.records.${display}`)}</dt>
                  <dd className="break-all text-body">
                    {meaning ? t(meaning) : value === "true" ? t("assistant.records.positive") : value === "false" ? t("assistant.records.negative") : value}
                    {key === "owner_id" && hasPermission(user, "owners:read") && (
                      <Link
                        className="block w-fit break-words text-primary underline"
                        to={`/owners?owner=${encodeURIComponent(value)}`}
                        aria-label={t("assistant.read.openOwnerFor", { owner: value })}
                      >
                        {t("assistant.read.openOwner")}
                      </Link>
                    )}
                  </dd>
                </div>
              );
            })}
          </>
        )}
      </dl>
      {(finding.kind === "notification_routing_preview" || finding.kind === "notification_routing_draft") && (
        <p className="mt-3 text-body">{t("assistant.records.previewHelp")}</p>
      )}
      {tool === "rest_get_identity_application_view" && finding.kind === "identity_application" && (
        <div className="mt-3 space-y-2">
          <p>{t("assistant.records.applicationCoverage")}</p>
          {typeof attrs.identity_id === "string" && attrs.identity_id && hasPermission(user, "identities:read") && (
            <Link className="block w-fit break-words text-primary underline" to={`/identities?identity=${encodeURIComponent(attrs.identity_id)}`}>
              {t("assistant.records.applicationOpen")}
            </Link>
          )}
        </div>
      )}
      {finding.kind === "notification_routing_policy" && <p className="mt-3 text-body">{t("assistant.records.routeHint")}</p>}
      {finding.kind === "notification" && attrs.delivery_status === "dead" && <p className="mt-3 text-body">{t("assistant.records.noticeTip")}</p>}
    </li>
  );
}

function readArguments(mode: Mode, subject: string, filter: string, requestKey: string, cursor: string): MCPToolCall {
  const value = subject.trim();
  switch (mode) {
    case "rotations":
      return { query: { limit: "20", ...(value ? { key: value } : {}), ...(cursor ? { cursor } : {}) } };
    case "deliveries":
      return { query: { name: value } };
    case "lease":
      return { path_params: { lease_id: value } };
    case "leasePreview":
      return { body: { provider: value, role: filter.trim(), ttl_seconds: Number(requestKey) } };
    case "noArgs":
      return {};
    case "history":
      return { path_params: { id: value }, ...(cursor ? { query: { cursor } } : {}) };
    case "exceptions":
      return { path_params: { id: value }, query: { limit: "20", ...(cursor ? { cursor } : {}) } };
    case "crypto":
      return { ...(value ? { subject: value } : {}), query: { limit: "20", ...(cursor ? { cursor } : {}) } };
    case "page":
    case "owners":
      return { query: { limit: "20", ...(cursor ? { cursor } : {}) } };
    case "certificates":
    case "identities":
      return { query: { limit: "20", ...(value ? { q: value } : {}), ...(filter ? { kind: filter } : {}), ...(cursor ? { cursor } : {}) } };
    case "inbox":
      return { query: { limit: "20", order: "desc", ...(filter ? { status: filter } : {}), ...(cursor ? { cursor } : {}) } };
    case "requests":
      return { query: filter ? { status: filter } : {} };
    case "fingerprint":
      return { query: { sha256: value.replace(/[:\s]/g, "").toLowerCase() } };
    case "result":
      return { path_params: { id: value }, query: { request_key: requestKey.trim() } };
    case "rotation":
    case "schedule":
    case "route":
    case "channel":
    case "notice":
    case "owner":
    case "identity":
    case "issuer":
    case "scenario":
    case "run":
    case "accessChange":
    case "certificate":
    case "request":
      return { path_params: { id: value } };
    default:
      return { subject: value || undefined };
  }
}

export function AssistantTools({ catalog, runnable, recheck }: { catalog: MCPToolList; runnable: boolean; recheck: () => Promise<void> }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const [selected, setSelected] = useState(catalog.tools[0] ?? "");
  const [search, setSearch] = useState("");
  const words = search.trim().toLowerCase().split(/\s+/);
  const instructions = (name: string) => {
    const tool = tools.get(name);
    return tool ? t(tool.help) : catalog.descriptions?.[name];
  };
  const available = catalog.tools.filter((name) => {
    const info = [name, catalog.descriptions?.[name], instructions(name)].join(" ").toLowerCase();
    return words.every((word) => info.includes(word));
  });
  const tool = available.includes(selected) ? selected : (available[0] ?? "");
  const primary = available.filter((item) => tools.has(item));
  const other = available.filter((item) => !tools.has(item));
  const description = instructions(tool);
  if (!catalog.read_only || !catalog.tools.length) return null;
  return (
    <div className="min-w-0 space-y-4">
      <Field label={t("assistant.records.findTool")}>
        {(control) => <Input {...control} type="search" autoComplete="off" value={search} onChange={(event) => setSearch(event.target.value)} />}
      </Field>
      {!tool ? (
        <p role="status">{t("assistant.records.noTools")}</p>
      ) : (
        <>
          <Field label={t("source.tool.2e53bdcd07")} description={typeof description === "string" ? description : undefined} className="min-w-0">
            {(control) => (
              <Select {...control} className="min-w-0 max-w-full" value={tool} onChange={(event) => setSelected(event.target.value)}>
                {primary.length > 0 && (
                  <optgroup label={t("assistant.records.credentialTools")}>
                    {primary.map((name) => (
                      <option key={name} value={name}>
                        {name}
                      </option>
                    ))}
                  </optgroup>
                )}
                {other.length > 0 && (
                  <optgroup label={t("assistant.records.otherTools")}>
                    {other.map((name) => (
                      <option key={name} value={name}>
                        {name}
                      </option>
                    ))}
                  </optgroup>
                )}
              </Select>
            )}
          </Field>
          <ToolRead
            key={JSON.stringify([tool, user?.tenant_id, user?.subject, user?.signed_in_at, user?.permissions])}
            tool={tool}
            runnable={runnable}
            recheck={recheck}
          />
        </>
      )}
    </div>
  );
}

function ToolRead({ tool, runnable, recheck }: { tool: string; runnable: boolean; recheck: () => Promise<void> }) {
  const { t } = useTranslation();
  const mode = tools.get(tool)?.mode ?? "subject";
  const [subject, setSubject] = useState("");
  const [filter, setFilter] = useState("");
  const [requestKey, setRequestKey] = useState("");
  const [applications, setApplications] = useState("");
  const [deadline, setDeadline] = useState("");
  const consumers = applications.trim() ? applications.split(",").map((name) => name.trim()) : [];
  const rotation = mode === "rotationPreview";
  const [evidence, setEvidence] = useState(initialEvidence);
  const [project, setProject] = useState(initialProject);
  const [transfer, setTransfer] = useState(initialTransfer);
  const rowList = tool === "rest_list_switching_import_rows";
  const [routeFields, setRouteFields] = useState(initialRoutePreview);
  const preview = mode === "routePreview" || mode === "routeDraft";
  const routeArgs = preview ? routePreviewArgs(mode === "routeDraft", routeFields) : null;
  const [response, setResponse] = useState<MCPToolResult | null>(null);
  const [pages, setPages] = useState([""]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const busy = useRef(false);
  const paged =
    tool === "rest_list_connector_targets" ||
    (tool === "rest_list_agents" && !evidence.value) ||
    tool === "rest_list_approval_requests" ||
    rowList ||
    mode === "rotations" ||
    mode === "history" ||
    mode === "inbox" ||
    mode === "exceptions" ||
    mode === "page" ||
    mode === "crypto" ||
    mode === "owners" ||
    mode === "certificates" ||
    mode === "identities";
  const required = mode === "history" || mode === "exceptions" || !(paged || mode === "subject" || mode === "requests" || mode === "noArgs");
  const valid =
    mode === "evidence"
      ? evidenceArgs(tool, evidence) !== null
      : mode === "secretProject"
        ? projectArgs(tool, project) !== null
        : mode === "transfer"
          ? transferArgs(tool, transfer, t) !== null
          : preview
            ? routeArgs !== null
            : (!required || !!subject.trim()) &&
              (!rotation ||
                (!!filter.trim() &&
                  !!requestKey.trim() &&
                  consumers.length <= 32 &&
                  new Set(consumers).size === consumers.length &&
                  consumers.every((name) => /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$/.test(name)) &&
                  ((!deadline && !consumers.length) || (/^[1-9][0-9]*$/.test(deadline) && Number(deadline) <= 2592000)))) &&
              (mode !== "leasePreview" || (!!filter.trim() && /^[1-9][0-9]{0,8}$/.test(requestKey))) &&
              (mode !== "notice" || /^[1-9][0-9]{0,18}$/.test(subject.trim())) &&
              (mode !== "result" || !!requestKey.trim()) &&
              (mode !== "fingerprint" || /^[a-fA-F0-9]{64}$/.test(subject.replace(/[:\s]/g, "")));
  const inputLabels = {
    issuer: "issuerId",
    scenario: "scenario_id",
    run: "run_id",
    accessChange: "request_id",
    crypto: "cryptoSearch",
    rotations: "secretName",
    rotation: "jobID",
    deliveries: "secretName",
    schedule: "scheduleID",
    rotationPreview: "leaseSource",
    lease: "leaseID",
    leasePreview: "leaseSource",
    route: "routeID",
    channel: "channelID",
    notice: "noticeID",
    certificates: "searchCertificates",
    identities: "searchIdentities",
    certificate: "certificateId",
    identity: "identity",
    owner: "owner",
    history: "identity",
    exceptions: "identity",
    result: "identity",
    request: "requestId",
    fingerprint: "fingerprint",
    subject: "subject",
  } as const;
  function clear() {
    setResponse(null);
    setPages([""]);
    setError("");
  }
  async function invoke(next: string[]) {
    if (busy.current || !valid || !runnable) return;
    busy.current = true;
    setLoading(true);
    setError("");
    try {
      const args: MCPToolCall | null =
        mode === "evidence"
          ? evidenceArgs(tool, evidence, next[next.length - 1])
          : mode === "secretProject"
            ? projectArgs(tool, project)
            : mode === "transfer"
              ? transferArgs(tool, transfer, t, next[next.length - 1])
              : rotation
                ? {
                    body: {
                      provider: subject.trim(),
                      key: filter.trim(),
                      old_ref: requestKey.trim(),
                      ...(consumers.length ? { consumers } : {}),
                      ...(deadline ? { retire_after_seconds: Number(deadline) } : {}),
                    },
                  }
                : (routeArgs ?? readArguments(mode, subject, filter, requestKey, next[next.length - 1]));
      if (!args) return;
      const result = await api.callMCPTool(tool, args);
      if (result.tool !== tool) {
        setResponse(null);
        setError(t("assistant.records.mismatch"));
        return;
      }
      setResponse(result);
      setPages(next);
    } catch (err) {
      setResponse(null);
      if (err instanceof ApiError && err.status === 503) await recheck();
      setError(
        err instanceof ApiError && err.status === 503
          ? t("assistant.records.outage")
          : err instanceof ApiError && err.status === 404
            ? t("assistant.records.unknownId")
            : apiProblemMessage(err, t("assistant.records.toolFailure")),
      );
    } finally {
      setLoading(false);
      busy.current = false;
    }
  }
  const invalidRow = rowList && !!response?.next_cursor && !safeRowContinuation(response.next_cursor, pages[pages.length - 1]);
  const repeatedPage = paged && !!response?.next_cursor && (invalidRow || pages.includes(response.next_cursor));
  const findings = response?.findings ?? [];
  const receipt = findings.some((f) => f.kind === "rest_response");
  const options = mode === "inbox" ? inboxStatuses : mode === "requests" ? statuses : kinds;
  return (
    <>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void invoke([""]);
        }}
        className="space-y-3"
      >
        <div className="grid min-w-0 items-start gap-3 sm:grid-cols-2">
          {mode === "evidence" ? (
            <EvidenceSelectors
              tool={tool}
              fields={evidence}
              loading={loading}
              onChange={(values) => {
                setEvidence(values);
                clear();
              }}
            />
          ) : mode === "secretProject" ? (
            <ProjectPreviewFields
              tool={tool}
              fields={project}
              loading={loading}
              onChange={(v) => {
                setProject(v);
                clear();
              }}
            />
          ) : mode === "transfer" ? (
            <TransferFields
              tool={tool}
              fields={transfer}
              loading={loading}
              onChange={(fields) => {
                setTransfer(fields);
                clear();
              }}
            />
          ) : mode === "routePreview" || mode === "routeDraft" ? (
            <RoutePreviewFields
              draft={mode === "routeDraft"}
              fields={routeFields}
              onChange={(fields) => {
                setRouteFields(fields);
                clear();
              }}
              loading={loading}
            />
          ) : (
            mode !== "inbox" &&
            mode !== "requests" &&
            mode !== "page" &&
            mode !== "owners" &&
            mode !== "noArgs" && (
              <Field
                label={t(`assistant.records.${inputLabels[mode]}`)}
                className="min-w-0"
                description={mode === "fingerprint" ? t("assistant.records.fingerprintHint") : undefined}
              >
                {(control) => (
                  <Input
                    {...control}
                    required={required}
                    placeholder={required ? undefined : t("source.optional.59be71333c")}
                    disabled={loading}
                    autoComplete="off"
                    value={subject}
                    onChange={(event) => {
                      setSubject(event.target.value);
                      clear();
                    }}
                  />
                )}
              </Field>
            )
          )}
          {rotation && (
            <>
              <Field label={t("assistant.records.secretName")}>
                {(control) => (
                  <Input
                    {...control}
                    required
                    autoComplete="off"
                    disabled={loading}
                    value={filter}
                    onChange={(event) => {
                      setFilter(event.target.value);
                      clear();
                    }}
                  />
                )}
              </Field>
              <Field label={t("assistant.records.reference")}>
                {(control) => (
                  <Input
                    {...control}
                    required
                    type="password"
                    autoComplete="off"
                    disabled={loading}
                    value={requestKey}
                    onChange={(event) => {
                      setRequestKey(event.target.value);
                      clear();
                    }}
                  />
                )}
              </Field>
              <Field label={t("assistant.records.apps")} description={t("assistant.records.appsHelp")}>
                {(control) => (
                  <Input
                    {...control}
                    autoComplete="off"
                    disabled={loading}
                    value={applications}
                    onChange={(event) => {
                      setApplications(event.target.value);
                      clear();
                    }}
                  />
                )}
              </Field>
              <Field label={t("assistant.records.deadlineSeconds")}>
                {(control) => (
                  <Input
                    {...control}
                    required={!!consumers.length}
                    inputMode="numeric"
                    autoComplete="off"
                    disabled={loading}
                    value={deadline}
                    onChange={(event) => {
                      setDeadline(event.target.value);
                      clear();
                    }}
                  />
                )}
              </Field>
            </>
          )}
          {mode === "leasePreview" && (
            <>
              <Field label={t("assistant.records.leaseRole")}>
                {(control) => (
                  <Input
                    {...control}
                    required
                    autoComplete="off"
                    disabled={loading}
                    value={filter}
                    onChange={(event) => {
                      setFilter(event.target.value);
                      clear();
                    }}
                  />
                )}
              </Field>
              <Field label={t("assistant.records.ttlSeconds")}>
                {(control) => (
                  <Input
                    {...control}
                    required
                    autoComplete="off"
                    inputMode="numeric"
                    disabled={loading}
                    value={requestKey}
                    onChange={(event) => {
                      setRequestKey(event.target.value);
                      clear();
                    }}
                  />
                )}
              </Field>
            </>
          )}
          {mode === "result" && (
            <Field label={t("assistant.records.requestKey")} description={t("assistant.records.requestHint")} className="min-w-0">
              {(control) => (
                <Input
                  {...control}
                  type="password"
                  required
                  maxLength={256}
                  autoComplete="off"
                  disabled={loading}
                  value={requestKey}
                  onChange={(event) => {
                    setRequestKey(event.target.value);
                    clear();
                  }}
                />
              )}
            </Field>
          )}
          {(mode === "inbox" || mode === "requests" || mode === "identities") && (
            <Field
              label={t(
                mode === "inbox" ? "assistant.records.noticeStatus" : mode === "requests" ? "assistant.records.requestFilter" : "assistant.records.kindFilter",
              )}
              className="min-w-0"
            >
              {(control) => (
                <Select
                  {...control}
                  value={filter}
                  disabled={loading}
                  onChange={(event) => {
                    setFilter(event.target.value);
                    clear();
                  }}
                >
                  <option value="">{t("assistant.records.any")}</option>
                  {Object.entries(options).map(([k, label]) => (
                    <option key={k} value={k}>
                      {t(`assistant.records.${label}`)}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
          )}
        </div>
        <Button type="submit" loading={loading} disabled={!runnable || !valid || loading}>
          <Wrench aria-hidden="true" className="h-4 w-4" />
          {loading ? t("source.invoking.fb01312da7") : t("source.invoke.90092e5fb8")}
        </Button>
      </form>
      {error && (
        <p role="alert" className="rounded-control border border-destructive/40 bg-destructive/10 p-3 text-body text-destructive">
          {error}
        </p>
      )}
      {response && (
        <section aria-label={t("source.assistant.answer.ba33c88efb")} aria-busy={loading} className="min-w-0 space-y-3 border-t border-border pt-4">
          <div role="status" className="space-y-1 text-body">
            <p className="break-all text-caption text-muted-foreground">
              {t("source.tool.ef19e27e34")} {tool}
            </p>
            <p data-testid="assistant-answer" className="break-words whitespace-pre-wrap font-medium">
              {response.text}
            </p>
            {receipt ? (
              <p>{t("assistant.records.receipt")}</p>
            ) : repeatedPage ? (
              <p className="text-status-warning">{t(invalidRow ? "assistant.transfer.invalidCursor" : "assistant.records.failedCursor")}</p>
            ) : response.next_cursor ? (
              <p>{t(tool === "rest_list_identity_application_alerts" ? "assistant.records.applicationContinue" : "assistant.records.partial")}</p>
            ) : response.sufficient === false || response.truncated ? (
              <p>{t("assistant.records.incomplete")}</p>
            ) : mode !== "subject" && !findings.length ? (
              <p>{t(mode === "history" && pages.length > 1 ? "assistant.records.applicationEnd" : "assistant.records.noMatch")}</p>
            ) : null}
            {mode === "result" && !receipt && <p>{t("assistant.records.signedHint")}</p>}
          </div>
          {findings.length > 0 && !receipt && (
            <ul aria-label={t("assistant.records.supplied")} className="min-w-0 space-y-3">
              {findings.map((f) => (
                <Evidence key={f.finding_id} tool={tool} finding={f} answer={response.text} />
              ))}
            </ul>
          )}
          {paged && (pages.length > 1 || response.next_cursor) && (
            <div className="flex flex-wrap gap-2">
              {pages.length > 1 && (
                <Button type="button" variant="secondary" disabled={loading || !runnable} onClick={() => void invoke(pages.slice(0, -1))}>
                  {t("assistant.records.previous")}
                </Button>
              )}
              {response.next_cursor && !repeatedPage && (
                <Button type="button" variant="secondary" disabled={loading || !runnable} onClick={() => void invoke([...pages, response.next_cursor ?? ""])}>
                  {t("assistant.records.next")}
                </Button>
              )}
            </div>
          )}
          {!!response.citations?.length && (
            <details>
              <summary className="cursor-pointer text-body font-medium">{t("assistant.design.references")}</summary>
              <ul className="mt-2 space-y-1">
                {Array.from(new Set(response.citations)).map((c) => (
                  <li className="break-all text-caption" key={c}>
                    {c}
                  </li>
                ))}
              </ul>
            </details>
          )}
        </section>
      )}
    </>
  );
}
