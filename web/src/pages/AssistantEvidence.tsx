import { Link } from "react-router-dom";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import type { MCPFinding, MCPToolCall } from "@/lib/api-types.gen";
import { projectSlug } from "./AssistantProjectPreview";

export const initialEvidence = { value: "", review: "", status: "" };
type Inputs = typeof initialEvidence;
const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i;
const ownerUUID = (value: string) => uuid.test(value) && value !== "00000000-0000-0000-0000-000000000000";
const statuses = ["pending", "approved", "denied", "expired", "superseded", "consumed"] as const;

// A saved application review has an event identifier. It need not be a UUID.
function validID(value: string, limit: number) {
  return (
    !!value && value.trim() === value && !/[\r\n]/.test(value) && !value.includes(String.fromCharCode(0)) && new TextEncoder().encode(value).length <= limit
  );
}

function auditSequence(value: string) {
  return /^[1-9]\d{0,19}$/.test(value) && (value.length < 20 || value <= "18446744073709551615");
}
function auditTypes(value: string) {
  return validID(value, 512) && value.split(",").every((v) => /^[a-zA-Z][a-zA-Z0-9._-]*$/.test(v.trim()));
}

export function evidenceArgs(tool: string, f: Inputs, cursor = ""): MCPToolCall | null {
  const id = f.value.toLowerCase();
  switch (tool) {
    case "rest_get_connector_target":
    case "rest_list_verification_address_suggestions":
      return ownerUUID(id) ? { path_params: { id } } : null;
    case "rest_list_agents":
      if (f.value && (!validID(f.value, 512) || cursor)) return null;
      return { query: { limit: "20", ...(f.value ? { name: f.value } : {}), ...(cursor ? { cursor } : {}) } };
    case "rest_search_audit":
      if (cursor || (f.review && !auditSequence(f.review)) || (f.value && !auditTypes(f.value))) return null;
      return { query: { limit: "50", window: "latest", ...(f.review ? { as_of: f.review } : {}), ...(f.value ? { type: f.value } : {}) } };
    case "rest_get_certificate_health":
    case "rest_list_crl_distributions":
    case "rest_list_ownership_attribution":
      return {};
    case "rest_get_secret_project":
      return projectSlug.test(f.value) ? { path_params: { project: f.value } } : null;
    case "rest_get_identity_revocation_report":
      return uuid.test(id) ? { path_params: { id } } : null;
    case "rest_list_owner_remediation_actions":
      return !id ? {} : ownerUUID(id) ? { query: { owner_id: id } } : null;
    case "rest_get_application_estate":
      if (!validID(f.value, 512) || (f.review && !validID(f.review, 128))) return null;
      return { query: { application_id: f.value, ...(f.review ? { review_id: f.review } : {}) } };
    case "rest_list_connector_targets":
      return { query: { limit: "20", ...(cursor ? { cursor } : {}) } };
    case "rest_list_approval_requests":
      if (f.status && !statuses.some((s) => s === f.status)) return null;
      return { query: { limit: "20", ...(f.status ? { status: f.status } : {}), ...(cursor ? { cursor } : {}) } };
    default:
      return null;
  }
}

export function EvidenceSelectors({
  tool,
  fields: f,
  loading,
  onChange,
}: {
  tool: string;
  fields: Inputs;
  loading: boolean;
  onChange: (fields: Inputs) => void;
}) {
  const { t } = useTranslation();
  const input = (key: "value" | "review", label: MessageKey, required: boolean, hint?: MessageKey, error?: MessageKey) => (
    <Field label={t(label)} required={required} description={hint && t(hint)} error={error && t(error)}>
      {(control) => (
        <Input
          {...control}
          type="text"
          required={required}
          disabled={loading}
          autoComplete="off"
          value={f[key]}
          onChange={(event) => onChange({ ...f, [key]: event.target.value })}
        />
      )}
    </Field>
  );
  switch (tool) {
    case "rest_get_connector_target":
    case "rest_list_verification_address_suggestions":
      return input(
        "value",
        "assistant.evidence.target_id",
        true,
        undefined,
        f.value && !ownerUUID(f.value.toLowerCase()) ? "assistant.evidence.idError" : undefined,
      );
    case "rest_list_agents":
      return input("value", "assistant.evidence.agentName", false, undefined, f.value && !validID(f.value, 512) ? "assistant.evidence.agentError" : undefined);
    case "rest_search_audit":
      return (
        <>
          {input("value", "assistant.evidence.types", false, undefined, f.value && !auditTypes(f.value) ? "assistant.evidence.typeError" : undefined)}
          {input("review", "assistant.evidence.through", false, undefined, f.review && !auditSequence(f.review) ? "assistant.evidence.numberError" : undefined)}
        </>
      );
    case "rest_get_application_estate":
      return (
        <>
          {input("value", "posture.estate.id", true, undefined, f.value && !validID(f.value, 512) ? "assistant.evidence.selectorError" : undefined)}
          {input(
            "review",
            "assistant.evidence.reviewInput",
            false,
            "assistant.evidence.reviewHint",
            f.review && !validID(f.review, 128) ? "assistant.evidence.selectorError" : undefined,
          )}
        </>
      );
    case "rest_get_secret_project":
      return input("value", "assistant.project.slug", true, "assistant.project.slugHint");
    case "rest_get_identity_revocation_report":
      return input(
        "value",
        "assistant.records.identity",
        true,
        "assistant.evidence.idHint",
        f.value && !uuid.test(f.value) ? "assistant.evidence.idError" : undefined,
      );
    case "rest_list_owner_remediation_actions":
      return input(
        "value",
        "assistant.records.owner",
        false,
        "assistant.evidence.ownerHint",
        f.value && !ownerUUID(f.value) ? "assistant.evidence.idError" : undefined,
      );
    case "rest_list_approval_requests":
      return (
        <Field label={t("assistant.evidence.access")}>
          {(control) => (
            <Select {...control} value={f.status} disabled={loading} onChange={(event) => onChange({ ...f, status: event.target.value })}>
              <option value="">{t("assistant.records.any")}</option>
              {statuses.map((s) => (
                <option key={s} value={s}>
                  {t(`assistant.evidence.state_${s}`)}
                </option>
              ))}
            </Select>
          )}
        </Field>
      );
    default:
      return null;
  }
}

// The same field name can appear in unrelated tools. Select the tool and
// finding kind together, then read only their documented attributes.
const records = [
  { tool: "rest_list_connector_targets", kind: "deployment_target", fields: ["target_id", "connector", "enabled"] },
  {
    tool: "rest_get_connector_target",
    kind: "deployment_target",
    fields: ["target_id", "connector", "enabled", "rollback_model", "rollback_ready", "paused_identities"],
  },
  { tool: "rest_list_verification_address_suggestions", kind: "target_verification", fields: ["target_id", "configured", "suggestion_count"] },
  { tool: "rest_list_agents", kind: "agent_presence", fields: ["agent_id", "state", "observed_at"] },
  { tool: "rest_search_audit", kind: "audit_event", fields: ["sequence", "event_type", "observed_at"] },
  {
    tool: "rest_get_certificate_health",
    kind: "certificate_health",
    fields: [
      "as_of",
      "health",
      "total",
      "active",
      "revoked",
      "superseded",
      "expected_ephemeral",
      "expired",
      "unknown_expiry_count",
      "expiring_7d",
      "expiring_30d",
      "expiring_90d",
      "expiring_180d",
      "expiring_1y",
      "expiring_2y",
      "expiring_3y",
    ],
  },
  {
    tool: "rest_list_crl_distributions",
    kind: "crl_distribution",
    fields: ["ca_id", "full_number", "this_update", "next_update", "revoked_count", "shard_count"],
  },
  {
    tool: "rest_get_identity_revocation_report",
    kind: "revoked_certificate",
    fields: [
      "identity_id",
      "certificate_id",
      "revoked_at",
      "ca_status",
      "ca_status_at",
      "deployed_material",
      "deployed_material_at",
      "new_connections",
      "new_connections_at",
      "existing_sessions",
      "existing_sessions_at",
    ],
  },
  {
    tool: "rest_get_secret_project",
    kind: "secret_project_summary",
    fields: ["environments", "hidden_environments", "capped_environments", "visible_secrets", "visible_without_owner"],
  },
  {
    tool: "rest_get_application_estate",
    kind: "application_estate",
    fields: ["identities", "catalog_state", "review_id", "active_review_id", "expected_services", "covered_services", "gaps"],
  },
  {
    tool: "rest_get_application_estate",
    kind: "application_member",
    fields: ["identity_id", "owner_id", "backend_state", "backend_direction", "backend_expected", "backend_verified", "backend_as_of"],
  },
  {
    tool: "rest_list_ownership_attribution",
    kind: "ownership_attribution",
    fields: ["total", "attributed", "orphaned", "unresolved_references", "from_metadata", "human_owner", "team", "service", "workload", "vendor"],
  },
  {
    tool: "rest_list_owner_remediation_actions",
    kind: "owner_remediation",
    fields: ["owner_id", "total", "open", "accepted", "open_critical", "critical", "high", "medium", "low"],
  },
  {
    tool: "rest_list_approval_requests",
    kind: "operation_approval",
    fields: ["request_id", "resource_kind", "action", "status", "approval_count", "required_approvals", "created_at", "expires_at"],
  },
] as const;

const labels = {
  connector: "assistant.evidence.connectorFamily",
  enabled: "assistant.evidence.enabledTarget",
  rollback_model: "assistant.evidence.recoveryMethod",
  rollback_ready: "assistant.evidence.rollbackReady",
  paused_identities: "assistant.evidence.renewalPauses",
  target_id: "assistant.evidence.target_id",
  configured: "assistant.evidence.configured",
  suggestion_count: "assistant.evidence.suggestion_count",
  agent_id: "assistant.evidence.agent_id",
  state: "assistant.evidence.connection",
  sequence: "assistant.evidence.sequence",
  event_type: "assistant.evidence.event_type",
  observed_at: "assistant.evidence.observed_at",
  ca_id: "assistant.evidence.ca_id",
  full_number: "assistant.evidence.full_number",
  this_update: "assistant.evidence.this_update",
  next_update: "assistant.evidence.next_update",
  revoked_count: "assistant.evidence.revoked_count",
  shard_count: "assistant.evidence.shard_count",
  as_of: "assistant.evidence.as_of",
  health: "assistant.evidence.health",
  total: "assistant.evidence.total",
  active: "assistant.evidence.active",
  revoked: "assistant.evidence.revoked",
  superseded: "assistant.evidence.superseded",
  expected_ephemeral: "assistant.evidence.expected_ephemeral",
  expired: "assistant.evidence.expired",
  unknown_expiry_count: "assistant.evidence.unknown_expiry_count",
  expiring_7d: "assistant.evidence.expiring_7d",
  expiring_30d: "assistant.evidence.expiring_30d",
  expiring_90d: "assistant.evidence.expiring_90d",
  expiring_180d: "assistant.evidence.expiring_180d",
  expiring_1y: "assistant.evidence.expiring_1y",
  expiring_2y: "assistant.evidence.expiring_2y",
  expiring_3y: "assistant.evidence.expiring_3y",
  identity_id: "assistant.records.identity",
  certificate_id: "assistant.records.certificateId",
  revoked_at: "assistant.evidence.revoked_at",
  ca_status: "assistant.evidence.ca_status",
  ca_status_at: "assistant.evidence.ca_status_at",
  deployed_material: "assistant.evidence.deployed_material",
  deployed_material_at: "assistant.evidence.deployed_material_at",
  new_connections: "assistant.evidence.new_connections",
  new_connections_at: "assistant.evidence.new_connections_at",
  existing_sessions: "assistant.evidence.existing_sessions",
  existing_sessions_at: "assistant.evidence.existing_sessions_at",
  environments: "assistant.evidence.environments",
  hidden_environments: "assistant.evidence.hidden_environments",
  capped_environments: "assistant.evidence.capped_environments",
  visible_secrets: "assistant.evidence.visible_secrets",
  visible_without_owner: "assistant.evidence.visible_without_owner",
  identities: "assistant.evidence.identities",
  catalog_state: "assistant.evidence.catalog_state",
  review_id: "assistant.evidence.review_id",
  active_review_id: "assistant.evidence.active_review_id",
  expected_services: "assistant.evidence.expected_services",
  covered_services: "assistant.evidence.covered_services",
  gaps: "assistant.evidence.gaps",
  owner_id: "assistant.records.owner",
  backend_state: "assistant.records.backendState",
  backend_direction: "assistant.records.backendDirection",
  backend_expected: "assistant.records.backendExpected",
  backend_verified: "assistant.records.backendVerified",
  backend_as_of: "assistant.records.backendAsOf",
  attributed: "assistant.evidence.attributed",
  orphaned: "assistant.evidence.orphaned",
  unresolved_references: "assistant.evidence.unresolved_references",
  from_metadata: "assistant.evidence.from_metadata",
  human_owner: "assistant.evidence.human_owner",
  team: "assistant.evidence.team",
  service: "assistant.evidence.service",
  workload: "assistant.evidence.workload",
  vendor: "assistant.evidence.vendor",
  open: "assistant.evidence.open",
  accepted: "assistant.evidence.accepted",
  open_critical: "assistant.evidence.open_critical",
  critical: "assistant.evidence.critical",
  high: "assistant.evidence.high",
  medium: "assistant.evidence.medium",
  low: "assistant.evidence.low",
  request_id: "assistant.records.requestId",
  resource_kind: "assistant.evidence.resource_kind",
  action: "assistant.evidence.action",
  status: "assistant.records.status",
  approval_count: "assistant.records.approval_count",
  required_approvals: "assistant.records.required_approvals",
  created_at: "assistant.records.created",
  expires_at: "assistant.records.expires",
} as const satisfies Record<string, MessageKey>;
const revocation = ["confirmed", "pending", "failed", "not_observed"] as const;
const coverage = ["unreviewed", "unknown", "verified", "rolled_back", "open"] as const;
const states = {
  state: ["online", "stale", "unreported", "offboarded", "clock_skew"],
  status: statuses,
  ca_status: revocation,
  deployed_material: revocation,
  new_connections: revocation,
  existing_sessions: revocation,
  catalog_state: coverage,
  backend_state: coverage,
  backend_direction: ["replace", "rollback"],
  health: ["critical", "warning", "ok"],
} as const;

export function EvidenceFields({ tool, finding, canReadIdentity }: { tool: string; finding: MCPFinding; canReadIdentity: boolean }) {
  const { t } = useTranslation();
  const row = records.find((r) => r.tool === tool && r.kind === finding.kind);
  if (!row) return null;
  const display = (field: keyof typeof labels, value: unknown) => {
    const unknown = t("assistant.evidence.state_unknown");
    if (typeof value !== "string" || !value) return unknown;
    if (Object.prototype.hasOwnProperty.call(states, field)) {
      const known = states[field as keyof typeof states].find((item) => item === value);
      return known ? t(`assistant.evidence.state_${known}`) : unknown;
    }
    if (field === "connector") return /^[a-z][a-z0-9_-]{0,63}$/.test(value) ? value : unknown;
    if (field === "rollback_model") {
      if (value === "host") return t("assistant.evidence.hostAgent");
      if (value === "re-bind") return t("assistant.evidence.rebind");
      if (value === "none") return t("assistant.evidence.noRollback");
      return unknown;
    }
    if (field === "enabled" || field === "rollback_ready" || field === "configured")
      return value === "true" ? t("assistant.evidence.yes") : value === "false" ? t("assistant.evidence.no") : unknown;
    if (field === "sequence") return auditSequence(value) ? value : unknown;
    if (field === "event_type") return /^[a-zA-Z][a-zA-Z0-9._-]{0,127}$/.test(value) ? value : unknown;
    if (field === "review_id" || field === "active_review_id") return validID(value, 128) ? value : unknown;
    if (field.endsWith("_id")) return uuid.test(value) ? value : unknown;
    if (field === "full_number" || field === "shard_count") return /^[1-9]\d{0,18}$/.test(value) ? value : unknown;
    if (field.endsWith("_at") || field.endsWith("as_of") || field === "this_update" || field === "next_update") {
      return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(value) && Number.isFinite(Date.parse(value)) ? value : unknown;
    }
    if (field === "action" || field === "resource_kind") return /^[a-z][a-z0-9_]{0,95}$/.test(value) ? value.replaceAll("_", " ") : unknown;
    return /^(?:0|[1-9]\d{0,18})$/.test(value) ? value : unknown;
  };
  return row.fields.map((field) => {
    const value = field === "observed_at" ? finding.observed_at : finding.attributes?.[field];
    // Missing observations are not a measured zero or a healthy system.
    if (
      value === undefined &&
      field !== "expected_services" &&
      !["crl_distribution", "agent_presence", "audit_event", "target_verification", "deployment_target"].includes(row.kind)
    )
      return null;
    return (
      <div key={field} className="min-w-0">
        <dt className="text-caption text-muted-foreground">{t(labels[field])}</dt>
        <dd className="break-all text-body">
          {display(field, value)}
          {field === "identity_id" && canReadIdentity && typeof value === "string" && uuid.test(value) && (
            <Link className="block w-fit break-words text-primary underline" to={`/identities?identity=${encodeURIComponent(value)}`}>
              {t("assistant.records.applicationOpen")}
            </Link>
          )}
        </dd>
      </div>
    );
  });
}
