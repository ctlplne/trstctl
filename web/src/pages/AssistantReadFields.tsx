import { useTranslation } from "@/i18n/I18nProvider";
import type { MCPFinding } from "@/lib/api-types.gen";

// Show only fields published for this precise tool and record type.
// Unexpected attributes and fields from other projections stay hidden.
const projections = [
  { kind: "certificate_key", tools: ["crypto_inventory", "rest_list_cbom_assets"], fields: ["evidence", "algorithm", "key_bits"] },
  {
    kind: "crypto_asset",
    tools: ["crypto_inventory", "rest_list_cbom_assets"],
    fields: ["algorithm", "key_bits", "location", "library", "strength", "quantum_vulnerable", "out_of_policy", "migration_target", "migration_standard"],
  },
  {
    kind: "tenant_setup",
    tools: ["rest_get_tenant_setup_checklist"],
    fields: [
      "organization_named",
      "guide_complete",
      "first_workload_certificate",
      "key_backup_confirmed",
      "agent_seen",
      "ca_configured",
      "second_administrator",
      "identity_provider_configured",
    ],
  },
  { kind: "key_generation", tools: ["rest_get_control_plane_keygen"], fields: ["decided", "control_plane_identities"] },
  {
    kind: "single_operator",
    tools: ["rest_get_single_operator"],
    fields: ["available", "sole_operator_standing", "zero_trust_approval", "secret_change_approval_required"],
  },
  { kind: "expiry_coverage", tools: ["rest_get_expiry_coverage"], fields: ["responder_id", "revision"] },
  { kind: "issuer", tools: ["rest_list_issuers", "rest_get_issuer"], fields: ["internal", "chainless"] },
  { kind: "issuance_choice", tools: ["rest_list_issuance_request_issuers"], fields: ["id", "type", "availability"] },
  { kind: "ca_authority", tools: ["rest_list_ca_authorities"], fields: ["common_name", "parent_id", "expiry_unknown", "validity_compressed"] },
  {
    kind: "issuer_capability",
    tools: ["rest_list_issuer_capabilities"],
    fields: ["discover", "issue", "issue_proven", "renew", "revoke", "key_handling", "validation", "unattended_dv", "revoke_note", "unattended_dv_note"],
  },
  {
    kind: "access_change",
    tools: ["rest_list_access_change_requests", "rest_get_access_change_request"],
    fields: ["request_id", "requested_action", "approval_count", "required_approvals"],
  },
  { kind: "rehearsal_scenario", tools: ["rest_list_rehearsal_scenarios", "rest_get_rehearsal_scenario"], fields: ["scenario_id", "revision"] },
  {
    kind: "rehearsal_run",
    tools: ["rest_list_rehearsal_runs", "rest_get_rehearsal_run"],
    fields: ["scenario_id", "run_id", "scenario_revision", "mode", "verdict"],
  },
] as const;

function evidenceLabel(value: string) {
  switch (value) {
    case "verified_leaf":
      return "assistant.records.verifiedLeaf";
    case "metadata_only":
      return "assistant.records.metadataOnly";
    case "unverified_leaf":
      return "assistant.records.unverifiedLeaf";
    default:
      return "assistant.records.unknownLeaf";
  }
}

export function AssistantReadFields({ tool, finding }: { tool: string; finding: MCPFinding }) {
  const { t } = useTranslation();
  const projection = projections.find((p) => p.kind === finding.kind && p.tools.some((name) => name === tool));
  const attrs = finding.attributes;
  if (!projection || !attrs) return null;
  return projection.fields.map((field) => {
    const value = attrs[field];
    if (typeof value !== "string" || !value) return null;
    if (projection.kind === "certificate_key" && field !== "evidence" && attrs.evidence !== "verified_leaf") return null;
    const display =
      field === "evidence"
        ? t(evidenceLabel(value))
        : value === "true"
          ? t("assistant.records.positive")
          : value === "false"
            ? t("assistant.records.negative")
            : value;
    const label = field === "decided" ? "decisionPresent" : field === "algorithm" && projection.kind === "crypto_asset" ? "scanAlgorithm" : field;
    return (
      <div className="min-w-0" key={field}>
        <dt className="text-caption text-muted-foreground">{t(`assistant.records.${label}`)}</dt>
        <dd className="break-all text-body">{display}</dd>
      </div>
    );
  });
}
