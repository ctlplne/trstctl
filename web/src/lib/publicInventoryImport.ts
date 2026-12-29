import { rejectDuplicateImportJSONKeys } from "@/lib/importJSONKeys";
import type { useTranslation } from "@/i18n/I18nProvider";

export const inventoryFields = [
  "certificate_pem",
  "fingerprint_sha256",
  "common_name",
  "sans",
  "serial",
  "issuer",
  "not_after",
  "folder",
  "application",
  "owner_email",
  "owner_name",
  "renewal_managed",
  "renewal_window_days",
  "inventory_only",
  "cutover_approval_required",
  "certificate_status",
  "source_policy",
  "source_ca_account",
  "source_deployment_target",
  "key_algorithm",
  "endpoints",
] as const;

// Apply the same local checks before either preview sends an export to the service.
export function validatePublicInventory(content: string, t: ReturnType<typeof useTranslation>["t"]) {
  if (/-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/i.test(content)) throw new Error(t("certImport.private"));
  if (content.trimStart().startsWith("{")) {
    let envelope: unknown;
    try {
      envelope = JSON.parse(content.trimStart());
    } catch {
      throw new Error(t("certImport.invalidJSON"));
    }
    rejectDuplicateImportJSONKeys(content.trimStart(), t("certImport.invalidJSON"), t("certImport.duplicateJSON"));
    if (envelope && typeof envelope === "object" && "results" in envelope && Array.isArray(envelope.results)) {
      for (const record of envelope.results as unknown[]) {
        if (!record || typeof record !== "object") continue;
        const fields = record as Record<string, unknown>;
        if (["key", "key_passphrase", "enckey_base64"].some((key) => fields[key] != null && fields[key] !== "")) {
          throw new Error(t("certImport.private"));
        }
        const params = fields.dynamic_params;
        if (params != null && !(Array.isArray(params) && params.length === 0)) {
          throw new Error(t("certImport.managementParams"));
        }
      }
    }
  }
}
