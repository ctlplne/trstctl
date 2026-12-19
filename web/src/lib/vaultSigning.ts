import { translateNow } from "@/i18n/I18nProvider";

// Only the service's closed categories select advice. Never interpolate
// a receiver response, token, path or unrecognized category into instructions.
export function externalSigningGuidance(code?: string) {
  if (code === "external_ca_profile_refused") return translateNow("request.signedProfileRefused");
  return vaultSigningGuidance(code);
}

// Only a Vault observation may expose Vault-specific reconciliation controls.
export function vaultSigningGuidance(code?: string) {
  switch (code) {
    case "external_ca_vault_request_refused":
      return translateNow("request.vault.refused");
    case "external_ca_vault_access_denied":
      return translateNow("request.vault.denied");
    case "external_ca_vault_route_missing":
      return translateNow("request.vault.route");
    case "external_ca_vault_result_unconfirmed":
      return translateNow("request.vault.unknown");
    default:
      return null;
  }
}
