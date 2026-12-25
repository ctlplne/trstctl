import { translateNow } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";

/**
 * The closed sets of the API, in the words of the message catalog. A value a
 * newer server sends that is not listed here is shown exactly as it came, never
 * as an empty cell. Screens that need the exact value (details, copy buttons)
 * keep showing the raw one.
 */
export const plainValueSets = {
  ownerStatus: ["owned", "subject_bound", "orphaned", "owned_metadata", "ownerless"],
  findingType: [
    "dormant_activity",
    "excessive_scope",
    "insecure_deployment",
    "insecure_transport",
    "internet_exposed",
    "long_lived_credential",
    "missing_network_policy",
    "new_source",
    "no_expiry",
    "orphaned_nhi",
    "public_callback",
    "rotation_overdue",
    "stale_activity",
    "static_credential",
    "unused_no_activity",
    "usage_driven_scope_delta",
    "weak_authentication",
    "wildcard_or_admin_grant",
    "wildcard_reachability",
  ],
  identityKind: [
    "x509_certificate",
    "certificate",
    "ssh_key",
    "private_key",
    "secret",
    "token",
    "api_token",
    "api_key",
    "agent",
    "workload_identity",
    "service_account",
    "oauth_app",
    "oauth_grant",
    "privileged_account",
  ],
  nhiSource: [
    "discovery_finding",
    "discovery",
    "access_api_token",
    "agent_fleet",
    "certificate_inventory",
    "identity",
    "machine_login",
    "pam_target",
    "managed_identity",
  ],
  storageClass: ["locked_memory", "sealed_store", "file", "os_store", "pkcs11", "device_bound", "service", "kubernetes_secret", "appliance"],
  approvalStatus: ["pending", "approved", "denied", "expired", "superseded", "consumed", "withdrawn"],
  rotationState: ["reviewed", "awaiting_approval", "queued", "executing", "delivered", "verified", "failed", "uncertain", "recovered"],
} as const;

export type PlainValueSet = keyof typeof plainValueSets;

/** plainValue names a value of a closed set in words; an unlisted value comes back unchanged. */
export function plainValue(set: PlainValueSet, value: string | undefined | null): string {
  if (!value) return "";
  return (plainValueSets[set] as readonly string[]).includes(value) ? translateNow(`plain.${set}.${value}` as MessageKey) : value;
}

/** plainValueList names each value of a list and joins them. */
export function plainValueList(set: PlainValueSet, values: readonly string[] | undefined | null): string {
  return (values ?? []).map((value) => plainValue(set, value)).join(", ");
}

/**
 * plainCapability turns the identifier a server sends for a feature into a
 * label a person can read. Internal numbers such as CAP-POST-02 give nothing
 * to read, so they return an empty string and the caller leaves the tag out.
 */
export function plainCapability(value: string | undefined | null): string {
  if (!value || /^CAP-[A-Z0-9]+(?:-\d+)?$/.test(value)) return "";
  return value.replace(/_/g, " ");
}

/** plainAge says how long ago something happened or how long something has gone unused. */
export function plainDays(days: number): string {
  if (days <= 0) return translateNow("plain.age.today");
  if (days === 1) return translateNow("plain.age.oneDay");
  if (days < 60) return translateNow("plain.age.days", { count: days });
  if (days < 730) return translateNow("plain.age.months", { count: Math.round(days / 30) });
  return translateNow("plain.age.years", { count: Math.round(days / 365) });
}
