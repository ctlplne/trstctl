import type { I18nContextValue } from "@/i18n/I18nProvider";
import type { CACeremonyStartRequest, CAKeyCeremony } from "./api-types.gen";

export const rootCeremonySpec: NonNullable<CACeremonyStartRequest["spec"]> = {
  common_name: "Trust Root CA",
  max_path_len: 1,
  signature_algorithm: "ECDSA-P256",
  ttl_seconds: 315_360_000,
};
/** A CA ceremony's approval count left to the server: it applies its floor, one
 * approver besides the opener (the two-person way) unless regulated governance
 * or ca.ceremony_min_approvals raises it. In single-operator mode the only
 * operator's marked approval can satisfy the entire threshold. */
export const CEREMONY_SERVER_FLOOR = 0;

export const rootCeremonyRequest = {
  operation: "create_root" as const,
  threshold: CEREMONY_SERVER_FLOOR,
  spec: rootCeremonySpec,
};

/** The state a person reads for a ceremony: one that has all its approvals is approved, and waits only for the authority to be created. */
export function ceremonyStatusText(ceremony: { status: string; approvals: number; threshold: number }): string {
  return ceremony.status === "pending" && ceremony.approvals >= ceremony.threshold ? "approved" : ceremony.status;
}

type CeremonyApprovals = Pick<CAKeyCeremony, "approvals" | "threshold" | "recorded_approvals" | "sole_operator">;

/** The server credits a sole approval toward the entire threshold. Only the recorded count
 * represents custodians. Older servers supply just the ordinary progress fields. */
export function ceremonyApprovalText(
  t: I18nContextValue["t"],
  ceremony: CeremonyApprovals,
  format: "inline" | "panel" | "setup" | "offline" | "breakglass" | "ratio" = "inline",
): string {
  const { recorded_approvals, approvals, threshold, sole_operator } = ceremony;
  if (sole_operator) {
    return recorded_approvals == null
      ? t("caHierarchy.ceremony.singleOperatorUnknown", { threshold })
      : t("caHierarchy.ceremony.singleOperator", { count: recorded_approvals, threshold });
  }
  if (recorded_approvals != null && recorded_approvals !== approvals) {
    return t("caHierarchy.ceremony.retainedApprovals", { count: recorded_approvals, approvals, threshold });
  }
  const count = recorded_approvals ?? approvals;
  switch (format) {
    case "ratio":
      return `${count}/${threshold}`;
    case "panel":
      return t("caHierarchy.ceremony.approvalFraction", { count, threshold });
    case "setup":
      return t("wizard.authority.approvalCount", { count, threshold });
    case "offline":
      return t("caHierarchy.ceremony.offlineProgress", { count, threshold });
    case "breakglass":
      return t("breakglass.ceremony.progress", { approvals: count, threshold });
    default:
      return t("source.value1.of.value2.approvals.cb7e517061", { value1: count, value2: threshold });
  }
}
