import type { CACeremonyStartRequest } from "./api-types.gen";

export const rootCeremonySpec: NonNullable<CACeremonyStartRequest["spec"]> = {
  common_name: "Trust Root CA",
  max_path_len: 1,
  signature_algorithm: "ECDSA-P256",
  ttl_seconds: 315_360_000,
};
/** A CA ceremony's approval count left to the server: it applies its floor, one
 * approver besides the opener (the two-person way) unless regulated governance
 * or ca.ceremony_min_approvals raises it. In single-operator mode the only
 * operator's marked approval meets a floor of one. */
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
