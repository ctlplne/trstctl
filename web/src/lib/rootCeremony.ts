import type { CACeremonyStartRequest } from "./api-types.gen";

export const rootCeremonySpec: NonNullable<CACeremonyStartRequest["spec"]> = {
  common_name: "Trust Root CA",
  max_path_len: 1,
  signature_algorithm: "ECDSA-P256",
  ttl_seconds: 315_360_000,
};
export const rootCeremonyRequest = {
  operation: "create_root" as const,
  threshold: 2,
  spec: rootCeremonySpec,
};

/** Approvals a console ceremony asks for besides its opener. The tenant's only
 * operator, with single-operator mode on, approves alone with the marked
 * approval; everyone else asks for two. The server still enforces its own
 * floor, which regulated governance raises to two. */
export function ceremonyThreshold(soleOperator: boolean): number {
  return soleOperator ? 1 : 2;
}

/** The wizard's and the CA page's root ceremony for this operator. */
export function rootCeremonyRequestFor(soleOperator: boolean) {
  return { ...rootCeremonyRequest, threshold: ceremonyThreshold(soleOperator) };
}
