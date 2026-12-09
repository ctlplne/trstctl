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
