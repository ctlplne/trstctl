import type { Identity } from "@/lib/api-types.gen";

/** Why a certificate is not at its destination, and what happens next. */
export type IdentityInstallRefusal = NonNullable<Identity["install_refusal"]>;
