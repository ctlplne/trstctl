import type { Identity } from "@/lib/api";
import { translateNow } from "@/i18n/I18nProvider";

/** A36: why the last renewal did not complete, or what a running one waits for, in
 * plain words read from the control plane's own records. The detail's lifecycle actions
 * carry the one Retry renewal; this names what it retries. */
export function IdentityRenewalFailure({ identity }: { identity: Identity }) {
  const cause = identity.renewal_failure?.cause;
  if (!cause || (identity.status !== "renewal_failed" && identity.status !== "renewing")) return null;
  return (
    <p role="status" className="mt-2 rounded-md bg-muted px-3 py-2 text-xs font-medium text-foreground">
      {identity.status === "renewing" ? cause : translateNow("identities.lifecycle.renewalFailedCause", { cause })}
    </p>
  );
}
