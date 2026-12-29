import { TestCAConnection } from "@/components/certs/TestCAConnection";
import type { Identity } from "@/lib/api";
import { translateNow } from "@/i18n/I18nProvider";

/** A36: why the last renewal did not complete, or what a running one waits for, in
 * plain words read from the control plane's own records. The detail's lifecycle actions
 * carry the one Retry renewal; this names what it retries. */
export function IdentityRenewalFailure({ identity }: { identity: Identity }) {
  // Nothing can carry out a renewal: say that first, with the way out.
  if (identity.renewal_blocked) {
    return (
      <p role="status" className="mt-2 rounded-md border border-status-warning/40 bg-status-warning/10 px-3 py-2 text-xs font-medium text-foreground">
        {translateNow("identities.lifecycle.renewalBlocked", { reason: identity.renewal_blocked })}
      </p>
    );
  }
  const cause = identity.renewal_failure?.cause;
  if (!cause || (identity.status !== "renewal_failed" && identity.status !== "renewing")) return null;
  // The installation that the outage stopped carries the test itself.
  const testHere = identity.install_refusal?.unavailable_ca ? undefined : identity.renewal_failure?.unavailable_ca;
  return (
    <div className="mt-2 grid justify-items-start gap-2">
      <p role="status" className="rounded-md bg-muted px-3 py-2 text-xs font-medium text-foreground">
        {identity.status === "renewing" ? cause : translateNow("identities.lifecycle.renewalFailedCause", { cause })}
      </p>
      <TestCAConnection authority={testHere} />
    </div>
  );
}
