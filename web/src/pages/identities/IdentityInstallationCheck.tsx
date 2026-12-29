import type { Identity } from "@/lib/api";
import { translateNow } from "@/i18n/I18nProvider";

/** Says that the installed certificate has not been found at its listener yet: what was
 * installed, where trstctl looked, what it saw and what to do. Renewals go on. */
export function IdentityInstallationCheck({ identity }: { identity: Identity }) {
  const check = identity.installation_check;
  if (!check) return null;
  if (!check.destination) {
    return (
      <p role="status" className="mt-2 rounded-md bg-muted px-3 py-2 text-xs font-medium text-foreground">
        {translateNow("identities.installationCheck.unnamed")}
      </p>
    );
  }
  const address = check.address ?? "";
  const seen =
    check.found === "unreachable"
      ? translateNow("identities.installationCheck.unreachable", { address })
      : check.found === "another_certificate"
        ? translateNow("identities.installationCheck.other", { address })
        : translateNow("identities.installationCheck.notChecked");
  return (
    <p role="status" className="mt-2 rounded-md bg-muted px-3 py-2 text-xs font-medium text-foreground">
      {translateNow("identities.installationCheck.installed", { destination: check.destination })} {seen} {translateNow("identities.installationCheck.next")}
    </p>
  );
}
