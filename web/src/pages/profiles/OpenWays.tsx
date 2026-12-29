// SPDX-License-Identifier: BUSL-1.1

import { useState } from "react";
import { ErrorState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type Profile } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";

/** For a rule from an earlier release that needs approval: who else gets its names alone, and
 * the one change that closes it. The change is reviewed like any other. */
export function OpenWays({ rule, canWrite, onSaved }: { rule: Profile; canWrite: boolean; onSaved: (approvalID?: string) => void }) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!rule.open_ways?.length) return null;
  const { allowed_dns_suffixes, allowed_ip_cidrs, allowed_email_domains, allowed_uri_prefixes, allowed_subject_names } = rule.spec ?? {};
  const saysItsNames = [allowed_dns_suffixes, allowed_ip_cidrs, allowed_email_domains, allowed_uri_prefixes, allowed_subject_names].some(
    (names) => Array.isArray(names) && names.length > 0,
  );

  async function protect() {
    setBusy(true);
    setError(null);
    try {
      const result = await api.createProfile({
        name: rule.name,
        spec: { ...rule.spec, approval_covers: "names" },
        expected_active_version: rule.version,
      });
      onSaved("approval_id" in result ? result.approval_id : undefined);
    } catch (err) {
      setError(apiProblemMessage(err, t("profiles.openWays.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-label={t("profiles.openWays.heading", { name: rule.name })} className="ui-panel grid min-w-0 gap-2 p-comfortable text-sm">
      <h2 className="font-semibold">{t("profiles.openWays.heading", { name: rule.name })}</h2>
      <ul className="list-disc space-y-1 ps-5">
        {rule.open_ways.map((way) => (
          <li key={way} className="wrap-anywhere">
            {way}
          </li>
        ))}
      </ul>
      {error ? <ErrorState title={t("profiles.openWays.failed")}>{error}</ErrorState> : null}
      {saysItsNames ? (
        <Button type="button" size="sm" className="w-fit" disabled={!canWrite || busy} onClick={() => void protect()}>
          {t("profiles.openWays.close")}
        </Button>
      ) : null}
    </section>
  );
}
