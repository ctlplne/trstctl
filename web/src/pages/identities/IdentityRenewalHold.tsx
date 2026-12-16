import { useState } from "react";

import { api, type Identity } from "@/lib/api";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime as formatDateTimePolicy } from "@/i18n/format";
import { invalidateAppQueryKeys } from "@/lib/query";
import { apiProblemMessage } from "@/lib/apiProblem";
import { Button } from "@/components/ui/button";

/** B4-8: an operator rollback holds automatic renewal of the identity on that
 * target until an operator resumes it. The hold is shown per target with its
 * time and reason; resuming appends the audited identity.renewal_resumed event. */
export function IdentityRenewalHold({ identity }: { identity: Identity }) {
  const { t, locale, timeZone } = useTranslation();
  const [busy, setBusy] = useState<string | null>(null);
  type Pause = NonNullable<Identity["renewal_paused"]>[number];
  const [resumed, setResumed] = useState<Pause | null>(null);
  const [error, setError] = useState<string | null>(null);
  // The parent keys this view by identity. A refreshed list can clear the
  // last hold before the operator reads the acknowledgement. A later hold
  // for the same target supersedes it even if the reason hasn't changed.
  const holds = identity.renewal_paused ?? [];
  const current = resumed && holds.find((hold) => hold.target_id === resumed.target_id);
  if (current && current.paused_at !== resumed?.paused_at) {
    setResumed(null);
  }
  const pauses = current && current.paused_at === resumed?.paused_at ? holds.filter((hold) => hold !== current) : holds;
  const notice = resumed && (
    <p role="status" className="mt-2 text-sm text-status-success">
      <code className="break-all text-xs">{resumed.target_id}</code> {t("identities.renewal.resumed")}
    </p>
  );
  if (pauses.length === 0) return notice;

  const resume = async (pause: Pause) => {
    const targetID = pause.target_id;
    setBusy(targetID);
    setError(null);
    try {
      const updated = await api.resumeIdentityRenewal(identity.id, { target_id: targetID });
      if (
        updated.id !== identity.id ||
        updated.tenant_id !== identity.tenant_id ||
        !Array.isArray(updated.renewal_paused) ||
        updated.renewal_paused.some((hold) => !hold.target_id || hold.target_id === targetID)
      ) {
        setError(t("identities.renewal.unconfirmed"));
        return;
      }
      setResumed(pause);
      invalidateAppQueryKeys([["identity", identity.id], ["identities"]]);
    } catch (err) {
      setError(apiProblemMessage(err, t("identities.renewal.resume")));
    } finally {
      setBusy(null);
    }
  };

  return (
    <section aria-labelledby="identity-renewal-hold-heading" className="mt-4 rounded-md border border-status-warning/60 p-3">
      <h3 id="identity-renewal-hold-heading" className="font-semibold">
        {t("identities.renewal.pausedHeading")}
      </h3>
      <p className="mt-1 text-sm text-muted-foreground">{t("identities.renewal.pausedBody")}</p>
      <ul className="mt-2 grid gap-2">
        {pauses.map((pause) => (
          <li key={pause.target_id} className="flex flex-wrap items-center justify-between gap-2 text-sm">
            <span>
              <code className="break-all text-xs">{pause.target_id}</code>
              <span className="ms-2 text-muted-foreground">
                {t("identities.renewal.pausedSince", { at: formatDateTimePolicy(pause.paused_at, { locale, timeZone }), reason: pause.reason })}
              </span>
            </span>
            <Button type="button" variant="outline" size="sm" onClick={() => void resume(pause)} disabled={busy !== null} loading={busy === pause.target_id}>
              {t("identities.renewal.resume")}
            </Button>
          </li>
        ))}
      </ul>
      {notice}
      {error && (
        <p role="alert" className="mt-2 text-sm text-destructive">
          {error}
        </p>
      )}
    </section>
  );
}
