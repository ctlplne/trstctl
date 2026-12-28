// SPDX-License-Identifier: LicenseRef-trstctl-EE
/* eslint-disable jsx-a11y/no-noninteractive-tabindex -- The named table region needs keyboard focus for horizontal scrolling. */

import { useCallback, useId, useState, type ReactNode } from "react";
import { ErrorState } from "@/components/StatePrimitives";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime } from "@/i18n/format";
import type { ADCSReach } from "@/lib/api-types.gen";

export function message(err: unknown): string {
  const text = err instanceof Error ? err.message : String(err);
  try {
    const problem = JSON.parse(text) as { detail?: string };
    return problem.detail ?? text;
  } catch {
    return text;
  }
}

/** useAct runs one change at a time and keeps its failure or its result. */
export function useAct() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const run = useCallback(async (change: () => Promise<string | void>) => {
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      setDone((await change()) ?? null);
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, done, run };
}

export function Outcome({ error, done }: { error: string | null; done?: string | null }) {
  const { t } = useTranslation();
  return (
    <>
      {error ? <ErrorState title={t("adcsForests.failed")}>{error}</ErrorState> : null}
      {done ? (
        <p role="status" className="text-sm">
          {done}
        </p>
      ) : null}
    </>
  );
}

export function Field({ label, children }: { label: string; children: (id: string) => ReactNode }) {
  const id = useId();
  return (
    <div className="grid gap-1 text-sm">
      <label htmlFor={id}>{label}</label>
      {children(id)}
    </div>
  );
}

/** useAt writes a time in the person's language and time zone. */
export function useAt() {
  const { locale, timeZone, t } = useTranslation();
  return useCallback((value?: string) => (value ? formatDateTime(value, { locale, timeZone }) : t("adcsForests.never")), [locale, timeZone, t]);
}

/** ReachLine says whether a forest is known now, or unknown since when and why. */
export function ReachLine({ reach }: { reach: ADCSReach }) {
  const { t } = useTranslation();
  const at = useAt();
  if (reach.known) return <p className="text-sm">{t("adcsForests.known", { time: at(reach.as_of) })}</p>;
  return (
    <p className="text-sm text-destructive">
      {t("adcsForests.unknown", { time: at(reach.since) })} {reach.why} {reach.as_of ? t("adcsForests.lastRead", { time: at(reach.as_of) }) : null}
    </p>
  );
}

export function Scroll({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="overflow-auto" tabIndex={0} role="region" aria-label={label}>
      <table className="ui-table">
        <caption className="sr-only">{label}</caption>
        {children}
      </table>
    </div>
  );
}
