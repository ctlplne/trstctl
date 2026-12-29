// SPDX-License-Identifier: LicenseRef-trstctl-EE
/* eslint-disable jsx-a11y/no-noninteractive-tabindex -- The named table region needs keyboard focus for horizontal scrolling. */

import { useCallback, useEffect, useState } from "react";
import { PageHeader } from "@/components/PageHeader";
import { useCan } from "@/components/rbac";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import type { ApplianceHSMKey } from "@/lib/api-types.gen";
import { applianceHsmApi } from "../lib/applianceHsmApi";

const states = {
  made: "applianceHsm.state.made",
  in_use: "applianceHsm.state.inUse",
  kept: "applianceHsm.state.kept",
  removing: "applianceHsm.state.removing",
  removed: "applianceHsm.state.removed",
  remains_in_hsm: "applianceHsm.state.remains",
  removed_from_hsm: "applianceHsm.state.cleared",
} as const;

export function ApplianceHsmKeys() {
  const { t, formatDateTime } = useTranslation();
  const write = useCan("connectors:write");
  const [keys, setKeys] = useState<ApplianceHSMKey[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const fail = useCallback((err: unknown) => setError(err instanceof Error ? err.message : String(err)), []);
  const reload = useCallback(() => {
    applianceHsmApi.keys().then((page) => {
      setKeys(page.items);
      setError(null);
    }, fail);
  }, [fail]);
  useEffect(reload, [reload]);
  const when = (key: ApplianceHSMKey) => {
    if (key.state === "kept" && key.keep_until) return t("applianceHsm.keys.keptUntil", { time: formatDateTime(key.keep_until) });
    if (key.removed_at) return t("applianceHsm.keys.removedAt", { time: formatDateTime(key.removed_at) });
    return key.bound_at ? t("applianceHsm.keys.boundAt", { time: formatDateTime(key.bound_at) }) : "";
  };
  return (
    <div className="grid gap-6">
      <PageHeader title={t("applianceHsm.keys.title")} description={t("applianceHsm.keys.description")} />
      {error ? <ErrorState title={t("applianceHsm.keys.failed")}>{error}</ErrorState> : null}
      <div>
        <Button size="sm" variant="outline" onClick={reload}>
          {t("applianceHsm.keys.reload")}
        </Button>
      </div>
      {!keys && !error ? <LoadingState>{t("applianceHsm.keys.loading")}</LoadingState> : null}
      {keys?.length === 0 ? <p className="text-sm text-muted-foreground">{t("applianceHsm.keys.none")}</p> : null}
      {keys?.length ? (
        <div className="overflow-auto" tabIndex={0} role="region" aria-label={t("applianceHsm.keys.title")}>
          <table className="ui-table">
            <caption className="sr-only">{t("applianceHsm.keys.title")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("applianceHsm.keys.destination")}</th>
                <th scope="col">{t("applianceHsm.keys.key")}</th>
                <th scope="col">{t("applianceHsm.keys.state")}</th>
                <th scope="col">{t("applianceHsm.keys.history")}</th>
              </tr>
            </thead>
            <tbody>
              {keys.map((key) => (
                <tr key={`${key.target_id}/${key.key_object}`}>
                  <td>
                    {key.destination ?? key.target_id}
                    {key.set_up_by ? (
                      <div className="text-muted-foreground">{t("applianceHsm.keys.setUpBy", { name: key.set_up_by_person ?? key.set_up_by })}</div>
                    ) : null}
                  </td>
                  <td className="break-all">
                    {key.key_object}
                    {key.key_id ? <div className="text-muted-foreground">{t("applianceHsm.keys.id", { id: key.key_id })}</div> : null}
                    {key.custody ? <div className="text-muted-foreground">{key.custody}</div> : null}
                  </td>
                  <td>
                    {key.state in states ? t(states[key.state as keyof typeof states]) : key.state}
                    {key.why ? <div>{key.why}</div> : null}
                    {key.license_note ? <div className="text-status-warning">{key.license_note}</div> : null}
                  </td>
                  <td>
                    {when(key)}
                    {key.removal_marked_by ? (
                      <div>{t("applianceHsm.keys.markedBy", { name: key.removal_marked_by_person ?? key.removal_marked_by })}</div>
                    ) : null}
                    {write && key.state === "remains_in_hsm" ? (
                      <Button size="sm" variant="outline" onClick={() => void applianceHsmApi.markRemoved(key.target_id, key.key_object).then(reload, fail)}>
                        {t("applianceHsm.keys.mark", { key: key.key_object })}
                      </Button>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </div>
  );
}
