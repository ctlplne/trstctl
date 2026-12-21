// SPDX-License-Identifier: BUSL-1.1

import { useState } from "react";
import { api } from "@/lib/api";
import { useApiQuery } from "@/lib/query";
import { ceremonyThreshold } from "@/lib/rootCeremony";
import { useTranslation } from "@/i18n/I18nProvider";
import { Button } from "@/components/ui/button";

/** True when `owner` (a requester, opener or responder) is the signed-in person. */
export function isSignedInPerson(owner: string | undefined, user: { subject: string; email?: string } | null): boolean {
  const wanted = owner?.trim().toLowerCase();
  if (!wanted || !user) return false;
  return [user.subject, user.email].some((candidate) => candidate?.trim().toLowerCase() === wanted);
}

export const singleOperatorQueryKey = ["tenant", "single-operator"] as const;

/** Whether this tenant has single-operator mode on and available. The read is
 * made only when `wanted`: a person who opened nothing never needs it. A failed
 * read means the action stays hidden; the server decides every approval anyway. */
/** Approvals a new CA ceremony asks for: one for the tenant's only operator in
 * single-operator mode, two otherwise (the server still enforces its floor). */
export function useCeremonyThreshold(wanted = true): number {
  return ceremonyThreshold(useSingleOperatorMode(wanted));
}

export function useSingleOperatorMode(wanted: boolean): boolean {
  return useSingleOperatorStanding(wanted).sole;
}

/** Whether the signed-in person is the tenant's only operator with
 * single-operator mode on, and whether that answer has settled: a screen that
 * shapes a request by it waits until the setting has been read. */
export function useSingleOperatorStanding(wanted: boolean): { sole: boolean; settled: boolean } {
  const available = typeof api.singleOperator === "function";
  const setting = useApiQuery(singleOperatorQueryKey, () => api.singleOperator(), { enabled: wanted && available, retry: false });
  const sole = Boolean(wanted && available && setting.data?.enabled && setting.data.available !== false && setting.data.sole_operator_standing !== false);
  return { sole, settled: !wanted || !available || setting.data !== null || setting.error !== null };
}

/** The distinct "Approve as the only operator" action. It is shown only to the
 * person who opened the item while the mode is on, always asks first, and
 * never shares a button with the ordinary Approve. */
export function SingleOperatorApproveAction({
  busy = false,
  disabled = false,
  onConfirm,
  size,
}: {
  busy?: boolean;
  disabled?: boolean;
  onConfirm: () => void | Promise<void>;
  size?: "sm";
}) {
  const { t } = useTranslation();
  const [confirming, setConfirming] = useState(false);
  if (!confirming) {
    return (
      <Button type="button" variant="outline" size={size} disabled={busy || disabled} onClick={() => setConfirming(true)}>
        {t("singleOperator.approve.action")}
      </Button>
    );
  }
  return (
    <div
      role="group"
      aria-label={t("singleOperator.approve.confirmTitle")}
      className="grid basis-full gap-2 rounded-control border border-warning-border bg-warning-subtle p-3 text-sm text-warning-foreground"
    >
      <p className="font-semibold">{t("singleOperator.approve.confirmTitle")}</p>
      <p>{t("singleOperator.approve.confirmBody")}</p>
      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" size="sm" variant="ghost" onClick={() => setConfirming(false)}>
          {t("singleOperator.approve.cancel")}
        </Button>
        <Button
          type="button"
          size="sm"
          disabled={busy || disabled}
          onClick={() => {
            setConfirming(false);
            void onConfirm();
          }}
        >
          {t("singleOperator.approve.confirm")}
        </Button>
      </div>
    </div>
  );
}
