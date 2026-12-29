// SPDX-License-Identifier: BUSL-1.1

import { useState } from "react";
import { api, type SingleOperator } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { useTranslation } from "@/i18n/I18nProvider";
import { useCan } from "@/components/rbac";
import { SingleOperatorTurnOn } from "@/components/SingleOperatorTurnOn";
import { Button } from "@/components/ui/button";

/** True when `owner` (a requester, opener or responder) is the signed-in person. */
export function isSignedInPerson(owner: string | undefined, user: { subject: string; email?: string } | null): boolean {
  const wanted = owner?.trim().toLowerCase();
  if (!wanted || !user) return false;
  return [user.subject, user.email].some((candidate) => candidate?.trim().toLowerCase() === wanted);
}

export const singleOperatorQueryKey = ["tenant", "single-operator"] as const;

/** The kind of request a screen is about: a kind by name, or an operation of the approval
 * queue by its resource and action ("identity/issue"). The server's answer lists which
 * operations belong to which kind, so no screen repeats that table. */
export type SingleOperatorKindPick = { kind: string } | { operation: string };

type SingleOperatorKindRow = NonNullable<SingleOperator["kinds"]>[number];

function pickKind(setting: SingleOperator, pick: SingleOperatorKindPick): SingleOperatorKindRow | undefined {
  return setting.kinds?.find((row) => ("kind" in pick ? row.kind === pick.kind : row.operations.includes(pick.operation)));
}

/** Whether the signed-in person may approve their own request alone now, for a kind of
 * request (or for any kind, when none is named), and whether the answer has settled: a
 * screen that shapes a request by it waits until the setting has been read. The read is
 * made only when `wanted`: a person who opened nothing never needs it. A failed read
 * means the action stays hidden; the server decides every approval anyway. */
export function useSingleOperatorKinds(wanted: boolean): { aloneFor: (pick?: SingleOperatorKindPick) => boolean; settled: boolean } {
  const available = typeof api.singleOperator === "function";
  const setting = useApiQuery(singleOperatorQueryKey, () => api.singleOperator(), { enabled: wanted && available, retry: false });
  const data = setting.data;
  const aloneFor = (pick?: SingleOperatorKindPick) => {
    if (!wanted || !available || !data?.enabled || data.available === false) return false;
    if (!pick || !data.kinds) return data.sole_operator_standing !== false;
    return pickKind(data, pick)?.may_approve_alone === true;
  };
  return { aloneFor, settled: !wanted || !available || setting.data !== null || setting.error !== null };
}

/** Whether this tenant has single-operator mode on and available for a kind of request. */
export function useSingleOperatorMode(wanted: boolean, pick?: SingleOperatorKindPick): boolean {
  return useSingleOperatorStanding(wanted, pick).sole;
}

/** Whether the signed-in person is the only one who can decide a kind of request with
 * single-operator mode on, and whether that answer has settled. */
export function useSingleOperatorStanding(wanted: boolean, pick?: SingleOperatorKindPick): { sole: boolean; settled: boolean } {
  const { aloneFor, settled } = useSingleOperatorKinds(wanted);
  return { sole: aloneFor(pick), settled };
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

/** Shown beside a person's own waiting request while nobody else can decide its kind
 * and single-operator mode is off. Such a request asks for an approver who does not exist,
 * and nothing else on these screens says how to go on. */
export function OnlyOperatorOffer({ wanted, pick }: { wanted: boolean; pick?: SingleOperatorKindPick }) {
  const { t } = useTranslation();
  const isAdministrator = useCan("*");
  const queryClient = useQueryClient();
  const available = typeof api.singleOperator === "function";
  const setting = useApiQuery(singleOperatorQueryKey, () => api.singleOperator(), { enabled: wanted && available, retry: false });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const policy = setting.data;
  if (!wanted || !policy || policy.enabled || policy.available === false) return null;
  const alone = pick && policy.kinds ? pickKind(policy, pick)?.others_who_decide.length === 0 : policy.only_operator;
  if (!alone) return null;
  return (
    <div role="group" aria-label={t("singleOperator.offer.label")} className="grid gap-2 rounded-control border border-border bg-muted p-3 text-sm">
      <p>{t("singleOperator.offer.body")}</p>
      {isAdministrator ? (
        <SingleOperatorTurnOn
          policy={policy}
          size="sm"
          busy={busy}
          onConfirm={(reason) => {
            setBusy(true);
            setError("");
            api
              .putSingleOperator(reason ? { enabled: true, reason } : { enabled: true }, newIdempotencyKey())
              .then((saved) => queryClient.setQueryData(singleOperatorQueryKey, saved))
              .catch((cause: unknown) => setError(cause instanceof Error ? cause.message : String(cause)))
              .finally(() => setBusy(false));
          }}
        />
      ) : (
        <p className="text-muted-foreground">{t("singleOperator.adminOnly")}</p>
      )}
      {error ? (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      ) : null}
    </div>
  );
}
