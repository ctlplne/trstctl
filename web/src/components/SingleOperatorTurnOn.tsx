// SPDX-License-Identifier: BUSL-1.1

import { useState } from "react";
import type { SingleOperator } from "@/lib/api";
import { useTranslation } from "@/i18n/I18nProvider";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";

/** Turning the mode on loosens the approval rule for the whole tenant, so it asks once:
 * what changes, for which kinds of request, who decides them today, and an optional
 * reason that is recorded with the change. */
export function SingleOperatorTurnOn({
  policy,
  busy,
  disabled = false,
  size,
  onConfirm,
}: {
  policy: SingleOperator;
  busy: boolean;
  disabled?: boolean;
  size?: "sm";
  onConfirm: (reason: string) => void | Promise<void>;
}) {
  const { t } = useTranslation();
  const [confirming, setConfirming] = useState(false);
  const [reason, setReason] = useState("");
  if (!confirming) {
    return (
      <Button type="button" variant="outline" size={size} className="justify-self-start" disabled={busy || disabled} onClick={() => setConfirming(true)}>
        {t("singleOperator.turnOn")}
      </Button>
    );
  }
  const kinds = policy.kinds ?? [];
  const onlyYou = kinds.filter((kind) => kind.you_can_decide && kind.others_who_decide.length === 0);
  const shared = kinds.filter((kind) => kind.you_can_decide && kind.others_who_decide.length > 0);
  return (
    <div
      role="group"
      aria-label={t("singleOperator.turnOn.confirmTitle")}
      className="grid gap-2 rounded-control border border-warning-border bg-warning-subtle p-3 text-sm text-warning-foreground"
    >
      <p className="font-semibold">{t("singleOperator.turnOn.confirmTitle")}</p>
      <p>{t("singleOperator.turnOn.change")}</p>
      {onlyYou.length > 0 ? (
        <>
          <p>{t("singleOperator.turnOn.onlyYou")}</p>
          <ul className="list-disc ps-5">
            {onlyYou.map((kind) => (
              <li key={kind.kind}>{kind.title}</li>
            ))}
          </ul>
        </>
      ) : (
        <p>{t("singleOperator.turnOn.noneNow")}</p>
      )}
      {shared.length > 0 ? (
        <>
          <p>{t("singleOperator.turnOn.shared")}</p>
          <ul className="list-disc ps-5">
            {shared.map((kind) => (
              <li key={kind.kind}>{t("singleOperator.turnOn.sharedKind", { kind: kind.title, names: kind.others_who_decide.join(", ") })}</li>
            ))}
          </ul>
        </>
      ) : null}
      <Field label={t("singleOperator.turnOn.reason")}>
        {(control) => <Input {...control} value={reason} maxLength={500} onChange={(event) => setReason(event.target.value)} />}
      </Field>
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
            void onConfirm(reason.trim());
          }}
        >
          {t("singleOperator.turnOn.confirm")}
        </Button>
      </div>
    </div>
  );
}
