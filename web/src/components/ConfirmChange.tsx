import { useState, type FormEvent } from "react";

import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/Dialog";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";

/** Asks why, and says what changes, before a change of how the organization is governed. */
export function ConfirmChange({
  title,
  changes,
  confirm,
  onConfirm,
  onClose,
}: {
  title: string;
  changes: string[];
  confirm: string;
  onConfirm: (reason: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [reason, setReason] = useState("");
  function submit(event: FormEvent) {
    event.preventDefault();
    if (reason.trim()) onConfirm(reason.trim());
  }
  return (
    <Dialog
      open
      onClose={onClose}
      titleId="confirm-change-heading"
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative w-full max-w-xl rounded-panel border border-border bg-card p-4 shadow-elevation2"
    >
      <form className="grid gap-3 text-sm" onSubmit={submit}>
        <h2 id="confirm-change-heading" className="text-title font-semibold">
          {title}
        </h2>
        <ul className="list-disc ps-5">
          {changes.map((change) => (
            <li key={change} className="wrap-anywhere">
              {change}
            </li>
          ))}
        </ul>
        <Field label={t("governance.confirm.reason")}>
          {(control) => <Input {...control} required value={reason} onChange={(event) => setReason(event.target.value)} />}
        </Field>
        <div className="flex flex-wrap gap-2">
          <Button type="submit" disabled={!reason.trim()}>
            {confirm}
          </Button>
          <Button type="button" variant="outline" onClick={onClose}>
            {t("governance.confirm.cancel")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
