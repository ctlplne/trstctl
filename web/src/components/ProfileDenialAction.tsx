import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";

// Ends a proposed certificate rule without applying it: a reviewer refuses it, or the person
// who proposed it takes it back. The reason is kept with the request.
export function ProfileDenialAction({ own, busy, onConfirm }: { own: boolean; busy: boolean; onConfirm: (reason: string) => void }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  if (!open) {
    return (
      <Button type="button" variant="outline" disabled={busy} onClick={() => setOpen(true)}>
        {t(own ? "approvals.profile.withdraw" : "approvals.profile.refuse")}
      </Button>
    );
  }
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (reason.trim()) onConfirm(reason.trim());
  };
  return (
    <form className="grid w-full gap-2 rounded-control border border-border p-3" onSubmit={submit}>
      <label className="grid gap-1 font-medium">
        {t(own ? "approvals.profile.withdrawReason" : "approvals.profile.refuseReason")}
        <input className="ui-input font-normal" value={reason} maxLength={1024} onChange={(event) => setReason(event.target.value)} required />
      </label>
      <div className="flex justify-end gap-2">
        <Button type="button" variant="ghost" onClick={() => setOpen(false)}>
          {t("approvals.design.keepOpen")}
        </Button>
        <Button type="submit" variant="destructive" disabled={busy || !reason.trim()}>
          {t(own ? "approvals.profile.confirmWithdraw" : "approvals.profile.confirmRefuse")}
        </Button>
      </div>
    </form>
  );
}
