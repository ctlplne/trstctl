import { useState, type FormEvent, type RefObject } from "react";
import { Loader2 } from "lucide-react";
import { z } from "zod";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import { api, type Member } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useRetryKey } from "@/lib/useRetryKey";

// The same rule the invitation form applies to an address; an empty one removes it.
const addressRule = z
  .string()
  .trim()
  .max(320)
  .pipe(z.union([z.literal(""), z.email()]));

/** Every member can set their own display name and mail address here, whatever
 * their roles. Roles are not part of this change. */
export function OwnProfileDialog({
  member,
  returnFocusRef,
  onClose,
  onSaved,
}: {
  member: Member;
  returnFocusRef: RefObject<HTMLButtonElement | null>;
  onClose: () => void;
  onSaved: (member: Member) => void;
}) {
  const { t } = useTranslation();
  const [displayName, setDisplayName] = useState(member.display_name ?? "");
  const [email, setEmail] = useState(member.email ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const retry = useRetryKey();

  async function submit(event: FormEvent) {
    event.preventDefault();
    const { data: address } = addressRule.safeParse(email);
    if (address === undefined) {
      setError(t("auth.invite.emailInvalid"));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const request = { display_name: displayName.trim(), email: address, edit_revision: member.edit_revision };
      const saved = await api.updateOwnProfile(request, retry.keyFor(request));
      retry.finish();
      onSaved(saved);
    } catch (err) {
      setError(apiProblemMessage(err, t("admin.access.ownProfile.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      titleId="own-profile-heading"
      descriptionId="own-profile-description"
      returnFocusRef={returnFocusRef}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-lg overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
    >
      <header className="border-b border-border px-5 py-4">
        <h2 id="own-profile-heading" className="text-title font-semibold">
          {t("admin.access.ownProfile.title")}
        </h2>
        <p id="own-profile-description" className="mt-1 text-sm text-muted-foreground">
          {t("admin.access.ownProfile.description")}
        </p>
      </header>
      <form onSubmit={(event) => void submit(event)} className="grid gap-3 p-5">
        {error ? (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        ) : null}
        <label className="grid gap-1 text-sm font-medium">
          {t("admin.access.ownProfile.displayName")}
          <Input value={displayName} maxLength={1024} onChange={(event) => setDisplayName(event.target.value)} />
        </label>
        <label className="grid gap-1 text-sm font-medium">
          {t("admin.access.ownProfile.email")}
          <Input type="email" value={email} maxLength={320} onChange={(event) => setEmail(event.target.value)} />
          <span className="text-xs font-normal text-muted-foreground">{t("admin.access.ownProfile.emailHelp")}</span>
        </label>
        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="ghost" onClick={onClose}>
            {translateNow("source.cancel.19766ed6cc")}
          </Button>
          <Button type="submit" disabled={busy}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : null}
            {t("admin.access.ownProfile.save")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
