import { useState, type FormEvent } from "react";
import { z } from "zod";
import { useAuth } from "@/auth/AuthProvider";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type Member } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { useRetryKey } from "@/lib/useRetryKey";

// The same rule the invitation form applies to an address.
const addressRule = z.string().trim().max(320).pipe(z.email());

const OWN_MEMBER_PAGES = 5;

// A person's record, found by paging the member list: the profile change sends the
// display name along, so it must be the one on record.
async function findOwnMember(subject: string): Promise<Member | null> {
  let cursor: string | undefined;
  for (let page = 0; page < OWN_MEMBER_PAGES; page++) {
    const result = await api.members({ limit: 50, cursor });
    const found = result.items.find((member) => member.subject === subject);
    if (found) return found;
    cursor = result.next_cursor || undefined;
    if (!cursor) return null;
  }
  return null;
}

/** Tells the signed-in person that they have no mail address on record, with a field
 * to enter one. Notices that name the person who must act, such as emergency access
 * alerts for approvers, reach them by mail only with an address. It shows nothing when
 * an address is on record or the record cannot be read. */
export function OwnAddressPrompt({ context }: { context: "setup" | "emergency" }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const subject = user?.subject ?? "";
  const key = ["own-member-address", subject];
  const own = useApiQuery(key, () => findOwnMember(subject), { enabled: !!subject, retry: false });
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const retry = useRetryKey();
  const member = own.data;

  async function save(event: FormEvent) {
    event.preventDefault();
    const { data: address } = addressRule.safeParse(email);
    if (address === undefined || !member) {
      setError(t("auth.invite.emailInvalid"));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const request = { display_name: member.display_name ?? "", email: address, edit_revision: member.edit_revision };
      await api.updateOwnProfile(request, retry.keyFor(request));
      retry.finish();
      setSaved(true);
      await queryClient.invalidateQueries({ queryKey: key });
    } catch (err) {
      setError(apiProblemMessage(err, t("admin.access.ownProfile.failed")));
    } finally {
      setBusy(false);
    }
  }

  if (saved) {
    return (
      <p role="status" className="text-sm text-status-success">
        {t("access.ownAddress.saved")}
      </p>
    );
  }
  if (!member || member.email) return null;
  return (
    <form
      onSubmit={(event) => void save(event)}
      aria-labelledby="own-address-heading"
      className="grid gap-2 rounded-control border border-status-warning/30 bg-status-warning/10 px-3 py-3 text-sm"
    >
      <p id="own-address-heading" className="font-medium">
        {t("access.ownAddress.title")}
      </p>
      <p>{t(context === "setup" ? "access.ownAddress.setupBody" : "access.ownAddress.emergencyBody")}</p>
      {error ? (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      ) : null}
      <div className="flex flex-wrap items-end gap-2">
        <label className="grid min-w-60 flex-1 gap-1 font-medium">
          {t("admin.access.ownProfile.email")}
          <Input type="email" value={email} maxLength={320} autoComplete="email" onChange={(event) => setEmail(event.target.value)} />
        </label>
        <Button type="submit" disabled={busy || !email.trim()}>
          {t("access.ownAddress.save")}
        </Button>
      </div>
    </form>
  );
}
