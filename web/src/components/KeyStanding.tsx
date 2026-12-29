// SPDX-License-Identifier: BUSL-1.1

import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";

const RESTS: Record<string, MessageKey> = {
  sign_in_too_old: "keyStanding.signIn",
  access_ended: "keyStanding.ended",
  change_pending: "keyStanding.pending",
};

/** What a key can do now, where that is less than the scopes it was made with. */
export function KeyStanding({ effective, rests, mine }: { effective?: string[]; rests?: string; mine?: boolean }) {
  const { t } = useTranslation();
  if (!effective) return null;
  const why = rests ? RESTS[rests] : undefined;
  return (
    <span className="block font-sans text-caption text-status-warning">
      {why ? t(why) : t(mine ? "ownKeys.effective" : "keyStanding.effective", { scopes: effective.join(", ") || t("keyStanding.nothing") })}
    </span>
  );
}
