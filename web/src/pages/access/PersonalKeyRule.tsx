// SPDX-License-Identifier: BUSL-1.1

import { useEffect, useState, type FormEvent } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission } from "@/lib/access";
import { api, type PersonalKeySetting } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useRetryKey } from "@/lib/useRetryKey";

/** The organization's rule for the access keys that its people make for themselves. */
export function PersonalKeyRule() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const administers = hasPermission(user, "access:write");
  const [setting, setSetting] = useState<PersonalKeySetting | null>(null);
  const [note, setNote] = useState<{ failed: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const retry = useRetryKey();
  useEffect(() => {
    if (administers) void api.personalKeys().then(setSetting, () => setSetting(null));
  }, [administers]);
  if (!setting) return null;

  async function save(event: FormEvent) {
    event.preventDefault();
    if (!setting) return;
    setBusy(true);
    setNote(null);
    try {
      setSetting(await api.setPersonalKeys(setting, retry.keyFor(setting)));
      retry.finish();
      setNote({ failed: false, text: t("ownKeys.saved") });
    } catch (err) {
      setNote({ failed: true, text: apiProblemMessage(err, t("ownKeys.failed")) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={save} aria-labelledby="own-keys-rule" className="grid gap-3 rounded-panel border border-border bg-card p-4 text-sm">
      <h2 id="own-keys-rule" className="text-title font-semibold">
        {t("ownKeys.rule")}
      </h2>
      <div className="flex flex-wrap items-end gap-4">
        <label className="flex items-center gap-2">
          <Checkbox checked={setting.enabled} onChange={(event) => setSetting({ ...setting, enabled: event.target.checked })} />
          {t("ownKeys.allow")}
        </label>
        <label className="grid gap-1">
          {t("ownKeys.days")}
          <Input
            type="number"
            min={1}
            max={366}
            value={setting.max_lifetime_days ?? 30}
            onChange={(event) => setSetting({ ...setting, max_lifetime_days: Number(event.target.value) })}
          />
        </label>
        <label className="grid gap-1">
          {t("ownKeys.signInDays")}
          <Input
            type="number"
            min={1}
            max={366}
            value={setting.sign_in_days ?? 30}
            onChange={(event) => setSetting({ ...setting, sign_in_days: Number(event.target.value) })}
          />
        </label>
        <label className="grid gap-1">
          {t("ownKeys.assistantRule")}
          <Select
            value={setting.assistant_keys ?? "read"}
            onChange={(event) => setSetting({ ...setting, assistant_keys: event.target.value as PersonalKeySetting["assistant_keys"] })}
          >
            <option value="off">{t("ownKeys.assistantRuleOff")}</option>
            <option value="read">{t("ownKeys.assistantRuleRead")}</option>
            <option value="propose">{t("ownKeys.assistantRulePropose")}</option>
          </Select>
        </label>
        <Button type="submit" variant="outline" size="sm" disabled={busy}>
          {t("ownKeys.save")}
        </Button>
      </div>
      <p className="text-muted-foreground">{t("ownKeys.signInHelp")}</p>
      {note && (
        <p role={note.failed ? "alert" : "status"} className={note.failed ? "font-medium text-destructive" : "text-muted-foreground"}>
          {note.text}
        </p>
      )}
    </form>
  );
}
