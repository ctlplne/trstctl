// SPDX-License-Identifier: BUSL-1.1

import { useCallback, useEffect, useState, type FormEvent, type RefObject } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { KeyStanding } from "@/components/KeyStanding";
import { AccessScopePicker } from "@/components/AccessScopePicker";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime } from "@/i18n/format";
import { hasPermission } from "@/lib/access";
import { computedScopes, scopeMeaningKeys } from "@/lib/accessScopes";
import { api, type APIToken, type PersonalKeySetting } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useRetryKey } from "@/lib/useRetryKey";

const assistantPrefix = "assistant:";

/** A scope that an assistant's key holds when its organization lets such keys only read. */
const reads = (scope: string) => scope.endsWith(":read") && scope !== "secrets:read";

/** Every signed-in person makes, sees and revokes their own access keys here, also the one for
 * their assistant, with no more than their own rights. It opens from the account menu, which needs
 * no right of its own. */
export function MyAccessKeysDialog({ onClose, returnFocusRef }: { onClose: () => void; returnFocusRef: RefObject<HTMLButtonElement | null> }) {
  const { t, locale, timeZone } = useTranslation();
  const { user } = useAuth();
  const held = user?.permissions ?? [];
  const everything = Object.keys(scopeMeaningKeys)
    .filter((scope) => !computedScopes.includes(scope))
    .sort();
  const offered = held.includes("*") ? everything : everything.filter((scope) => held.includes(scope));
  const [keys, setKeys] = useState<APIToken[] | null>(null);
  const [chosen, setChosen] = useState<string[]>([]);
  const [forAssistant, setForAssistant] = useState(false);
  const [name, setName] = useState("");
  // Without the right to read the rule the choice is offered as the usual rule allows it, and a
  // refusal says why.
  const [assistantRule, setAssistantRule] = useState<NonNullable<PersonalKeySetting["assistant_keys"]>>("read");
  const readsRule = hasPermission(user, "access:read");
  const [made, setMade] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const retry = useRetryKey();

  const load = useCallback(async () => {
    try {
      setKeys((await api.ownAPIKeys()).items ?? []);
    } catch (err) {
      setError(apiProblemMessage(err, t("ownKeys.loadFailed")));
    }
  }, [t]);
  useEffect(() => {
    void load();
  }, [load]);
  useEffect(() => {
    if (readsRule)
      void api.personalKeys().then(
        (rule) => setAssistantRule(rule.assistant_keys ?? "read"),
        () => undefined,
      );
  }, [readsRule]);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (err) {
      setError(apiProblemMessage(err, t("ownKeys.failed")));
    } finally {
      setBusy(false);
    }
  }

  function create(event: FormEvent) {
    event.preventDefault();
    void run(async () => {
      const request = forAssistant ? { assistant: true, name: name.trim() || undefined, scopes: chosen } : { scopes: chosen };
      const created = await api.createOwnAPIKey(request, retry.keyFor(request));
      retry.finish();
      setMade(created.token);
      setChosen([]);
      setName("");
      await load();
    });
  }

  return (
    <Dialog
      open
      onClose={onClose}
      returnFocusRef={returnFocusRef}
      titleId="own-keys-heading"
      descriptionId="own-keys-description"
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative grid max-h-[calc(100dvh-2rem)] w-full max-w-2xl gap-4 overflow-y-auto rounded-panel border border-border bg-card p-4 text-sm shadow-elevation2"
    >
      <div>
        <h2 id="own-keys-heading" className="text-title font-semibold">
          {t("ownKeys.title")}
        </h2>
        <p id="own-keys-description" className="mt-1 text-muted-foreground">
          {t("ownKeys.description")}
        </p>
      </div>
      {error && (
        <p role="alert" className="font-medium text-destructive">
          {error}
        </p>
      )}
      {made ? (
        <div role="status" className="grid gap-2 rounded-control border border-status-success/30 bg-status-success/5 p-3">
          <p>{t("ownKeys.copyNow")}</p>
          <code className="select-all break-all">{made}</code>
          <Button type="button" variant="outline" size="sm" className="justify-self-start" onClick={() => setMade(null)}>
            {t("ownKeys.hide")}
          </Button>
        </div>
      ) : (
        <form onSubmit={create} className="grid gap-2">
          {assistantRule === "off" ? (
            <p className="text-muted-foreground">{t("ownKeys.assistantOff")}</p>
          ) : (
            <label className="flex items-center gap-2">
              <Checkbox
                checked={forAssistant}
                onChange={(event) => {
                  setForAssistant(event.target.checked);
                  setChosen([]);
                }}
              />
              {t("ownKeys.assistant")}
            </label>
          )}
          {forAssistant && (
            <>
              <label className="grid gap-1">
                {t("ownKeys.assistantName")}
                <Input value={name} onChange={(event) => setName(event.target.value)} />
              </label>
              <p className="text-muted-foreground">{t(assistantRule === "propose" ? "ownKeys.assistantPropose" : "ownKeys.assistantReads")}</p>
            </>
          )}
          <AccessScopePicker typed={chosen} onChange={setChosen} giveable={forAssistant && assistantRule !== "propose" ? offered.filter(reads) : offered} />
          <Button type="submit" size="sm" className="justify-self-start" disabled={busy || (chosen.length === 0 && !forAssistant)}>
            {t("ownKeys.create")}
          </Button>
        </form>
      )}
      {keys && (
        <ul aria-label={t("ownKeys.title")} className="grid gap-2">
          {keys.length === 0 && <li className="text-muted-foreground">{t("ownKeys.none")}</li>}
          {keys.map((key) => (
            <li key={key.id} className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-2">
              <span>
                {key.subject.startsWith(assistantPrefix) && (
                  <span className="block font-medium">{t("ownKeys.assistantKey", { name: key.subject.slice(assistantPrefix.length) })}</span>
                )}
                <code className="text-xs">{key.scopes.join(", ")}</code>
                <KeyStanding effective={key.effective_scopes} rests={key.rests_because} mine />
                <span className="block text-caption text-muted-foreground">
                  {t("ownKeys.ends", { when: key.expires_at ? formatDateTime(key.expires_at, { locale, timeZone }) : "—" })}
                </span>
              </span>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={busy}
                onClick={() =>
                  void run(async () => {
                    await api.revokeOwnAPIKey(key.id);
                    await load();
                  })
                }
              >
                {t("ownKeys.revoke")}
              </Button>
            </li>
          ))}
        </ul>
      )}
      <Button type="button" size="sm" variant="ghost" className="justify-self-start" onClick={onClose}>
        {t("closeSites.close")}
      </Button>
    </Dialog>
  );
}
