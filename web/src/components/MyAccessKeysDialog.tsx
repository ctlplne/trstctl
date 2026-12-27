// SPDX-License-Identifier: BUSL-1.1

import { useCallback, useEffect, useState, type FormEvent, type RefObject } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { AccessScopePicker } from "@/components/AccessScopePicker";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime } from "@/i18n/format";
import { computedScopes, scopeMeaningKeys } from "@/lib/accessScopes";
import { api, type APIToken } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useRetryKey } from "@/lib/useRetryKey";

/** Every signed-in person makes, sees and revokes their own access keys here, with no more than
 * their own rights. It opens from the account menu, which needs no right of its own. */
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
      const request = { scopes: chosen };
      const created = await api.createOwnAPIKey(request, retry.keyFor(request));
      retry.finish();
      setMade(created.token);
      setChosen([]);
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
          <AccessScopePicker typed={chosen} onChange={setChosen} giveable={offered} />
          <Button type="submit" size="sm" className="justify-self-start" disabled={busy || chosen.length === 0}>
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
                <code className="text-xs">{key.scopes.join(", ")}</code>
                {key.effective_scopes && (
                  <span className="block text-caption text-status-warning">
                    {t("ownKeys.effective", { scopes: key.effective_scopes.join(", ") || t("ownKeys.nothing") })}
                  </span>
                )}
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
