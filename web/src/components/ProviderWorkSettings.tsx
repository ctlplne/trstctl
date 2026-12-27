// SPDX-License-Identifier: BUSL-1.1
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { formatDateTime } from "@/i18n/format";
import type { Me } from "@/lib/api";
import type { ProviderPermissions, ProviderWorkChangeList, ProviderWorkSession } from "@/lib/api-types.gen";
import { mutate, req } from "@/lib/apiTransport";
import { apiProblemMessage } from "@/lib/apiProblem";
import { who } from "@/lib/people";

const capabilities = [
  "read_secrets",
  "change_secrets",
  "issue_certificates",
  "revoke_certificates",
  "request_certificates",
  "enroll_hosts",
  "change_authorities",
  "use_keys",
  "change_deployments",
  "change_rules",
  "open_privileged_sessions",
  "read_recordings",
  "read_inventory",
] as const;

function capabilityKey(name: string): MessageKey {
  const known = capabilities.find((item) => item === name);
  return known ? `providerWork.can.${known}` : "providerWork.can.other";
}

const endedShown = 10;

/** What one work session changed: the first changes it carries, and every one of them page by
 * page when it made more than it carries. */
function SessionChanges({ work }: { work: ProviderWorkSession }) {
  const { t } = useTranslation();
  const [all, setAll] = useState<ProviderWorkChangeList | null>(null);
  const [failed, setFailed] = useState(false);
  const shown = all?.items ?? work.made ?? [];
  // A session carries its first 50 changes; the list of its changes has the rest.
  const more = all ? Boolean(all.next_cursor) : shown.length >= 50;
  async function load() {
    setFailed(false);
    try {
      const cursor = all?.next_cursor ? `&cursor=${encodeURIComponent(all.next_cursor)}` : "";
      const page = await req<ProviderWorkChangeList>(`/api/v1/tenant/provider-work/${encodeURIComponent(work.id)}/changes?limit=100${cursor}`);
      setAll({ items: [...(all?.items ?? []), ...page.items], next_cursor: page.next_cursor });
    } catch {
      setFailed(true);
    }
  }
  if (shown.length === 0) return <span className="block text-caption text-muted-foreground">{t("providerWork.madeNothing")}</span>;
  return (
    <span className="block text-caption">
      {t("providerWork.made")}
      {shown.map((made, index) => (
        <span key={index} className="block text-muted-foreground">
          {formatDateTime(made.at)} · {made.action}
        </span>
      ))}
      {more ? (
        <Button type="button" size="sm" variant="outline" onClick={() => void load()}>
          {t("providerWork.moreChanges")}
        </Button>
      ) : null}
      {failed ? <span role="alert">{t("providerWork.failed")}</span> : null}
    </span>
  );
}

/** Which roles the provider's staff may work with, how long its host may make tokens for, and who
 * works here now. */
export function ProviderWorkSettings({
  actor,
  settings,
  admin,
  onChanged,
}: {
  actor: Me;
  settings: ProviderPermissions;
  admin: boolean;
  onChanged: () => void;
}) {
  const { t } = useTranslation();
  const [now] = useState(() => Date.now());
  const [roles, setRoles] = useState<string[]>(settings.work_roles ?? []);
  const [hours, setHours] = useState(String(settings.max_host_token_hours ?? 24));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function run(action: () => Promise<unknown>) {
    setBusy(true);
    setError("");
    try {
      await action();
      onChanged();
    } catch (err) {
      setError(apiProblemMessage(err, t("providerWork.failed")));
    } finally {
      setBusy(false);
    }
  }
  const save = () =>
    run(() =>
      mutate(
        "PUT",
        "/api/v1/tenant/provider-permissions",
        { work_roles: roles, max_host_token_hours: Number(hours) || 0, edit_revision: settings.edit_revision },
        undefined,
        actor,
      ),
    );
  const choose = (name: string, allowed: boolean) => setRoles((current) => (allowed ? [...current, name] : current.filter((role) => role !== name)));
  const isOpen = (work: ProviderWorkSession) => !work.ended_at && Date.parse(work.expires_at) > now;
  const open = (settings.work ?? []).filter(isOpen);
  const ended = (settings.work ?? [])
    .filter((work) => !isOpen(work))
    .reverse()
    .slice(0, endedShown);
  const row = (work: ProviderWorkSession) => (
    <span className="min-w-0 wrap-anywhere">
      {t("providerWork.row", {
        operator: who(work.operator, work.operator_person),
        role: work.role,
        until: formatDateTime(work.ended_at ?? work.expires_at),
        reason: work.reason,
      })}
      <SessionChanges work={work} />
    </span>
  );
  return (
    <div className="grid gap-3 border-t border-border pt-3">
      <h3 className="font-semibold">{t("providerWork.heading")}</h3>
      <p className="text-caption text-muted-foreground">{t("providerWork.what")}</p>
      <fieldset className="grid gap-2" disabled={!admin || busy}>
        <legend className="text-caption font-medium">{t("providerWork.roles")}</legend>
        {(settings.role_choices ?? []).map((choice) => (
          <div key={choice.name} className="grid gap-1">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={roles.includes(choice.name)} onChange={(event) => choose(choice.name, event.target.checked)} />
              <span className="font-medium">{choice.name}</span>
              {choice.name === "operator" ? <span className="text-caption text-muted-foreground">{t("providerWork.suggested")}</span> : null}
            </label>
            <p className="pl-6 text-caption text-muted-foreground">
              {choice.can.length === 0
                ? t("providerWork.canNothing")
                : t("providerWork.canList", { list: choice.can.map((name) => t(capabilityKey(name))).join(", ") })}
            </p>
          </div>
        ))}
        <p className="text-caption text-muted-foreground">{t("providerWork.stays")}</p>
      </fieldset>
      <label className="grid gap-1">
        <span className="text-caption font-medium">{t("providerWork.tokenHours")}</span>
        <Input type="number" min={0} max={8760} value={hours} disabled={!admin || busy} onChange={(event) => setHours(event.target.value)} />
      </label>
      {admin ? (
        <Button type="button" variant="outline" disabled={busy} onClick={() => void save()}>
          {t("providerWork.save")}
        </Button>
      ) : null}
      <h4 className="font-medium">{t("providerWork.openNow")}</h4>
      {open.length === 0 ? <p className="text-caption text-muted-foreground">{t("providerWork.none")}</p> : null}
      <ul className="grid gap-2">
        {open.map((work) => (
          <li key={work.id} className="flex flex-wrap items-center justify-between gap-2">
            {row(work)}
            {admin ? (
              <Button
                type="button"
                size="sm"
                variant="destructive"
                disabled={busy}
                onClick={() => void run(() => mutate("POST", `/api/v1/tenant/provider-work/${encodeURIComponent(work.id)}/end`, undefined, undefined, actor))}
              >
                {t("providerWork.end")}
              </Button>
            ) : null}
          </li>
        ))}
      </ul>
      {ended.length > 0 ? (
        <>
          <h4 className="font-medium">{t("providerWork.ended")}</h4>
          <ul className="grid gap-2">
            {ended.map((work) => (
              <li key={work.id}>{row(work)}</li>
            ))}
          </ul>
        </>
      ) : null}
      {error ? <p role="alert">{error}</p> : null}
    </div>
  );
}
