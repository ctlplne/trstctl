// SPDX-License-Identifier: BUSL-1.1
import { useLayoutEffect, useRef, useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { ProviderWorkSettings } from "@/components/ProviderWorkSettings";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime } from "@/i18n/format";
import { hasPermission } from "@/lib/access";
import type { Me } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery } from "@/lib/query";
import {
  changeProviderSetting,
  permissionClasses,
  readProviderSettings,
  verifiedShape,
  type Operation,
  type ProviderSettings,
} from "@/lib/tenantProviderPermissions";
import { who } from "@/lib/people";

export function TenantProviderPermissionsPanel() {
  const { user, preview } = useAuth();
  const read = useCan("access:read");
  const admin = useCan("provider-permissions:write") && hasPermission(user, "provider-permissions:write");
  if (!read || preview || !user?.tenant_id || !user.subject || !hasPermission(user, "access:read")) return null;
  const scope = JSON.stringify([user.subject, user.tenant_id, user.roles, user.permissions, user.signed_in_at, admin]);
  return <PermissionEditor key={scope} actor={user} admin={admin} />;
}

function snapshot(p: ProviderSettings) {
  return JSON.stringify([p.configured, p.claimed, p.set_by, p.set_at, ...permissionClasses.map((key) => p.operations[key])]);
}

function PermissionEditor({ actor, admin }: { actor: Me; admin: boolean }) {
  const { t } = useTranslation();
  const [scope] = useState(() => newIdempotencyKey());
  const query = useApiQuery(["tenant-provider-permissions", scope], ({ signal }) => readProviderSettings(signal), { retry: false, gcTime: 0 });
  const settings = !query.error && verifiedShape(query.data) ? query.data : null;
  const [selection, select] = useState<{ operation: Operation; prior: ProviderSettings } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const current = useRef(false);
  useLayoutEffect(() => {
    current.current = true;
    return () => {
      current.current = false;
    };
  }, []);
  const pending = useRef<{ input: string; key: string } | null>(null);
  const operation = selection?.prior === settings ? selection.operation : null;
  const label = (choice: string) => t(choice === "allow" ? "tenantProvider.allow" : "tenantProvider.refuse");
  async function save() {
    if (!admin || busy || query.fetching || !settings || !operation) return;
    const choice = settings.operations[operation] === "allow" ? "refuse" : "allow";
    setBusy(true);
    setNotice("");
    setError("");
    let sent = false;
    try {
      const fresh = await readProviderSettings();
      if (!current.current) return;
      if (!verifiedShape(fresh) || snapshot(fresh) !== snapshot(settings)) {
        setError(t("tenantProvider.changed"));
        return;
      }
      const input = JSON.stringify([snapshot(fresh), operation, choice]);
      if (pending.current?.input !== input) pending.current = { input, key: newIdempotencyKey() };
      sent = true;
      const reply = await changeProviderSetting({ tenant_id: actor.tenant_id, subject: actor.subject }, operation, choice, pending.current.key);
      if (!current.current) return;
      const observed = await readProviderSettings();
      if (
        ![reply, observed].every(
          (item) =>
            verifiedShape(item) &&
            item.configured &&
            item.set_by === actor.subject &&
            Number.isFinite(Date.parse(item.set_at)) &&
            item.operations[operation] === choice,
        )
      ) {
        setError(t("tenantProvider.unconfirmed"));
        return;
      }
      setNotice(t("tenantProvider.saved", { operation }));
      pending.current = null;
    } catch {
      setError(t(sent ? "tenantProvider.unconfirmed" : "tenantProvider.changed"));
    } finally {
      if (current.current) {
        setBusy(false);
        select(null);
        query.refetch();
      }
    }
  }
  return (
    <section aria-labelledby="tenant-provider-heading" className="ui-panel grid gap-2 p-comfortable">
      <h2 id="tenant-provider-heading" className="text-title font-semibold">
        {t("tenantProvider.heading")}
      </h2>
      <p className="text-caption text-muted-foreground">{t("tenantProvider.description")}</p>
      {query.loading ? (
        <p role="status">{t("tenantProvider.loading")}</p>
      ) : !settings ? (
        <p role="alert">{t("tenantProvider.unavailable")}</p>
      ) : (
        <>
          <p>{t(settings.claimed ? "tenantProvider.claimed" : "tenantProvider.unclaimed")}</p>
          {settings.configured && (
            <p>{t("tenantProvider.updated", { actor: who(settings.set_by, settings.set_by_person), time: formatDateTime(settings.set_at) })}</p>
          )}
          <ul>
            {permissionClasses.map((key) => {
              const value = settings.operations[key];
              const next = value === "allow" ? "refuse" : "allow";
              return (
                <li key={key} className="flex flex-wrap items-center justify-between gap-2 border-b border-border py-2">
                  <p>
                    <code>{key}</code> · {label(value)}
                  </p>
                  {admin && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={busy || query.fetching || !!operation}
                      onClick={() => {
                        select({ operation: key, prior: settings });
                        setError("");
                        setNotice("");
                      }}
                    >
                      {t("tenantProvider.action", { action: label(next), operation: key })}
                    </Button>
                  )}
                  {admin && key === operation && (
                    <div className="grid w-full gap-2">
                      <p>{t("tenantProvider.review", { operation: key, from: label(value), to: label(next), tenant: actor.tenant_id })}</p>
                      <div className="flex flex-wrap gap-2">
                        <Button type="button" variant="outline" disabled={busy} onClick={() => select(null)}>
                          {t("source.cancel.19766ed6cc")}
                        </Button>
                        <Button type="button" variant="destructive" disabled={busy || query.fetching} onClick={() => void save()}>
                          {t("tenantProvider.confirm")}
                        </Button>
                      </div>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
          <ProviderWorkSettings
            key={JSON.stringify([settings.work_roles, settings.max_host_token_hours])}
            actor={actor}
            settings={settings}
            admin={admin}
            onChanged={query.refetch}
          />
        </>
      )}
      {error && <p role="alert">{error}</p>}
      {notice && <p role="status">{notice}</p>}
      <Button
        type="button"
        variant="outline"
        disabled={busy || query.fetching}
        onClick={() => {
          setError("");
          setNotice("");
          select(null);
          query.refetch();
        }}
      >
        {t("tenantProvider.refresh")}
      </Button>
    </section>
  );
}
