// SPDX-License-Identifier: BUSL-1.1
import { useState, type FormEvent } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission } from "@/lib/access";
import type { TenantDNSNames } from "@/lib/api-types.gen";
import { mutate, newIdempotencyKey, req } from "@/lib/apiTransport";
import { useApiQuery } from "@/lib/query";

const endpoint = "/api/v1/tenant/dns-names";

/** Shows the organization its DNS names, and lets an administrator ask the provider for one more. */
export function TenantDNSNamesPanel() {
  const { user, preview } = useAuth();
  const read = useCan("certs:read");
  const admin = useCan("provider-permissions:write") && hasPermission(user, "provider-permissions:write");
  if (!read || preview || !user?.tenant_id || !user.subject) return null;
  return <Names key={JSON.stringify([user.subject, user.tenant_id])} actor={{ tenant_id: user.tenant_id, subject: user.subject }} admin={admin} />;
}

function Names({ actor, admin }: { actor: { tenant_id: string; subject: string }; admin: boolean }) {
  const { t } = useTranslation();
  const [scope] = useState(() => newIdempotencyKey());
  const query = useApiQuery(["tenant-dns-names", scope], ({ signal }) => req<TenantDNSNames>(endpoint, { signal, cache: "no-store" }), {
    retry: false,
  });
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const data = query.data;
  // An installation without a provider and without assigned names has nothing to show here.
  if (!data?.fixed_names || !(data.limited || data.can_request)) return null;
  async function ask(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await mutate("POST", `${endpoint}/requests`, { name: name.trim() }, newIdempotencyKey(), actor);
      setName("");
      query.refetch();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("tenantNames.failed"));
    } finally {
      setBusy(false);
    }
  }
  const held = [...data.fixed_names, ...data.names];
  return (
    <section aria-labelledby="tenant-names-heading" className="ui-panel grid gap-2 p-comfortable">
      <h2 id="tenant-names-heading" className="text-title font-semibold">
        {t("tenantNames.heading")}
      </h2>
      <p className="text-caption text-muted-foreground">{t("tenantNames.what")}</p>
      {held.length === 0 ? <p>{t("tenantNames.none")}</p> : null}
      <ul>
        {held.map((value) => (
          <li key={value}>
            <code>{value}</code>
          </li>
        ))}
        {data.requested.map((item) => (
          <li key={item.name}>
            <code>{item.name}</code> · {t("tenantNames.waiting")}
          </li>
        ))}
      </ul>
      {admin && data.can_request ? (
        <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => void ask(event)}>
          <label className="grid gap-1">
            <span className="text-caption font-medium">{t("tenantNames.name")}</span>
            <Input value={name} maxLength={253} onChange={(event) => setName(event.target.value)} />
          </label>
          <Button type="submit" disabled={busy || !name.trim()}>
            {t("tenantNames.ask")}
          </Button>
        </form>
      ) : null}
      {error ? <p role="alert">{error}</p> : null}
    </section>
  );
}
