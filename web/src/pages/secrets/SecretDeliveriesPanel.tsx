import { useAuth } from "@/auth/AuthProvider";
import { useCan } from "@/components/rbac";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { formatDateTime } from "@/i18n/format";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type SecretDeliveries } from "@/lib/api";
import { isAccessDenied } from "@/lib/apiTransport";
import { useRuntimeOperationExecution } from "@/lib/capabilities";
import { useApiQuery } from "@/lib/query";

type Receipt = SecretDeliveries["consumers"][number];

// A consumer's high-water marks can advance independently. Refuse a badge
// that contradicts the underlying versions, including a concurrent rotation.
function deliveryState(row: Receipt, version: number) {
  const { injected_version: written, verified_version: verified } = row;
  if (!Number.isSafeInteger(written) || !Number.isSafeInteger(verified) || written < 1 || written > version || verified < 0 || verified > written)
    return "unknown";
  const expected = verified === version ? "verified" : written === version ? "injected" : "behind";
  return row.state === expected ? expected : "unknown";
}

function ConsumerReport({ row, version }: { row: Receipt; version: number }) {
  const { t } = useTranslation();
  const state = deliveryState(row, version);
  const status = {
    verified: t("secrets.delivery.verified"),
    injected: t("secrets.delivery.injected"),
    behind: t("secrets.delivery.behind"),
    unknown: t("secrets.delivery.unknown"),
  };
  const action = {
    verified: null,
    injected: t("secrets.delivery.reload"),
    behind: t("secrets.delivery.agent"),
    unknown: t("secrets.delivery.check"),
  };
  return (
    <li className="grid gap-2 rounded-control border border-border p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="break-all font-medium">{row.consumer}</span>
        <StatusBadge value={state} tone={state === "verified" ? "success" : "warning"} label={status[state]} />
      </div>
      {state !== "unknown" && (
        <div className="grid gap-2 sm:grid-cols-2">
          <div>
            <p>{t("secrets.delivery.written", { version: String(row.injected_version) })}</p>
            {row.injected_at && (
              <time className="text-caption text-muted-foreground" dateTime={row.injected_at}>
                {formatDateTime(row.injected_at)}
              </time>
            )}
          </div>
          <div>
            <p>{row.verified_version ? t("secrets.delivery.confirmed", { version: String(row.verified_version) }) : t("secrets.delivery.none")}</p>
            {row.verified_version > 0 && row.verified_at && (
              <time className="text-caption text-muted-foreground" dateTime={row.verified_at}>
                {formatDateTime(row.verified_at)}
              </time>
            )}
          </div>
        </div>
      )}
      {action[state] && <p>{action[state]}</p>}
    </li>
  );
}

export function SecretDeliveriesPanel({ name, version }: { name: string; version: number }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const canRead = useCan("secrets:read");
  const operation = useRuntimeOperationExecution("listSecretDeliveries");
  const enabled = canRead && operation.runnable;
  const query = useApiQuery(["secret-deliveries", user?.tenant_id, user?.subject, name, version], ({ signal }) => api.secretDeliveries(name, signal), {
    enabled,
    retry: false,
    gcTime: 0,
    live: { intervalMs: 15000 },
  });
  const denied = !canRead || operation.state === "denied" || isAccessDenied(query.errorValue);
  const data = query.data;
  function content() {
    if (denied) return <p>{t("secrets.delivery.denied")}</p>;
    if (operation.checking || (enabled && query.loading)) return <p>{t("secrets.delivery.loading")}</p>;
    if (
      !enabled ||
      query.errorValue ||
      !data ||
      data.name !== name ||
      !Array.isArray(data.consumers) ||
      data.consumers.some((row) => !row || typeof row.consumer !== "string" || !row.consumer.trim()) ||
      !Number.isSafeInteger(data.current_version) ||
      data.current_version < 1
    )
      return <p>{t("secrets.delivery.unavailable")}</p>;
    if (data.current_version !== version) return <p>{t("secrets.delivery.mismatch")}</p>;
    if (data.consumers.length === 0) return <p>{t("secrets.delivery.empty")}</p>;
    return (
      <>
        <p className="text-muted-foreground">{t("secrets.delivery.detail")}</p>
        <ul className="grid gap-2">
          {data.consumers.map((row) => (
            <ConsumerReport key={row.consumer} row={row} version={version} />
          ))}
        </ul>
      </>
    );
  }
  return (
    <section className="my-4 grid gap-2 text-sm" aria-labelledby="secret-delivery-heading">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="secret-delivery-heading" className="font-semibold">
          {t("secrets.delivery.title")}
        </h3>
        {enabled && !denied && (
          <Button type="button" variant="outline" size="sm" disabled={query.fetching} onClick={query.refetch}>
            {t("secrets.delivery.refresh")}
          </Button>
        )}
      </div>
      <div aria-live="polite" aria-busy={query.fetching} className="grid gap-2">
        {content()}
      </div>
    </section>
  );
}
