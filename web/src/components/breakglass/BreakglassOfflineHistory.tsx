import { useTranslation } from "@/i18n/I18nProvider";
import type { BreakglassOfflineCertificateList } from "@/lib/api-types.gen";
import { req } from "@/lib/apiTransport";
import { useApiQuery } from "@/lib/query";
import { who } from "@/lib/people";

/** Emergency certificates that the disconnected signer issued, after they were reconciled. */
export function BreakglassOfflineHistory() {
  const { t, formatDateTime } = useTranslation();
  const list = useApiQuery(["breakglass-offline-certificates"], () => req<BreakglassOfflineCertificateList>("/api/v1/breakglass/offline-certificates"), {
    retry: false,
  });
  const items = list.data?.items ?? [];
  if (items.length === 0) return null;
  return (
    <details open className="rounded-panel border border-border bg-card">
      <summary className="cursor-pointer px-4 py-3 font-medium">{t("breakglass.offline.title")}</summary>
      <ul className="grid gap-3 border-t border-border p-4 text-sm">
        {items.map((item) => (
          <li key={item.request_id} className="rounded-control border border-border p-3">
            <p className="wrap-break-word font-medium">{item.subject}</p>
            <p className="text-muted-foreground">
              {t("breakglass.offline.issued", { time: formatDateTime(item.issued_at), end: formatDateTime(item.not_after) })}
            </p>
            <p className="wrap-break-word">{t("breakglass.offline.reason", { reason: item.reason })}</p>
            <p className="wrap-break-word">
              {t(item.requester_named ? "breakglass.offline.askedNamed" : "breakglass.offline.askedNotProven", {
                name: who(item.requester, item.requester_person) || t("breakglass.offline.nobody"),
              })}
            </p>
            <p className="wrap-break-word">{t("breakglass.offline.approved", { names: item.approvals.join(", ") })}</p>
          </li>
        ))}
      </ul>
    </details>
  );
}
