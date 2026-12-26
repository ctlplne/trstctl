import { useState } from "react";
import { ShowMore, useShowMore } from "@/components/ShowMore";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import { useApiQuery } from "@/lib/query";
import { HandOverFacts } from "@/pages/identities/HandOverDialog";

/** The sites that somebody else looks after now, the newest first: who took each one, when, and what they were given. */
export function HandedOverSites() {
  const { t, formatDateTime } = useTranslation();
  const [open, setOpen] = useState(false);
  const list = useApiQuery(["identities", "handed-over"], () => api.handedOverIdentities(), { enabled: open });
  const items = list.data?.items ?? [];
  const more = useShowMore(items, 25);
  return (
    <details className="mt-4 rounded-panel border border-border bg-card p-4 text-sm" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary className="cursor-pointer font-semibold">{t("handOver.list")}</summary>
      <p className="mt-1 text-muted-foreground">{t("handOver.listHelp")}</p>
      {list.loading && <LoadingState>{t("handOver.listLoading")}</LoadingState>}
      {list.error && <ErrorState title={t("handOver.listFailed")}>{list.error}</ErrorState>}
      {list.data && items.length === 0 && <p className="mt-3">{t("handOver.listEmpty")}</p>}
      <ul className="mt-3 grid gap-3">
        {more.visible.map((item, index) => (
          <li key={item.identity_id} className="grid gap-1 rounded-control border border-border bg-muted/20 p-3" {...more.itemProps(index)}>
            <p className="font-semibold">{item.name}</p>
            {item.handed_to && item.handed_over_at && <p>{t("handOver.taken", { name: item.handed_to, time: formatDateTime(item.handed_over_at) })}</p>}
            <HandOverFacts item={item} />
          </li>
        ))}
      </ul>
      <ShowMore state={more} />
    </details>
  );
}
