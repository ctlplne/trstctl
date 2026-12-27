import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ShowMore, useShowMore } from "@/components/ShowMore";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type IdentityTakeBackResult } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery } from "@/lib/query";
import { HandOverFacts } from "@/pages/identities/HandOverDialog";

/** The way back while the certificate is valid: trstctl renews and watches the site again. It
 * asks what would happen first, and says why when a site cannot come back. */
function TakeBack({ id, name }: { id: string; name: string }) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const [shown, setShown] = useState<IdentityTakeBackResult["items"][number] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function send(preview: boolean) {
    setBusy(true);
    setError(null);
    try {
      const result = await api.takeBackIdentities({ identity_ids: [id], preview }, newIdempotencyKey());
      setShown(result.items[0] ?? null);
      if (result.items[0]?.result === "taken_back") await queryClient.invalidateQueries({ queryKey: ["identities"] });
    } catch (err) {
      setError(apiProblemMessage(err, t("handOver.takeBack.failed")));
    } finally {
      setBusy(false);
    }
  }

  const ready = shown?.result === "would_take_back";
  return (
    <div className="grid gap-1">
      {shown && !ready && <p className="text-muted-foreground">{shown.detail ?? t("handOver.result.takenBack")}</p>}
      {ready && <p>{t("handOver.takeBack.ready", { name })}</p>}
      {error && (
        <p role="alert" className="font-medium text-risk-critical">
          {error}
        </p>
      )}
      <Button type="button" size="sm" variant="outline" className="w-fit" loading={busy} onClick={() => void send(!ready)}>
        {ready ? t("handOver.takeBack.confirm") : t("handOver.takeBack")}
      </Button>
    </div>
  );
}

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
            <TakeBack id={item.identity_id} name={item.name} />
          </li>
        ))}
      </ul>
      <ShowMore state={more} />
      {list.data?.truncated && <p className="mt-2 text-muted-foreground">{t("handOver.listTruncated")}</p>}
    </details>
  );
}
