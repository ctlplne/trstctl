import { useState } from "react";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type ApplicationCatalogComparison, type ApplicationTicketSelection, type ApplicationTicketStatus } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery, useQueryClient } from "@/lib/query";

type Action = ApplicationTicketSelection["action"];
type Change = NonNullable<ApplicationCatalogComparison["services"][number]["change"]>;
type Open = (app: string, reviewID?: string) => void;

function matches(a: ApplicationTicketSelection, b: ApplicationTicketSelection) {
  return (
    a.application_id === b.application_id &&
    a.review_id === b.review_id &&
    a.case_id === b.case_id &&
    a.scope_digest === b.scope_digest &&
    a.action === b.action
  );
}

function saveCatalog(content: string) {
  const url = URL.createObjectURL(new Blob([content], { type: "application/json" }));
  try {
    const link = document.createElement("a");
    link.href = url;
    link.download = "observed-catalog.json";
    link.click();
  } finally {
    URL.revokeObjectURL(url);
  }
}

function Delivery({ queued, open, reload }: { queued: ApplicationTicketStatus; open: Open; reload: () => void }) {
  const { t } = useTranslation();
  const client = useQueryClient();
  const [done, setDone] = useState(false);
  const receipt = useApiQuery<ApplicationTicketStatus>(
    ["application-ticket", queued.request_id],
    async ({ signal }) => {
      const out = await api.getApplicationTicketSync(queued.request_id, signal);
      if (out.request_id !== queued.request_id || !matches(out.selection, queued.selection)) throw new Error();
      if (out.status === "observed" && (!out.result_review_id || !out.catalog_file || !out.catalog_sha256)) throw new Error();
      if (["observed", "conflict", "superseded", "failed", "dead", "recovery_required"].includes(out.status)) {
        setDone(true);
        void client.invalidateQueries({ queryKey: ["application-estate"], refetchType: "none" });
      }
      return out;
    },
    { retry: false, gcTime: 0, live: done ? undefined : { intervalMs: 4000 } },
  );
  const out = receipt.error === null ? receipt.data : null;
  const observed = out?.status === "observed";
  return (
    <div className="grid gap-2">
      <p className="text-caption break-all">{t("posture.ticketSync.request", { id: queued.request_id })}</p>
      <p role="status">
        {t(
          receipt.error !== null
            ? "posture.ticketSync.unavailable"
            : observed
              ? "posture.ticketSync.observed"
              : out?.status === "conflict"
                ? "posture.ticketSync.conflict"
                : out?.status === "superseded"
                  ? "posture.ticketSync.superseded"
                  : done
                    ? "posture.ticketSync.stalled"
                    : "posture.ticketSync.pending",
        )}
      </p>
      <div className="flex flex-wrap gap-2">
        {observed && out?.result_review_id && out.catalog_file ? (
          <>
            <Button
              type="button"
              size="sm"
              onClick={() => {
                client.setQueryData(["application-review", queued.selection.application_id, out.result_review_id], {
                  review_id: out.result_review_id,
                  catalog_sha256: out.catalog_sha256,
                });
                open(queued.selection.application_id, out.result_review_id);
              }}
            >
              {t("posture.ticketSync.open")}
            </Button>
            <Button type="button" size="sm" variant="outline" onClick={() => out.catalog_file && saveCatalog(out.catalog_file)}>
              {t("posture.ticketSync.download")}
            </Button>
          </>
        ) : out?.status === "conflict" ? (
          <Button type="button" size="sm" onClick={reload}>
            {t("posture.ticketSync.refresh")}
          </Button>
        ) : (
          <Button type="button" size="sm" variant="outline" disabled={receipt.fetching} onClick={receipt.refetch}>
            {t("posture.ticketSync.check")}
          </Button>
        )}
      </div>
    </div>
  );
}

export function TicketSync({ app, reviewID, change, owner, open }: { app: string; reviewID: string; change: Change; owner?: string; open: Open }) {
  const { t } = useTranslation();
  const [shown, setShown] = useState(false);
  const [busy, setBusy] = useState(false);
  const [queued, setQueued] = useState<ApplicationTicketStatus>();
  const [retry, setRetry] = useState<{ key: string; action: Action }>();
  const [error, setError] = useState<"denied" | "superseded" | "binding" | "ambiguous">();
  const suggested = change.action;
  async function send(action: Action) {
    if (busy) return;
    const key = retry?.key ?? newIdempotencyKey();
    const input = { application_id: app, review_id: reviewID, case_id: change.case_id, scope_digest: change.scope_digest, action };
    setBusy(true);
    setError(undefined);
    try {
      const result = await api.syncApplicationTicket(input, key);
      if (!result.request_id || !matches(result.selection, input)) throw new Error();
      setRetry(undefined);
      setQueued(result);
    } catch (e) {
      const status = typeof e === "object" && e !== null && "status" in e ? e.status : 0;
      if (status === 403 || status === 409 || status === 422) {
        setRetry(undefined);
        setError(status === 403 ? "denied" : status === 409 ? "superseded" : "binding");
      } else {
        setRetry({ key, action });
        setError("ambiguous");
      }
    } finally {
      setBusy(false);
    }
  }
  if (!shown)
    return (
      <div>
        <Button type="button" size="sm" variant="outline" onClick={() => setShown(true)}>
          {t("posture.ticketSync.start")}
        </Button>
      </div>
    );
  if (queued && !busy && !error) return <Delivery queued={queued} open={open} reload={() => void send("refresh")} />;
  return (
    <div className="grid gap-2 rounded-control bg-muted p-3">
      <p className="text-caption">{t("posture.ticketSync.explain")}</p>
      {error && (
        <p role="alert">
          {t(
            error === "denied"
              ? "posture.ticketSync.denied"
              : error === "superseded"
                ? "posture.ticketSync.superseded"
                : error === "binding"
                  ? "posture.ticketSync.binding"
                  : "posture.ticketSync.ambiguous",
          )}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        {retry ? (
          <Button type="button" size="sm" disabled={busy} onClick={() => void send(retry.action)}>
            {t("posture.ticketSync.retry")}
          </Button>
        ) : (
          !error && (
            <>
              {(suggested === "reopen" || suggested === "review" || suggested === "confirm" || (suggested === "reassign" && owner)) && (
                <Button type="button" size="sm" disabled={busy} onClick={() => void send(suggested)}>
                  {suggested === "reassign"
                    ? t("posture.ticketSync.reassign", { owner: owner ?? "" })
                    : t(
                        suggested === "reopen"
                          ? "posture.ticketSync.reopen"
                          : suggested === "review"
                            ? "posture.ticketSync.review"
                            : "posture.ticketSync.confirm",
                      )}
                </Button>
              )}
              <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void send("refresh")}>
                {t("posture.ticketSync.refresh")}
              </Button>
            </>
          )
        )}
        <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={() => setShown(false)}>
          {t("posture.ticketSync.cancel")}
        </Button>
      </div>
    </div>
  );
}
