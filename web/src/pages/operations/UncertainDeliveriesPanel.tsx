import { useState } from "react";
import { Link } from "react-router-dom";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, ApiError, type UncertainDelivery } from "@/lib/api";
import { useApiQuery } from "@/lib/query";

// Deliveries whose outcome is unknown, on the Operations page.
//
// An external call whose answer was lost may or may not have happened, so the
// control plane refuses to suspend, erase or restore the tenant over it and no
// amount of waiting changes that. This panel lists each blocking row by the
// tenant's own reference and offers the governed release: the first press opens
// an approval request over the exact markers, the second (after approval)
// executes it. The tenant's approval rule, including the single-operator mark,
// is applied on the Approvals page, never here.

const ACKNOWLEDGMENT = "the remote system may have completed this work";

export const uncertainDeliveriesQueryKey = ["uncertain-deliveries"] as const;

export function UncertainDeliveriesPanel() {
  const { t } = useTranslation();
  const canAdmin = useCan("*");
  const list = useApiQuery(uncertainDeliveriesQueryKey, () => api.uncertainDeliveries(), { enabled: canAdmin, retry: false });
  const [target, setTarget] = useState<UncertainDelivery | null>(null);
  const [reason, setReason] = useState("");
  const [acknowledged, setAcknowledged] = useState(false);
  const [requests, setRequests] = useState<Record<number, string>>({});
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ kind: "error" | "success"; text: string } | null>(null);

  if (!canAdmin) return null;
  const items = list.data?.items ?? [];
  if (list.error || (!list.loading && items.length === 0 && !message)) return null;

  // What this page asked for, or what the service says this person asked for
  // before: the list is the same after a reload or a second sign-in.
  const requestOf = (row: UncertainDelivery) => requests[row.ref] ?? row.release?.approval_request_id;

  async function submit(row: UncertainDelivery) {
    // An approved request already holds the reason and the acknowledgment.
    const input = row.release?.approved
      ? { approval_request_id: row.release.approval_request_id }
      : { reason: reason.trim(), acknowledge: ACKNOWLEDGMENT, approval_request_id: requestOf(row) };
    setBusy(true);
    setMessage(null);
    try {
      const res = await api.releaseUncertainDelivery(row.ref, input, crypto.randomUUID());
      if (res.state === "released") {
        setMessage({ kind: "success", text: t("operations.uncertain.released", { count: res.released_markers }) });
        setRequests((current) => {
          const next = { ...current };
          delete next[row.ref];
          return next;
        });
        setTarget(null);
        setReason("");
        setAcknowledged(false);
        list.refetch();
      } else {
        setRequests((current) => ({ ...current, [row.ref]: res.approval_request_id }));
        setMessage({ kind: "success", text: t("operations.uncertain.requested") });
      }
    } catch (error) {
      const detail = error instanceof ApiError ? error.message : t("operations.uncertain.failed");
      setMessage({ kind: "error", text: detail });
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="uncertain-deliveries-heading" className="grid content-start gap-3 border-t border-border pt-4">
      <div>
        <h2 id="uncertain-deliveries-heading" className="text-title font-medium">
          {t("operations.uncertain.heading")}
        </h2>
        <p className="mt-1 text-sm text-muted-foreground">{t("operations.uncertain.description")}</p>
      </div>
      {message ? (
        <p role={message.kind === "error" ? "alert" : "status"} className={message.kind === "error" ? "text-sm text-status-danger" : "text-sm"}>
          {message.text}
          {message.kind === "success" && Object.keys(requests).length > 0 ? (
            <>
              {" "}
              <Link className="underline" to="/approvals">
                {t("operations.uncertain.openApprovals")}
              </Link>
            </>
          ) : null}
        </p>
      ) : null}
      <ul className="grid gap-2">
        {items.map((row) => (
          <li key={row.ref} className="grid gap-2 rounded-md border border-border p-3 text-sm">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <span className="font-mono text-xs">
                {row.ref} {row.destination}
              </span>
              <span className="text-caption text-muted-foreground">{t("operations.uncertain.unresolved", { count: row.unresolved })}</span>
            </div>
            <p>{row.purpose}</p>
            <p className="text-caption text-muted-foreground">
              {row.blocks_offboarding || row.blocks_restore ? t("operations.uncertain.blocks") : t("operations.uncertain.noBlock")}
            </p>
            {!row.releasable ? (
              <p className="text-caption text-muted-foreground">{row.not_releasable_because}</p>
            ) : row.release?.approved ? (
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="font-medium">{t("operations.uncertain.approvedWaits")}</p>
                <Button type="button" size="sm" disabled={busy} onClick={() => void submit(row)}>
                  {t("operations.uncertain.complete")}
                </Button>
              </div>
            ) : target?.ref === row.ref ? (
              <div className="grid gap-2">
                <label className="grid gap-1">
                  <span>{t("operations.uncertain.reason")}</span>
                  <Input value={reason} onChange={(event) => setReason(event.target.value)} />
                </label>
                <label className="flex items-start gap-2">
                  <Checkbox checked={acknowledged} onChange={(event) => setAcknowledged(event.target.checked)} />
                  <span>{t("operations.uncertain.acknowledge")}</span>
                </label>
                <div className="flex flex-wrap justify-end gap-2">
                  <Button type="button" size="sm" variant="ghost" onClick={() => setTarget(null)}>
                    {t("operations.uncertain.cancel")}
                  </Button>
                  <Button type="button" size="sm" disabled={busy || !acknowledged || reason.trim() === ""} onClick={() => void submit(row)}>
                    {requestOf(row) ? t("operations.uncertain.complete") : t("operations.uncertain.request")}
                  </Button>
                </div>
              </div>
            ) : (
              <div className="flex justify-end">
                <Button type="button" size="sm" variant="outline" onClick={() => setTarget(row)}>
                  {requestOf(row) ? t("operations.uncertain.complete") : t("operations.uncertain.release")}
                </Button>
              </div>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}
