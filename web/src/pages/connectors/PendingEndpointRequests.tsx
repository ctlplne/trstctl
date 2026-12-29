import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "@/auth/AuthProvider";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import type { EndpointBinding } from "@/lib/api-types.gen";
import { lifecycleApproval } from "@/lib/lifecycleCommand";
import { changeEvent, forgetPendingBinding, pendingScope, readPendingBindings, type PendingEndpointBinding } from "@/lib/pendingEndpointBindings";

/** The requests this person made for a site that another person has to approve. They stay here
 * after the page that asked was closed, and one press finishes one of them once it is approved. */
export function PendingEndpointRequests({ onComplete }: { onComplete?: (binding: EndpointBinding, reason: string) => Promise<void> | void }) {
  const { t, formatDateTime } = useTranslation();
  const scope = pendingScope(useAuth().user);
  const [items, setItems] = useState<PendingEndpointBinding[]>(() => readPendingBindings(scope));
  const [busy, setBusy] = useState("");
  const [finished, setFinished] = useState<string[]>([]);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const reload = useCallback(() => setItems(readPendingBindings(scope)), [scope]);
  useEffect(() => {
    reload();
    window.addEventListener(changeEvent, reload);
    window.addEventListener("storage", reload);
    return () => {
      window.removeEventListener(changeEvent, reload);
      window.removeEventListener("storage", reload);
    };
  }, [reload]);

  async function finish(item: PendingEndpointBinding) {
    setBusy(item.key);
    const note = (text: string) => setNotes((current) => ({ ...current, [item.key]: text }));
    try {
      const binding = await api.createEndpointBinding(item.request, item.key);
      forgetPendingBinding(scope, item.key);
      setFinished((current) => [...current, t("connectors.pending.done", { site: item.siteName })]);
      await onComplete?.(binding, item.request.reason ?? "");
    } catch (error) {
      const approval = lifecycleApproval(error);
      if (approval?.status === "pending") {
        note(t("connectors.pending.stillWaiting", { site: item.siteName }));
      } else {
        note(t("connectors.pending.closed", { site: item.siteName, reason: error instanceof Error ? error.message : String(error) }));
      }
    } finally {
      setBusy("");
    }
  }

  if (items.length === 0 && finished.length === 0) return null;
  return (
    <section aria-labelledby="pending-endpoint-requests-heading" className="grid gap-3 rounded-control border border-border bg-muted/20 p-4">
      <h2 id="pending-endpoint-requests-heading" className="text-title font-semibold">
        {t("connectors.pending.heading")}
      </h2>
      <p className="max-w-3xl text-sm text-muted-foreground">{t("connectors.pending.help")}</p>
      {finished.map((text) => (
        <p key={text} role="status" className="text-sm font-medium">
          {text}
        </p>
      ))}
      <ul className="grid gap-3">
        {items.map((item) => (
          <li key={item.key} className="grid gap-2 text-sm">
            <div className="flex flex-wrap items-center gap-3">
              <span className="font-medium wrap-anywhere">{t("connectors.pending.item", { site: item.siteName, destination: item.destinationName })}</span>
              <span className="text-muted-foreground">{t("connectors.pending.since", { time: formatDateTime(item.savedAt) })}</span>
              <Button
                type="button"
                size="sm"
                loading={busy === item.key}
                disabled={busy !== ""}
                aria-label={t("connectors.pending.finish", { site: item.siteName })}
                onClick={() => void finish(item)}
              >
                {t("connectors.pending.finishShort")}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={busy !== ""}
                aria-label={t("connectors.pending.dismiss", { site: item.siteName })}
                onClick={() => forgetPendingBinding(scope, item.key)}
              >
                {t("connectors.pending.dismissShort")}
              </Button>
              <Link className="text-primary underline" to="/approvals?status=pending">
                {t("connectors.pending.openApprovals")}
              </Link>
            </div>
            {notes[item.key] ? <p role="status">{notes[item.key]}</p> : null}
          </li>
        ))}
      </ul>
    </section>
  );
}
