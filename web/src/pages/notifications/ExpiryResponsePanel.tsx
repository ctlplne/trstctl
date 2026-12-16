import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import type { Notification } from "@/lib/api";
import { useQueryClient } from "@/lib/query";
import { api } from "@/lib/api";

type Props = { notification: Notification; onFollow: (id: string) => Promise<void> };

export function ExpiryResponsePanel({ notification, onFollow }: Props) {
  const { t, formatDateTime } = useTranslation();
  const query = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [confirm, setConfirm] = useState(false);
  const r = notification.response;
  const [now, setNow] = useState(Date.now);
  const deadline = r?.state === "waiting" ? Date.parse(r.due_at) : NaN;
  // An open dialog can cross its reply deadline without any server update.
  // Refresh only the controls. The server still decides who can accept.
  useEffect(() => {
    if (!Number.isFinite(deadline) || deadline <= now) return;
    const refresh = () => setNow(Date.now());
    const timer = window.setTimeout(refresh, Math.min(2147483647, Math.max(1, deadline - Date.now())));
    window.addEventListener("focus", refresh);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", refresh);
    };
  }, [deadline, now]);
  if (!r) return null;
  const key = ["alert-center", "detail", notification.id];
  const waiting = r.state === "waiting";
  const available = r.assigned_to_you && !!notification.delivered_at && (deadline > now || r.state === "accepted");
  async function act(action: "accept" | "handoff" | "follow") {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      if (action === "follow" && r?.next_id) {
        await onFollow(r.next_id);
        return;
      }
      const updated = action === "accept" ? await api.acceptExpiryNotice(notification.id) : await api.handOffExpiryNotice(notification.id);
      query.setQueryData(key, { ...notification, ...updated });
      void query.invalidateQueries({ queryKey: ["alert-center", "notifications"] });
      void query.invalidateQueries({ queryKey: ["header-alerts"] });
    } catch (err) {
      setError(err instanceof Error ? err.message : t("notifications.response.failure"));
    } finally {
      setConfirm(false);
      setBusy(false);
      void query.invalidateQueries({ queryKey: key });
    }
  }
  return (
    <section aria-label={t("notifications.response.title")} className="grid gap-2 rounded-md border bg-muted/30 p-4 text-sm">
      <h3 className="font-semibold">{t("notifications.response.title")}</h3>
      <p aria-live="polite" className="wrap-anywhere">
        {t(`notifications.response.${r.state}`)} {r.actor || r.responder || t("notifications.response.unavailable")}
      </p>
      <p className="text-muted-foreground">{t("notifications.response.deadline", { time: formatDateTime(r.due_at) })}</p>
      {r.decided_at ? <p>{t("notifications.response.record", { time: formatDateTime(r.decided_at) })}</p> : null}
      {waiting ? <p>{t("notifications.response.silence")}</p> : null}
      {r.state === "accepted" ? <p>{t("notifications.response.open")}</p> : null}
      {available ? (
        <div className="flex flex-wrap items-center gap-2">
          {waiting && !confirm ? (
            <Button size="sm" disabled={busy} onClick={() => void act("accept")}>
              {t("notifications.response.accept")}
            </Button>
          ) : null}
          {confirm ? (
            <>
              <p className="w-full">{t("notifications.response.confirm")}</p>
              <Button size="sm" disabled={busy} onClick={() => void act("handoff")}>
                {t("notifications.response.send")}
              </Button>
              <Button size="sm" variant="outline" disabled={busy} onClick={() => setConfirm(false)}>
                {t("notifications.response.cancel")}
              </Button>
            </>
          ) : (
            <Button size="sm" variant="outline" disabled={busy} onClick={() => setConfirm(true)}>
              {t("notifications.response.pass")}
            </Button>
          )}
        </div>
      ) : null}
      {r.next_id ? (
        <Button size="sm" variant="outline" disabled={busy} onClick={() => void act("follow")}>
          {t("notifications.response.next")}
        </Button>
      ) : null}
      {error ? (
        <p role="alert" className="wrap-anywhere text-risk-critical">
          {error}
        </p>
      ) : null}
    </section>
  );
}
