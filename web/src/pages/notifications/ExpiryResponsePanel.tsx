import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { useCan } from "@/components/rbac";
import { ExpiryRecovery } from "./ExpiryRecovery";
import { expiryResponseLabel } from "@/lib/notificationAttention";
import { useTranslation } from "@/i18n/I18nProvider";
import type { Notification } from "@/lib/api";
import { useQueryClient } from "@/lib/query";
import { api } from "@/lib/api";
import { who } from "@/lib/people";

type Props = { notification: Notification; onFollow: (id: string) => Promise<void> };

function useReplyWindow(notification: Notification) {
  const r = notification.response;
  const [now, setNow] = useState(Date.now);
  const deadline = r?.state === "waiting" ? Date.parse(r.due_at) : NaN;
  // An open tab can cross its reply deadline without any server update.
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
  return deadline > now;
}

export function NextExpiryReply({ notification, onReview }: { notification: Notification; onReview: (notice: Notification) => void }) {
  const { t, formatDateTime } = useTranslation();
  const inTime = useReplyWindow(notification);
  if (!inTime || !notification.response?.assigned_to_you || !notification.delivered_at || notification.destination !== "notification.expiry_owner") return null;
  return (
    <section aria-labelledby="next-expiry-reply-heading" className="ui-panel flex flex-wrap items-center justify-between gap-4 p-comfortable">
      <div className="grid min-w-0 gap-1">
        <h2 id="next-expiry-reply-heading" className="text-title font-semibold">
          {t("notifications.response.nextTitle")}
        </h2>
        <p className="wrap-anywhere font-medium">{notification.subject || notification.certificate_id || notification.id}</p>
        <p className="text-sm font-medium">
          {t("notifications.response.deadline", { time: formatDateTime(notification.response.due_at, undefined, { timeStyle: "long" }) })}
        </p>
        <p className="max-w-3xl text-sm text-muted-foreground">{t("notifications.response.nextExplain")}</p>
      </div>
      <Button type="button" onClick={() => onReview(notification)}>
        {t("notifications.response.nextReview")}
      </Button>
    </section>
  );
}

export function ExpiryResponsePanel({ notification, onFollow }: Props) {
  const { t, formatDateTime } = useTranslation();
  const query = useQueryClient();
  const canWrite = useCan("notifications:write");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [confirm, setConfirm] = useState(false);
  const r = notification.response;
  const inTime = useReplyWindow(notification);
  if (!r) return null;
  const key = ["alert-center", "detail", notification.id];
  const waiting = r.state === "waiting";
  // The local cutoff can precede the next escalation decision. Only the
  // server can confirm who took over, even if the first email was sent.
  const pendingAfterDeadline =
    waiting && !inTime && !!notification.delivered_at && !r.accepted_at && !r.decided_at && !r.next_id && new Date(r.due_at).getUTCFullYear() > 1;
  const replyTime = (value: string) => formatDateTime(value, undefined, { timeStyle: "long" });
  const recovery = r.recovery;
  const available = recovery?.state !== "resolved" && canWrite && r.assigned_to_you && !!notification.delivered_at && (inTime || r.state === "accepted");
  async function act(action: "accept" | "handoff" | "follow") {
    if (busy || (action !== "follow" && !available)) return;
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
        {t(expiryResponseLabel(r, notification.owner_id, notification.certificate_renewed))}{" "}
        {who(r.actor, r.actor_person) || who(r.responder, r.responder_person) || t("notifications.response.unavailable")}
      </p>
      <p className="text-muted-foreground">{t("notifications.response.deadline", { time: replyTime(r.due_at) })}</p>
      {r.accepted_at && r.state !== "accepted" ? (
        <p>
          {t("notifications.response.earlier", {
            person: who(r.responder, r.responder_person) || t("notifications.response.unavailable"),
            time: replyTime(r.accepted_at),
          })}
        </p>
      ) : null}
      {r.decided_at && (r.state === "accepted" || r.decided_at !== r.accepted_at) ? (
        <p>{t("notifications.response.record", { time: replyTime(r.decided_at) })}</p>
      ) : null}
      {waiting && inTime && notification.delivered_at && !canWrite ? <p className="text-risk-critical">{t("notifications.response.readOnly")}</p> : null}
      {pendingAfterDeadline ? (
        <p role="status" className="font-medium text-risk-critical">
          {t("notifications.response.awaitingUpdate")}
        </p>
      ) : waiting ? (
        <p>{t("notifications.response.silence")}</p>
      ) : null}
      {r.state === "accepted" ? (
        <>
          {recovery ? (
            <div className="grid gap-1">
              <p>{t("notifications.recovery.history", { time: formatDateTime(recovery.resolved_at), servers: String(recovery.servers) })}</p>
              <details>
                <summary className="cursor-pointer font-medium">{t("notifications.recovery.receipt")}</summary>
                <code className="break-all">{recovery.evidence_sha256}</code>
              </details>
              {recovery.state === "reopened" && recovery.reopened_at ? (
                <p className="font-medium text-risk-critical">{t("notifications.recovery.reopened", { time: formatDateTime(recovery.reopened_at) })}</p>
              ) : null}
            </div>
          ) : (
            <p>{t("notifications.response.open")}</p>
          )}
          <ExpiryRecovery notification={notification} />
        </>
      ) : null}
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
