import { useState } from "react";
import { Dialog } from "@/components/Dialog";
import { ErrorState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import type { Ticket } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";
import { closeTicket, listTickets } from "@/lib/heldActionsApi";
import type { StatusTone } from "@/lib/statusVocab";
import { useLoad } from "@/lib/useLoad";
import { useRetryKey } from "@/lib/useRetryKey";

const systemName: Record<Ticket["system"], MessageKey> = { servicenow: "tickets.system.servicenow", jira: "tickets.system.jira" };
const statusName: Record<Ticket["status"], MessageKey> = {
  opening: "tickets.status.opening",
  open: "tickets.status.open",
  closing: "tickets.status.closing",
  closed: "tickets.status.closed",
  failed: "tickets.status.failed",
};
const statusTone: Record<Ticket["status"], StatusTone> = {
  opening: "operate",
  open: "operate",
  closing: "operate",
  closed: "success",
  failed: "critical",
};

/** The ServiceNow and Jira tickets of one certificate or incident, or all of them, with their close. */
export function TicketsPanel({ certificateId, incidentId }: { certificateId?: string; incidentId?: string }) {
  const { t, formatDateTime } = useTranslation();
  const canRead = useCan("incidents:read");
  const canClose = useCan("incidents:write");
  const subject = certificateId ?? incidentId ?? "all";
  const list = useLoad(canRead ? (signal) => listTickets({ certificateId, incidentId }, signal) : null, [subject, canRead]);
  const [closing, setClosing] = useState<Ticket | null>(null);
  const [reason, setReason] = useState("");
  const [transition, setTransition] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const key = useRetryKey();

  const items = list.data?.items ?? [];
  if (!canRead) return null;
  if (list.error) return <ErrorState title={t("tickets.loadFailed")}>{apiProblemMessage(list.error, t("tickets.loadFailed"))}</ErrorState>;
  if (items.length === 0) return null;

  const name = (ticket: Ticket) => ticket.number || t("tickets.noNumber");
  const headingID = `tickets-${subject}`;

  async function close(ticket: Ticket) {
    const body = { reason: reason.trim(), ...(transition.trim() ? { transition: transition.trim() } : {}) };
    setBusy(true);
    setError(null);
    try {
      await closeTicket(ticket.id, body, key.keyFor({ id: ticket.id, ...body }));
      key.finish();
      setClosing(null);
      list.reload();
    } catch (err) {
      setError(apiProblemMessage(err, t("tickets.closeFailed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby={headingID} className="rounded-panel border border-border bg-background p-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 id={headingID} className="font-semibold">
          {t("tickets.heading")}
        </h4>
        <Button type="button" size="sm" variant="outline" onClick={list.reload}>
          {t("tickets.refresh")}
        </Button>
      </div>
      <ul className="mt-2 grid gap-3">
        {items.map((ticket) => (
          <li key={ticket.id} className="grid gap-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium">{t("tickets.name", { system: t(systemName[ticket.system]), number: name(ticket) })}</span>
              <StatusBadge value={ticket.status} label={t(statusName[ticket.status])} tone={statusTone[ticket.status]} />
            </div>
            {ticket.summary ? <span className="wrap-break-word">{ticket.summary}</span> : null}
            <span className="text-caption text-muted-foreground">
              {ticket.state ? t("tickets.stateRead", { state: ticket.state, time: formatDateTime(ticket.updated_at) }) : t("tickets.stateUnread")}
            </span>
            {ticket.problem ? <span role="status">{ticket.problem}</span> : null}
            {canClose && ticket.status === "open" ? (
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="w-fit"
                aria-label={t("tickets.closeLabel", { number: name(ticket) })}
                onClick={() => {
                  setError(null);
                  setReason("");
                  setTransition("");
                  setClosing(ticket);
                }}
              >
                {t("tickets.close")}
              </Button>
            ) : null}
          </li>
        ))}
      </ul>
      <Dialog open={closing !== null} onClose={() => !busy && setClosing(null)} titleId={`${headingID}-close`}>
        {closing ? (
          <>
            <h3 id={`${headingID}-close`} className="text-title">
              {t("tickets.confirmTitle", { number: name(closing) })}
            </h3>
            <div className="grid gap-3">
              <Field label={t("tickets.reason")} description={t("tickets.reasonHelp")} required>
                {(control) => <Textarea {...control} value={reason} maxLength={1000} onChange={(event) => setReason(event.target.value)} />}
              </Field>
              {closing.system === "jira" ? (
                <Field label={t("tickets.transition")} description={t("tickets.transitionHelp")}>
                  {(control) => <Input {...control} value={transition} maxLength={100} onChange={(event) => setTransition(event.target.value)} />}
                </Field>
              ) : null}
            </div>
            {error ? <ErrorState title={t("tickets.closeFailed")}>{error}</ErrorState> : null}
            <div className="flex flex-wrap gap-2">
              <Button type="button" loading={busy} disabled={reason.trim() === ""} onClick={() => void close(closing)}>
                {t("tickets.confirm", { number: name(closing) })}
              </Button>
              <Button type="button" variant="outline" disabled={busy} onClick={() => setClosing(null)}>
                {t("tickets.cancel")}
              </Button>
            </div>
          </>
        ) : null}
      </Dialog>
    </section>
  );
}
