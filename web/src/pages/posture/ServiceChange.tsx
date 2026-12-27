import { useTranslation } from "@/i18n/I18nProvider";
import type { ApplicationCatalogComparison } from "@/lib/api";
type Coverage = ApplicationCatalogComparison["services"][number];
export const changeReasons = {
  dependency_missing: "posture.change.dependency_missing",
  dependency_open: "posture.change.dependency_open",
  ticket_missing: "posture.change.ticket_missing",
  ticket_stale: "posture.change.ticket_stale",
  ticket_future: "posture.change.ticket_future",
  ticket_owner: "posture.change.ticket_owner",
  approval_missing: "posture.change.approval_missing",
  approval_changed: "posture.change.approval_changed",
  approval_denied: "posture.change.approval_denied",
  approval_late: "posture.change.approval_late",
  delivery_outside_window: "posture.change.delivery_outside_window",
  delivery_overdue: "posture.change.delivery_overdue",
  exception_expired: "posture.change.exception_expired",
  exception_changed: "posture.change.exception_changed",
  exception_incomplete: "posture.change.exception_incomplete",
  change_reason_missing: "posture.change.change_reason_missing",
  impact_missing: "posture.change.impact_missing",
} as const;
const actions = {
  review: "posture.change.review",
  refresh: "posture.change.refresh",
  reopen: "posture.change.reopen",
  reassign: "posture.change.reassign",
  confirm: "posture.change.confirm",
  none: "posture.change.none",
} as const;
const depStates = {
  open: "posture.change.open",
  missing: "posture.change.missing",
  verified: "posture.change.verified",
  rolled_back: "posture.change.rolled_back",
} as const;
const windows = { current: "posture.change.current", upcoming: "posture.change.upcoming", ended: "posture.change.ended" } as const;
const dueStates = { met: "posture.change.met", late: "posture.change.late", overdue: "posture.change.overdue", pending: "posture.change.pending" } as const;
const exceptions = {
  unknown: "posture.change.unknownEx",
  active: "posture.change.activeEx",
  expired: "posture.change.expiredEx",
  changed: "posture.change.mismatchEx",
} as const;

function label<T extends Record<string, string>>(labels: T, key: string | undefined, fallback: T[keyof T]): T[keyof T] {
  return key && Object.prototype.hasOwnProperty.call(labels, key) ? labels[key as keyof T] : fallback;
}

function Ticket({ change }: { change: NonNullable<Coverage["change"]> }) {
  const { t, formatDateTime: date } = useTranslation();
  const { plan } = change;
  const { report } = plan;
  const decision = report?.approval;
  const exception = report?.exception;
  return (
    <div className="grid min-w-0 gap-1 rounded-md border border-border p-3 text-sm">
      <h5 className="font-medium">{t(label(actions, change.action, actions.review), { ticket: plan.ticket_id })}</h5>
      <p>
        {t("posture.change.from", { system: plan.system, ticket: plan.ticket_id })}
        {report && <> · {t(report.status === "closed" ? "posture.change.closedTicket" : "posture.change.openTicket")}</>}
      </p>
      <p>{plan.reason}</p>
      <p>
        {t(label(windows, change.window, windows.ended))} · {t("posture.change.period", { start: date(plan.window_start), end: date(plan.window_end) })}
      </p>
      <p>
        {t("posture.change.deadline", { time: date(plan.due_at) })} · {t(label(dueStates, change.deadline, dueStates.pending))}
      </p>
      {report && (
        <>
          <p>{t("posture.change.assignee", { team: report.assignee })}</p>
          <p className="text-caption text-muted-foreground">
            {t("posture.change.reported", { revision: report.revision, time: date(report.reported_at), expiry: date(report.valid_until) })}
          </p>
        </>
      )}
      {decision && (
        <p>
          {t(decision.decision === "approved" ? "posture.change.approved" : "posture.change.denied", {
            by: decision.by,
            id: decision.id,
            time: date(decision.at),
          })}
        </p>
      )}
      {exception && (
        <>
          <p className="font-medium">{t(label(exceptions, change.exception_state, "posture.change.unknownEx"))}</p>
          <p>
            {t("posture.change.exception", {
              id: exception.id,
              by: exception.by,
              time: date(exception.at),
              end: date(exception.expires_at),
            })}
          </p>
          <p>{exception.reason}</p>
        </>
      )}
      <details>
        <summary className="cursor-pointer font-medium">{t("posture.change.scope")}</summary>
        <dl className="grid gap-1 break-all text-caption">
          <dt>{t("posture.change.expected")}</dt>
          <dd>
            <code>{change.scope_digest}</code>
          </dd>
          {decision && (
            <>
              <dt>{t("posture.change.approvalDigest")}</dt>
              <dd>
                <code>{decision.scope_digest}</code>
              </dd>
            </>
          )}
          {exception && (
            <>
              <dt>{t("posture.change.exceptionDigest")}</dt>
              <dd>
                <code>{exception.scope_digest}</code>
              </dd>
            </>
          )}
          <dt>{t("posture.change.case")}</dt>
          <dd>
            <code>{change.case_id}</code>
          </dd>
        </dl>
      </details>
      <p className="text-caption text-muted-foreground">{t("posture.change.notice")}</p>
    </div>
  );
}

export function ServiceChange({ service }: { service: Coverage }) {
  const { t } = useTranslation();
  return (
    <>
      {service.owner_id && <p>{t("posture.change.owner", { team: service.owner_id })}</p>}
      {service.dependencies?.map((d, i) => (
        <p key={i}>
          <span>{t("posture.change.depends", { service: d.service, environment: d.environment, owner: d.owner_id || t("posture.change.noOwner") })}</span> ·{" "}
          {t(label(depStates, d.state, depStates.open))}
        </p>
      ))}
      {service.change && <Ticket change={service.change} />}
    </>
  );
}
