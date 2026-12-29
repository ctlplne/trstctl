import { Num } from "@/components/typography";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { api, type Notification } from "@/lib/api";
import { useApiQuery } from "@/lib/query";
import { who } from "@/lib/people";

// The route of a notice in an expiry case, read from its key: expiry[-kind]:<certificate>.
const caseSteps = {
  expiry: "notifications.case.team",
  "expiry-person": "notifications.case.person",
  "expiry-backup": "notifications.case.backup",
  "expiry-transfer": "notifications.case.transfer",
  "expiry-reassigned": "notifications.case.reassigned",
  "expiry-unanswered": "notifications.case.unanswered",
  "expiry-reopened": "notifications.case.reopened",
  "expiry-reopened-owner": "notifications.case.reopenedOwner",
  "expiry-recovery": "notifications.case.recovery",
} satisfies Record<string, MessageKey>;

function caseStep(notice: Notification): MessageKey | undefined {
  const prefix = notice.idempotency_key?.split(":", 1)[0] ?? "";
  return (caseSteps as Record<string, MessageKey>)[prefix];
}

// ExpiryCaseHistory lists every notice of one certificate's expiry case in
// order (B3-05): the team notice, the personal request, escalations,
// transfers and recovery, with each one's delivery and response state.
export function ExpiryCaseHistory({ certificateId }: { certificateId: string }) {
  const { t, formatDateTime } = useTranslation();
  const history = useApiQuery(["alert-center", "expiry-case", certificateId], () => api.notifications({ expiryCase: certificateId, order: "asc", limit: 100 }));
  const items = history.data?.items ?? [];
  return (
    <section aria-labelledby="expiry-case-history-title" className="min-w-0">
      <h3 id="expiry-case-history-title" className="text-sm font-semibold">
        {t("notifications.case.heading")}
      </h3>
      {history.loading ? (
        <p className="mt-1 text-sm text-muted-foreground">{t("notifications.case.loading")}</p>
      ) : history.error ? (
        <p className="mt-1 text-sm text-muted-foreground">{t("notifications.case.unavailable")}</p>
      ) : (
        <ol className="mt-2 grid min-w-0 gap-2 text-sm">
          {items.map((notice) => {
            const step = caseStep(notice);
            return (
              <li key={notice.id} className="min-w-0 border-t border-border pt-2 wrap-anywhere">
                <p className="font-medium">
                  {step ? t(step) : notice.kind || notice.destination} · <Num>{formatDateTime(notice.created_at)}</Num>
                </p>
                <p className="text-muted-foreground">
                  {t("notifications.case.delivery", { status: notice.status })}
                  {notice.response
                    ? " · " +
                      t("notifications.case.response", {
                        state: notice.response.state,
                        actor:
                          who(notice.response.actor, notice.response.actor_person) || who(notice.response.responder, notice.response.responder_person) || "-",
                      })
                    : ""}
                </p>
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}
