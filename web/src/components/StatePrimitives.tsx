import type { ReactNode } from "react";
import { useTranslation } from "@/i18n/I18nProvider";
import { HeldByAgentLink } from "@/components/HeldByAgentLink";
import { approvalRequestHref, waitingRequestInText } from "@/lib/approvalWaiting";

export function LoadingState({ children }: { children: ReactNode }) {
  return (
    <p role="status" data-state-primitive="loading" className="flex items-center gap-2 text-sm text-muted-foreground">
      <span aria-hidden="true" className="h-3.5 w-3.5 rounded-full border-2 border-muted-foreground/30 border-t-brand-accent motion-safe:animate-spin" />
      {children}
    </p>
  );
}

/** A refusal that only waits for another person's approval is a state, not a
 * failure: it says who can decide and leads to the request. */
function WaitingState({ message, request }: { message: string; request: string }) {
  const { t } = useTranslation();
  return (
    <div role="status" data-state-primitive="waiting" className="ui-panel min-w-0 max-w-full px-3 py-2 text-sm wrap-anywhere">
      <p className="font-medium">{t("approval.waiting.title")}</p>
      <p className="mt-1 min-w-0 text-muted-foreground">{message.replace(/ \(HTTP 403\)$/, "")}</p>
      <a className="mt-1 inline-block text-brand-accent underline" href={approvalRequestHref(request)}>
        {t("approval.waiting.open")}
      </a>
    </div>
  );
}

export function ErrorState({ title, children }: { title: string; children?: ReactNode }) {
  const request = typeof children === "string" ? waitingRequestInText(children) : null;
  if (request) return <WaitingState message={children as string} request={request} />;
  return (
    <div
      role="alert"
      data-state-primitive="error"
      className="min-w-0 max-w-full rounded-control border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm wrap-anywhere"
    >
      <p className="font-medium text-destructive">{title}</p>
      {children && (
        <div className="mt-1 min-w-0 text-muted-foreground">
          {children}
          <HeldByAgentLink message={children} />
        </div>
      )}
    </div>
  );
}

export function PermissionDeniedState({ children }: { children: ReactNode }) {
  const { t } = useTranslation();

  return (
    <div
      role="alert"
      data-state-primitive="permission-denied"
      className="min-w-0 max-w-full rounded-control border border-status-warning/40 bg-status-warning/10 px-3 py-2 text-sm wrap-anywhere"
    >
      <p className="font-medium text-status-warning">{t("state.permissionDenied")}</p>
      <div className="mt-1 min-w-0 text-muted-foreground">{children}</div>
    </div>
  );
}

export function UnavailableState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div
      data-state-primitive="unavailable"
      className="min-w-0 max-w-full rounded-control border border-dashed border-border bg-muted/30 px-3 py-2 text-sm text-muted-foreground wrap-anywhere"
    >
      <p className="font-medium text-foreground">{title}</p>
      {children && <div className="mt-1 min-w-0">{children}</div>}
    </div>
  );
}
