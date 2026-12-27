import { useState } from "react";
import { Dialog } from "@/components/Dialog";
import { ErrorState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import type { IncidentCloseRequest, IncidentClosure } from "@/lib/api-types.gen";
import { ApiError } from "@/lib/apiTransport";
import { apiProblemMessage } from "@/lib/apiProblem";
import { closeIncidentExecution, getIncidentClosure } from "@/lib/heldActionsApi";
import type { StatusTone } from "@/lib/statusVocab";
import { useLoad } from "@/lib/useLoad";
import { useRetryKey } from "@/lib/useRetryKey";
import { who } from "@/lib/people";

const snowName: Record<NonNullable<IncidentClosure["servicenow"]>, MessageKey> = {
  queued: "incidents.closure.snow.queued",
  resolved: "incidents.closure.snow.resolved",
  failed: "incidents.closure.snow.failed",
};
const snowTone: Record<NonNullable<IncidentClosure["servicenow"]>, StatusTone> = { queued: "operate", resolved: "success", failed: "critical" };

/** Closes one incident and shows the state of its ServiceNow resolution. */
export function IncidentClosurePanel({ executionId }: { executionId: string }) {
  const { t, formatDateTime } = useTranslation();
  const canRead = useCan("incidents:read");
  const canClose = useCan("incidents:write");
  const closure = useLoad(canRead ? (signal) => getIncidentClosure(executionId, signal) : null, [executionId, canRead]);
  const [open, setOpen] = useState(false);
  const [resolution, setResolution] = useState("");
  const [withSnow, setWithSnow] = useState(false);
  const [instanceURL, setInstanceURL] = useState("");
  const [tokenRef, setTokenRef] = useState("servicenow-response-token");
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const key = useRetryKey();

  const notClosed = closure.error instanceof ApiError && closure.error.status === 404;
  const denied = !canRead || (closure.error instanceof ApiError && closure.error.status === 403);
  const failedToLoad = Boolean(closure.error) && !notClosed && !denied;
  const closed = closure.data;
  const needsURL = withSnow && instanceURL.trim() === "";
  const instance = instanceURL.trim();

  async function close() {
    const body: IncidentCloseRequest = {
      resolution: resolution.trim(),
      ...(withSnow ? { servicenow: { instance_url: instance, token_ref: tokenRef.trim(), ...(allowPrivate ? { allow_private_endpoint: true } : {}) } } : {}),
    };
    setBusy(true);
    setError(null);
    try {
      await closeIncidentExecution(executionId, body, key.keyFor({ executionId, ...body }));
      key.finish();
      setOpen(false);
      closure.reload();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setOpen(false);
        closure.reload();
      } else setError(apiProblemMessage(err, t("incidents.closure.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby={`incident-closure-${executionId}`} className="rounded-panel border border-border bg-background p-3 text-sm">
      <h4 id={`incident-closure-${executionId}`} className="font-semibold">
        {t("incidents.closure.heading")}
      </h4>
      {denied ? (
        <p className="mt-2 text-muted-foreground">{t("incidents.closure.readDenied")}</p>
      ) : closure.loading && !closed ? (
        <p role="status" className="mt-2 text-muted-foreground">
          {t("incidents.closure.loading")}
        </p>
      ) : failedToLoad ? (
        <div className="mt-2">
          <ErrorState title={t("incidents.closure.loadFailed")}>{apiProblemMessage(closure.error, t("incidents.closure.loadFailed"))}</ErrorState>
        </div>
      ) : closed ? (
        <dl className="mt-2 grid gap-2">
          <div>
            <dt className="text-xs font-medium text-muted-foreground">{t("incidents.closure.closedBy")}</dt>
            <dd>{t("incidents.closure.closedByValue", { name: who(closed.closed_by, closed.closed_by_person), time: formatDateTime(closed.closed_at) })}</dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-muted-foreground">{t("incidents.closure.resolution")}</dt>
            <dd className="wrap-break-word">{closed.resolution}</dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-muted-foreground">{t("incidents.closure.snow")}</dt>
            <dd className="grid gap-1">
              {closed.servicenow ? (
                <>
                  <StatusBadge value={closed.servicenow} label={t(snowName[closed.servicenow])} tone={snowTone[closed.servicenow]} />
                  {closed.servicenow === "failed" ? <span>{closed.servicenow_error || t("incidents.closure.snowNoReason")}</span> : null}
                  {closed.servicenow === "queued" ? (
                    <Button type="button" size="sm" variant="outline" className="w-fit" onClick={closure.reload}>
                      {t("incidents.closure.refresh")}
                    </Button>
                  ) : null}
                </>
              ) : (
                t("incidents.closure.snowNone")
              )}
            </dd>
          </div>
        </dl>
      ) : (
        <div className="mt-2 grid gap-2">
          <p className="text-muted-foreground">{t("incidents.closure.open")}</p>
          {canClose ? (
            <Button
              type="button"
              size="sm"
              className="w-fit"
              aria-label={t("incidents.closure.openLabel", { id: executionId })}
              onClick={() => {
                setError(null);
                setOpen(true);
              }}
            >
              {t("incidents.closure.action")}
            </Button>
          ) : (
            <p className="text-caption text-muted-foreground">{t("incidents.closure.needsPermission")}</p>
          )}
        </div>
      )}

      <Dialog
        open={open}
        onClose={() => !busy && setOpen(false)}
        titleId={`incident-close-title-${executionId}`}
        descriptionId={`incident-close-body-${executionId}`}
      >
        <h3 id={`incident-close-title-${executionId}`} className="text-title">
          {t("incidents.closure.confirmTitle", { id: executionId })}
        </h3>
        <div id={`incident-close-body-${executionId}`} className="grid gap-3">
          <p>{t("incidents.closure.confirmBody")}</p>
          <Field label={t("incidents.closure.field.resolution")} description={t("incidents.closure.field.resolutionHelp")} required>
            {(control) => <Textarea {...control} value={resolution} maxLength={500} onChange={(event) => setResolution(event.target.value)} />}
          </Field>
          <label className="flex items-center gap-2">
            <Checkbox checked={withSnow} onChange={(event) => setWithSnow(event.target.checked)} />
            {t("incidents.closure.field.withSnow")}
          </label>
          {withSnow ? (
            <div className="grid gap-3 rounded-control border border-border p-3">
              <p className="text-muted-foreground">{t("incidents.closure.snowHelp")}</p>
              <Field label={t("incidents.closure.field.instance")} description={t("incidents.closure.field.instanceHelp")} required>
                {(control) => (
                  <Input
                    {...control}
                    value={instanceURL}
                    placeholder={t("incidents.closure.field.instanceExample")}
                    autoComplete="off"
                    onChange={(event) => setInstanceURL(event.target.value)}
                  />
                )}
              </Field>
              <Field label={t("incidents.closure.field.token")} description={t("incidents.closure.field.tokenHelp")}>
                {(control) => <Input {...control} value={tokenRef} autoComplete="off" onChange={(event) => setTokenRef(event.target.value)} />}
              </Field>
              <label className="flex items-center gap-2">
                <Checkbox checked={allowPrivate} onChange={(event) => setAllowPrivate(event.target.checked)} />
                {t("incidents.closure.field.private")}
              </label>
            </div>
          ) : null}
          <p className="text-muted-foreground">{t("incidents.closure.once")}</p>
        </div>
        {error ? <ErrorState title={t("incidents.closure.failed")}>{error}</ErrorState> : null}
        <div className="flex flex-wrap gap-2">
          <Button type="button" variant="destructive" loading={busy} disabled={resolution.trim() === "" || needsURL} onClick={() => void close()}>
            {t("incidents.closure.confirm", { id: executionId })}
          </Button>
          <Button type="button" variant="outline" disabled={busy} onClick={() => setOpen(false)}>
            {t("incidents.closure.cancel")}
          </Button>
        </div>
      </Dialog>
    </section>
  );
}
