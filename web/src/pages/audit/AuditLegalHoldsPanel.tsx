import { useEffect, useRef, useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { useAuth } from "@/auth/AuthProvider";
import { DataGrid } from "@/components/DataGrid";
import { Dialog } from "@/components/Dialog";
import { StatusBadge } from "@/components/StatusBadge";
import { ErrorState, PermissionDeniedState, UnavailableState } from "@/components/StatePrimitives";
import { Num } from "@/components/typography";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { hasPermission } from "@/lib/access";
import type { ArchiveLegalHold } from "@/lib/api-types.gen";
import { ApiError, isAccessDenied, newIdempotencyKey } from "@/lib/apiTransport";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { archiveLegalHolds, placeArchiveLegalHold, releaseArchiveLegalHold } from "@/lib/reportsApi";
import type { StatusTone } from "@/lib/statusVocab";
import { who } from "@/lib/people";

const statusKeys: Record<ArchiveLegalHold["status"], MessageKey> = {
  pending: "audit.holds.status.pending",
  applied: "audit.holds.status.applied",
  release_pending: "audit.holds.status.releasePending",
  released: "audit.holds.status.released",
  failed: "audit.holds.status.failed",
};

const statusTones: Record<ArchiveLegalHold["status"], StatusTone> = {
  pending: "operate",
  applied: "success",
  release_pending: "operate",
  released: "neutral",
  failed: "critical",
};

const schema = z.object({
  object: z.string().trim().min(1),
  reason: z.string().trim().min(1).max(512),
});
type Values = z.output<typeof schema>;

const holdsKey = ["audit", "archive-legal-holds"] as const;

/** A208: a person's S3 legal hold on one archive object. The hold reads Applied
 * only after the archive bucket reads it back, so the list shows what the
 * bucket reported, not what was asked for. */
export function AuditLegalHoldsPanel() {
  const { t, formatDateTime } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const canRead = hasPermission(user, "audit:read");
  const canWrite = hasPermission(user, "audit:write");
  const query = useApiQuery(["audit", "archive-legal-holds", user?.tenant_id ?? null, user?.subject ?? null], ({ signal }) => archiveLegalHolds(signal), {
    enabled: canRead,
    retry: false,
  });
  const [review, setReview] = useState<Values | null>(null);
  const [releaseReason, setReleaseReason] = useState("");
  const [releasing, setReleasing] = useState<ArchiveLegalHold | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  // One key per reviewed action: a retry after a dropped response replays it.
  const [attemptKey, setAttemptKey] = useState("");
  const inFlight = useRef(false);
  const {
    register,
    handleSubmit,
    reset,
    formState: { errors },
  } = useForm<Values>({ resolver: zodResolver(schema), defaultValues: { object: "", reason: "" } });

  const unavailable = query.errorValue instanceof ApiError && (query.errorValue.status === 404 || query.errorValue.status === 503);
  const denied = !canRead || isAccessDenied(query.errorValue);
  // The list is cut short at one page. Further pages are read on request and
  // dropped whenever the first page is read again.
  const [more, setMore] = useState<{ items: ArchiveLegalHold[]; cursor: string | undefined }>({ items: [], cursor: undefined });
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState<string | null>(null);
  useEffect(() => {
    setMore({ items: [], cursor: undefined });
    setMoreError(null);
  }, [query.data]);
  const holds = query.error ? [] : [...(query.data?.items ?? []), ...more.items];
  const nextCursor = query.error ? undefined : more.items.length > 0 ? more.cursor : query.data?.next_cursor || undefined;

  async function showMore() {
    if (!nextCursor || loadingMore) return;
    setLoadingMore(true);
    setMoreError(null);
    try {
      const page = await archiveLegalHolds(undefined, nextCursor);
      setMore((current) => ({ items: [...current.items, ...page.items], cursor: page.next_cursor || undefined }));
    } catch (err) {
      setMoreError(apiProblemMessage(err, t("audit.holds.moreFailed")));
    } finally {
      setLoadingMore(false);
    }
  }

  async function act(action: () => Promise<unknown>, done: string, close: () => void) {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    setError(null);
    try {
      await action();
      close();
      setNotice(done);
      await queryClient.invalidateQueries({ queryKey: holdsKey });
    } catch (err) {
      setError(apiProblemMessage(err, t("audit.holds.actionFailed")));
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  }

  const heading = (
    <div>
      <h2 id="audit-holds-heading" className="text-title font-semibold">
        {t("audit.holds.heading")}
      </h2>
      <p className="mt-1 max-w-3xl text-muted-foreground">{t("audit.holds.description")}</p>
    </div>
  );

  if (denied) {
    return (
      <section aria-labelledby="audit-holds-heading" className="grid gap-3 text-sm">
        {heading}
        <PermissionDeniedState>{t("audit.holds.refused")}</PermissionDeniedState>
      </section>
    );
  }

  return (
    <Card role="region" aria-labelledby="audit-holds-heading" className="grid gap-3 p-comfortable text-sm">
      {heading}
      {unavailable ? (
        <UnavailableState title={t("audit.holds.notServed")}>
          <p>{t("audit.holds.notServedBody")}</p>
        </UnavailableState>
      ) : query.errorValue ? (
        <ErrorState title={t("audit.holds.unavailable")}>{apiProblemMessage(query.errorValue, t("audit.holds.unavailable"))}</ErrorState>
      ) : null}
      {notice ? (
        <p role="status" className="text-muted-foreground">
          {notice}
        </p>
      ) : null}
      {!unavailable ? (
        <DataGrid<ArchiveLegalHold>
          ariaLabel={t("audit.holds.table")}
          rows={holds}
          getRowId={(hold) => hold.id}
          state={query.errorValue ? "error" : query.loading ? "loading" : holds.length === 0 ? "empty" : "ready"}
          stateTitle={query.errorValue ? t("audit.holds.unavailable") : t("audit.holds.empty")}
          stateMessage={query.errorValue ? undefined : t("audit.holds.emptyBody")}
          emptyStateHeadingAs="h4"
          columns={[
            { id: "object", header: t("audit.holds.col.object"), cell: (hold) => <Num className="break-all">{hold.object}</Num> },
            {
              id: "state",
              header: t("audit.holds.col.state"),
              cell: (hold) => (
                <div className="grid gap-1">
                  <StatusBadge value={hold.status} label={t(statusKeys[hold.status] ?? "audit.holds.status.pending")} tone={statusTones[hold.status]} />
                  {hold.status_detail ? <span className="text-caption text-muted-foreground">{hold.status_detail}</span> : null}
                </div>
              ),
            },
            { id: "reason", header: t("audit.holds.col.reason"), cell: (hold) => hold.reason },
            {
              id: "placed",
              header: t("audit.holds.col.placed"),
              cell: (hold) => t("audit.holds.placedBy", { by: who(hold.placed_by, hold.placed_by_person), time: formatDateTime(hold.placed_at) }),
            },
            { id: "released", header: t("audit.holds.col.released"), cell: (hold) => (hold.released_at ? formatDateTime(hold.released_at) : "-") },
            {
              id: "actions",
              header: <span className="sr-only">{t("audit.holds.col.actions")}</span>,
              cell: (hold) => {
                if (!canWrite || hold.status === "released" || hold.status === "release_pending") return null;
                // A report's own hold is released from the report run.
                if (hold.report_run_id) return <span className="text-caption text-muted-foreground">{t("audit.holds.releaseFromReport")}</span>;
                return (
                  <Button
                    type="button"
                    size="sm"
                    variant="destructive-outline"
                    aria-label={t("audit.holds.release.open", { object: hold.object })}
                    onClick={() => {
                      setAttemptKey(newIdempotencyKey());
                      setError(null);
                      setNotice(null);
                      setReleasing(hold);
                    }}
                  >
                    {t("audit.holds.release.action")}
                  </Button>
                );
              },
            },
          ]}
        />
      ) : null}
      {nextCursor ? (
        <div className="grid justify-items-start gap-2">
          <p role="note" className="text-muted-foreground">
            {t("audit.holds.truncated")}
          </p>
          <Button type="button" variant="outline" size="sm" loading={loadingMore} onClick={() => void showMore()}>
            {t("audit.holds.showMore")}
          </Button>
        </div>
      ) : null}
      {moreError ? <ErrorState title={t("audit.holds.moreFailed")}>{moreError}</ErrorState> : null}

      {canWrite && !unavailable ? (
        <form
          noValidate
          aria-label={t("audit.holds.form")}
          className="grid gap-3 border-t border-border pt-3 sm:grid-cols-2"
          onSubmit={handleSubmit((values) => {
            setAttemptKey(newIdempotencyKey());
            setError(null);
            setNotice(null);
            setReview(values);
          })}
        >
          <h3 className="text-body font-semibold sm:col-span-2">{t("audit.holds.form")}</h3>
          <Field
            label={t("audit.holds.field.object")}
            description={t("audit.holds.field.objectHelp")}
            error={errors.object ? t("audit.holds.error.object") : undefined}
            required
          >
            {(control) => <Input {...control} autoComplete="off" spellCheck={false} {...register("object")} />}
          </Field>
          <Field
            label={t("audit.holds.field.reason")}
            description={t("audit.holds.field.reasonHelp")}
            error={errors.reason ? t("audit.holds.error.reason") : undefined}
            required
          >
            {(control) => <Input {...control} maxLength={512} {...register("reason")} />}
          </Field>
          <div className="sm:col-span-2">
            <Button type="submit">{t("audit.holds.review")}</Button>
          </div>
        </form>
      ) : null}

      <Dialog
        open={review !== null}
        onClose={() => {
          if (!busy) setReview(null);
        }}
        titleId="audit-hold-review-heading"
        descriptionId="audit-hold-review-body"
      >
        <h3 id="audit-hold-review-heading" className="text-title">
          {t("audit.holds.confirm.title")}
        </h3>
        <div id="audit-hold-review-body" className="grid gap-2">
          <p>{t("audit.holds.confirm.body")}</p>
          <dl className="grid gap-2">
            <div>
              <dt className="text-caption font-medium text-muted-foreground">{t("audit.holds.field.object")}</dt>
              <dd>
                <Num className="break-all">{review?.object}</Num>
              </dd>
            </div>
            <div>
              <dt className="text-caption font-medium text-muted-foreground">{t("audit.holds.field.reason")}</dt>
              <dd>{review?.reason}</dd>
            </div>
          </dl>
          <p className="text-muted-foreground">{t("audit.holds.confirm.after")}</p>
        </div>
        {error ? <ErrorState title={t("audit.holds.actionFailed")}>{error}</ErrorState> : null}
        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            loading={busy}
            onClick={() =>
              review &&
              void act(
                () => placeArchiveLegalHold({ object: review.object, reason: review.reason }, attemptKey),
                t("audit.holds.placed", { object: review.object }),
                () => {
                  setReview(null);
                  reset();
                },
              )
            }
          >
            {t("audit.holds.confirm.action")}
          </Button>
          <Button type="button" variant="outline" disabled={busy} onClick={() => setReview(null)}>
            {t("audit.holds.cancel")}
          </Button>
        </div>
      </Dialog>

      <Dialog
        open={releasing !== null}
        onClose={() => {
          if (!busy) setReleasing(null);
        }}
        titleId="audit-hold-release-heading"
        descriptionId="audit-hold-release-body"
      >
        <h3 id="audit-hold-release-heading" className="text-title">
          {t("audit.holds.release.title")}
        </h3>
        <div id="audit-hold-release-body" className="grid gap-2">
          <p>{t("audit.holds.release.body", { object: releasing?.object ?? "" })}</p>
          <p className="text-muted-foreground">{t("audit.holds.release.after")}</p>
          <label className="grid gap-1">
            <span>{t("governance.confirm.reason")}</span>
            <Input value={releaseReason} onChange={(event) => setReleaseReason(event.target.value)} />
          </label>
        </div>
        {error ? <ErrorState title={t("audit.holds.actionFailed")}>{error}</ErrorState> : null}
        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            variant="destructive"
            loading={busy}
            onClick={() =>
              releasing &&
              void act(
                () => releaseArchiveLegalHold(releasing.id, attemptKey, releaseReason),
                t("audit.holds.released", { object: releasing.object }),
                () => {
                  setReleasing(null);
                  setReleaseReason("");
                },
              )
            }
          >
            {t("audit.holds.release.confirm")}
          </Button>
          <Button type="button" variant="outline" disabled={busy} onClick={() => setReleasing(null)}>
            {t("audit.holds.cancel")}
          </Button>
        </div>
      </Dialog>
    </Card>
  );
}
