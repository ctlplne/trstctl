import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "@/auth/AuthProvider";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type AuditEvent, type AuditWindow, type SecretStaticRotation } from "@/lib/api";
import { auditQueryParams } from "@/lib/auditQuery";
import { useApiQuery } from "@/lib/query";
import { auditPresentation } from "@/pages/audit/presentation";

type Mark = Pick<AuditEvent, "sequence" | "time" | "type">;
type Receipt = { consumer: string; written?: Mark; confirmed?: Mark };
const limit = 100;

// Return only the timelines. Sealed fields and actor metadata have no place
// in the comparison or its cache. The source remains in Change history.
function mark({ sequence, time, type }: AuditEvent): Mark {
  return { sequence, time, type };
}
function checkedEvents(page: AuditWindow, tenant: string) {
  const seen = new Set<number>();
  return [...page.events]
    .sort((a, b) => a.sequence - b.sequence)
    .map((event) => {
      if (
        event.tenant_id !== tenant ||
        !Number.isSafeInteger(event.sequence) ||
        event.sequence <= 0 ||
        seen.has(event.sequence) ||
        !Number.isFinite(Date.parse(event.time))
      )
        throw new Error("Invalid rotation audit window");
      seen.add(event.sequence);
      const fields = auditPresentation(event, page.readable_events ?? []);
      return { event, actor: fields.actor, data: fields.data };
    });
}
async function compare(job: SecretStaticRotation, tenant: string, signal: AbortSignal) {
  const query = { since: job.created_at, window: "earliest" as const, limit };
  const history = await api.auditWindow({ ...query, q: job.id, type: "secret.static_rotation.advanced,secret.rotated" }, signal);
  const steps = checkedEvents(history, tenant);
  const publications = steps.filter(
    ({ event, data, actor }) =>
      event.type === "secret.rotated" && actor?.subject === "static-rotation:" + job.id && data?.name === job.key && data.result_version === job.result_version,
  );
  const completions = steps.filter(
    ({ event, data }) =>
      event.type === "secret.static_rotation.advanced" && data?.id === job.id && data.phase === "completed" && data.from_phase === "verified",
  );
  if (publications.length !== 1 || completions.length !== 1 || publications[0].event.sequence >= completions[0].event.sequence)
    throw new Error("Missing rotation evidence");
  const published = mark(publications[0].event),
    completed = mark(completions[0].event);
  const delivery = await api.auditWindow({ ...query, q: job.key, type: "secret.delivery.reported,secret.deleted,secret.created" }, signal);
  const reports = checkedEvents(delivery, tenant);
  let partial = !!(history.archived_prefix || delivery.archived_prefix) || steps.length >= limit || reports.length >= limit || steps.some((s) => !s.data);
  let boundary = false;
  const receipts = new Map<string, Receipt>((job.consumers ?? []).map((consumer) => [consumer, { consumer }]));
  for (const { event, data } of reports) {
    if (event.sequence <= published.sequence) continue;
    if (steps.some((step) => step.event.sequence === event.sequence)) throw new Error("Ambiguous audit order");
    // A secret starts over at version 1 after deletion. Never cross an
    // unreadable or matching lifetime boundary, even for the same label.
    if (event.type === "secret.deleted" || event.type === "secret.created") {
      if (!data || typeof data.name !== "string") {
        partial = true;
        break;
      }
      if (data.name === job.key) {
        boundary = true;
        break;
      }
      continue;
    }
    if (event.type !== "secret.delivery.reported" || !data || !Array.isArray(data.items) || typeof data.consumer !== "string") {
      partial = true;
      continue;
    }
    const row = receipts.get(data.consumer);
    if (!row) continue;
    const keyItems = data.items.filter((item) => item && typeof item === "object" && item.name === job.key);
    if (keyItems.length > 1) {
      partial = true;
      continue;
    }
    if (keyItems[0]?.version !== job.result_version) continue;
    if (data.state === "injected") row.written ??= mark(event);
    if (data.state === "verified") row.confirmed ??= mark(event);
  }
  return { published, completed, rows: [...receipts.values()], partial, boundary };
}

function RecordTime({ item }: { item: Mark }) {
  const { t, formatDateTime } = useTranslation();
  const query = auditQueryParams({ type: item.type, asOf: item.sequence, since: item.time, until: item.time, window: "latest", limit: 1 });
  return (
    <span className="flex flex-wrap gap-x-2">
      <time dateTime={item.time} title={item.time}>
        {formatDateTime(item.time, undefined, { timeStyle: "long" })}
      </time>
      <Link className="font-medium text-link underline" to={"/audit?" + query}>
        {t("secrets.proof.event", { sequence: item.sequence })}
      </Link>
    </span>
  );
}

function Comparison({ job, tenant, subject, permissions }: { job: SecretStaticRotation; tenant: string; subject: string; permissions: readonly string[] }) {
  const { t } = useTranslation();
  const { data, error, fetching, loading, refetch } = useApiQuery(
    ["rotation-comparison", tenant, subject, permissions, job.id, job.key, job.result_version, job.created_at, job.consumers],
    ({ signal }) => compare(job, tenant, signal),
    { retry: false, gcTime: 0 },
  );
  return (
    <section aria-label={t("secrets.proof.title")} className="grid min-w-0 gap-3 rounded-control border border-border p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h5 className="font-semibold">{t("secrets.proof.title")}</h5>
        <Button type="button" variant="outline" size="sm" disabled={fetching} onClick={refetch}>
          {t("secrets.proof.refresh")}
        </Button>
      </div>
      {loading || fetching ? (
        <p>{t("secrets.proof.loading")}</p>
      ) : error || !data ? (
        <p className="text-risk-critical">{t("secrets.proof.unavailable")}</p>
      ) : (
        <>
          <p className="text-muted-foreground">{t("secrets.proof.scope", { version: job.result_version })}</p>
          {data.partial && <p className="text-risk-high">{t("secrets.proof.incomplete")}</p>}
          {data.boundary && <p>{t("secrets.proof.boundary")}</p>}
          <dl className="grid gap-2 sm:grid-cols-2">
            <div>
              <dt className="font-medium">{t("secrets.proof.published")}</dt>
              <dd>
                <RecordTime item={data.published} />
              </dd>
            </div>
            <div>
              <dt className="font-medium">{t("secrets.proof.completed")}</dt>
              <dd>
                <RecordTime item={data.completed} />
              </dd>
            </div>
          </dl>
          <ul className="grid gap-2">
            {data.rows.map((row) => {
              const after = row.confirmed && row.confirmed.sequence > data.completed.sequence;
              return (
                <li key={row.consumer} className="grid gap-2 border-t border-border pt-2">
                  <p className="break-all font-semibold">{row.consumer}</p>
                  {row.written && (
                    <div>
                      {t("secrets.proof.written")}
                      <RecordTime item={row.written} />
                    </div>
                  )}
                  <div>
                    <p className={after ? "font-medium text-risk-high" : "font-medium"}>
                      {t(!row.confirmed ? "secrets.proof.missing" : after ? "secrets.proof.after" : "secrets.proof.before")}
                    </p>
                    {row.confirmed && <RecordTime item={row.confirmed} />}
                  </div>
                </li>
              );
            })}
          </ul>
        </>
      )}
    </section>
  );
}

export function RotationProof({ job }: { job: SecretStaticRotation }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const [open, setOpen] = useState(false);
  if (!user?.tenant_id || !user.subject || !job.key.trim() || !Number.isFinite(Date.parse(job.created_at))) return null;
  return open ? (
    <Comparison job={job} tenant={user.tenant_id} subject={user.subject} permissions={user.permissions ?? []} />
  ) : (
    <Button type="button" className="w-fit" variant="outline" size="sm" onClick={() => setOpen(true)}>
      {t("secrets.proof.compare")}
    </Button>
  );
}
