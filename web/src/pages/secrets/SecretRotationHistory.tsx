import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Can } from "@/components/rbac";
import { RotationProof } from "./RotationProof";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type SecretStaticRotation as Job, type SecretStaticRotationList } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { newIdempotencyKey } from "@/lib/apiTransport";

const commandID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;

type Selected = Pick<Job, "id" | "key"> & Partial<Pick<Job, "provider">>;
type Read<T> = { state: "loading" | "error" } | { state: "ready"; data: T };

function adoptionProof(job: Job) {
  const labels = job.consumers ?? [];
  const rows = job.consumer_states ?? [];
  if (
    !Array.isArray(labels) ||
    !Array.isArray(rows) ||
    labels.some((v) => typeof v !== "string" || !v) ||
    rows.some((v) => !v || typeof v.consumer !== "string")
  )
    return null;
  if (!labels.length) return !rows.length && job.consumer_adoption === "not_requested" ? { kind: "none" as const } : null;
  if (new Set(labels).size !== labels.length || rows.length !== labels.length || new Set(rows.map((r) => r.consumer)).size !== rows.length) return null;
  if (!Number.isSafeInteger(job.result_version) || job.result_version < 0) return null;
  for (const row of rows) {
    if (!row.consumer || !labels.includes(row.consumer) || !Number.isSafeInteger(row.verified_version) || row.verified_version < 0) return null;
    if (row.adopted !== (job.result_version > 0 && row.verified_version >= job.result_version)) return null;
  }
  const count = rows.filter((r) => r.adopted).length;
  if (job.consumer_adoption !== (count === labels.length ? "adopted" : "pending")) return null;
  return { kind: "checked" as const, count, rows };
}

function ApplicationEvidence({ job }: { job: Job }) {
  const { t, formatDateTime } = useTranslation();
  const proof = adoptionProof(job);
  if (!proof) return <p className="text-risk-critical">{t("secrets.rotationHistory.conflict")}</p>;
  const completed = job.phase === "completed";
  return (
    <div className="grid gap-2 text-sm">
      {proof.kind === "none" ? (
        <p>{t("secrets.rotationHistory.none")}</p>
      ) : (
        <>
          <p className="font-medium">
            {job.result_version > 0
              ? t("secrets.rotationHistory.count", { count: proof.count, total: proof.rows.length, version: job.result_version })
              : t("secrets.rotationHistory.unpublished")}
          </p>
          <ul className="grid gap-1">
            {proof.rows.map((row) => (
              <li key={row.consumer} className="flex flex-wrap justify-between gap-2 rounded-control bg-muted/30 px-3 py-2">
                <span className="break-all">{row.consumer}</span>
                <span>
                  {row.verified_version > 0
                    ? t("secrets.rotationHistory.lastVersion", { version: row.verified_version })
                    : t("secrets.rotationHistory.noReport")}
                </span>
                <span className={row.adopted ? "text-foreground" : "text-risk-high"}>
                  {row.adopted ? t("secrets.rotationHistory.confirmed") : t("secrets.rotationHistory.wait")}
                </span>
              </li>
            ))}
          </ul>
          {completed && proof.count < proof.rows.length && <p className="text-risk-critical">{t("secrets.rotationHistory.missed")}</p>}
        </>
      )}
      {job.single_phase_acknowledged && <p className="text-risk-critical">{t("secrets.rotationTerms.single")}</p>}
      {job.retire_not_before && Number.isFinite(Date.parse(job.retire_not_before)) && (
        <p>{t("secrets.rotationHistory.deadline", { when: formatDateTime(job.retire_not_before, undefined, { timeStyle: "long" }) })}</p>
      )}
    </div>
  );
}

// FailureCause says why a command did not move: a retrying command names the
// attempt and the next try, a stopped one names the cause beside its error.
function FailureCause({ job }: { job: Job }) {
  const { t, formatDateTime } = useTranslation();
  const cause = (() => {
    switch (job.last_failure_cause) {
      case "target_unreachable":
        return t("secrets.rotationHistory.cause.target_unreachable");
      case "target_refused_sign_in":
        return t("secrets.rotationHistory.cause.target_refused_sign_in");
      case "target_refused_change":
        return t("secrets.rotationHistory.cause.target_refused_change");
      case "target_certificate_untrusted":
        return t("secrets.rotationHistory.cause.target_certificate_untrusted");
      case "awaiting_approval":
        return t("secrets.rotationHistory.cause.awaiting_approval");
      default:
        return null;
    }
  })();
  if (!cause) return null;
  if (!job.terminal && job.last_failure_cause === "awaiting_approval") {
    return (
      <p role="status">
        {cause}{" "}
        <Link className="text-brand-accent underline" to="/approvals">
          {t("secrets.rotationHistory.openApprovals")}
        </Link>
      </p>
    );
  }
  if (!job.terminal) {
    if (!job.attempts || job.attempts < 1) return null;
    const next = job.next_attempt_at && Number.isFinite(Date.parse(job.next_attempt_at)) ? job.next_attempt_at : null;
    if (!next) return null;
    return (
      <p role="status" className="text-risk-high">
        {t("secrets.rotationHistory.attemptFailed", { attempt: job.attempts, cause, when: formatDateTime(next, undefined, { timeStyle: "long" }) })}
      </p>
    );
  }
  if (job.phase !== "failed" && job.phase !== "rollback_failed" && job.phase !== "retire_pending") return null;
  return (
    <p className="text-risk-critical">
      {t("secrets.rotationHistory.failedBecause", { cause })}
      {job.error ? <span className="ms-2 font-mono text-xs">{job.error}</span> : null}
    </p>
  );
}

// RetryRetirement asks the worker for one more try at retiring the previous
// credential of a rotation that stopped there.
function RetryRetirement({ id, onAsked }: { id: string; onAsked: () => void }) {
  const { t } = useTranslation();
  const key = useRef<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function retry() {
    key.current ??= newIdempotencyKey();
    setBusy(true);
    setError(null);
    try {
      await api.retrySecretRotationRetirement(id, key.current);
      key.current = null;
      onAsked();
    } catch (cause) {
      setError(apiProblemMessage(cause, t("secrets.rotationHistory.retireFailed")));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="grid gap-2">
      <p className="text-muted-foreground">{t("secrets.rotationHistory.retireHelp")}</p>
      <Button type="button" className="w-fit" variant="outline" disabled={busy} onClick={() => void retry()}>
        {t("secrets.rotationHistory.retire")}
      </Button>
      {error && (
        <p role="alert" className="text-risk-critical">
          {error}
        </p>
      )}
    </div>
  );
}

type Prepare = { onPrepare?: (job: Job) => void };
function Details({ selection, onPrepare }: { selection: Selected } & Prepare) {
  const { t, formatDateTime } = useTranslation();
  const [request, setRequest] = useState(0);
  const [result, setResult] = useState<Read<Job>>({ state: "loading" });
  const { id, key, provider } = selection;
  useEffect(() => {
    let current = true;
    async function get() {
      try {
        const job = await api.secretRotation(id);
        if (!current) return;
        if (
          !job ||
          job.id !== id ||
          job.key !== key ||
          !job.provider ||
          (provider !== undefined && job.provider !== provider) ||
          !job.phase ||
          typeof job.terminal !== "boolean"
        ) {
          setResult({ state: "error" });
          return;
        }
        setResult({ state: "ready", data: job });
      } catch {
        if (current) setResult({ state: "error" });
      }
    }
    void get();
    return () => {
      current = false;
    };
  }, [id, key, provider, request]);
  const job = result.state === "ready" ? result.data : null;
  const phase = {
    queued: t("secrets.rotationHistory.queued"),
    staged: t("secrets.rotationHistory.staged"),
    cutover: t("secrets.rotationHistory.cutover"),
    verified: t("secrets.rotationHistory.verified"),
    completed: t("secrets.rotationHistory.finished"),
    failed: t("secrets.rotationHistory.failed"),
    rolled_back: t("secrets.rotationHistory.rolledBack"),
    rollback_failed: t("secrets.rotationHistory.rollbackFailed"),
    retire_pending: t("secrets.rotationHistory.retirePending"),
  };
  return (
    <section aria-label={t("secrets.rotationHistory.details")} className="grid min-w-0 gap-3 rounded-control border border-border bg-background p-4 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="font-semibold">{t("secrets.rotationHistory.details")}</h4>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={result.state === "loading"}
          onClick={() => {
            setResult({ state: "loading" });
            setRequest((n) => n + 1);
          }}
        >
          {t("secrets.rotationHistory.refresh")}
        </Button>
      </div>
      <div role="status" aria-live="polite" className="grid min-w-0 gap-2">
        {result.state === "loading" && <p>{t("secrets.rotationHistory.loading")}</p>}
        {result.state === "error" && <p>{t("secrets.rotationHistory.noDetail")}</p>}
        {job && (
          <>
            <p className="break-all font-medium">
              {job.key} · {job.provider}
            </p>
            <p className="break-all font-mono text-xs text-muted-foreground">{job.id}</p>
            {commandID.test(job.id) && (
              <Can permission="audit:read">
                <Link
                  className="w-fit font-medium text-link underline"
                  to={`/audit?${new URLSearchParams({ type: "secret.static_rotation.queued,secret.static_rotation.advanced,secret.rotated", q: job.id })}`}
                >
                  {t("secrets.rotationHistory.audit")}
                </Link>
              </Can>
            )}
            <p className="text-muted-foreground">
              {t("secrets.rotationHistory.updated", { when: formatDateTime(job.updated_at, undefined, { timeStyle: "long" }) })}
            </p>
            <p className="font-medium">{Object.prototype.hasOwnProperty.call(phase, job.phase) ? phase[job.phase] : t("secrets.rotationHistory.unknown")}</p>
            <FailureCause job={job} />
            {job.restored_version > 0 && <p>{t("secrets.rotationHistory.restoredVersion", { version: job.restored_version })}</p>}
            {job.result_version > 0 && <p>{t("secrets.rotationHistory.version", { version: job.result_version })}</p>}
            <p>
              {job.verify_mode === "not_available"
                ? t("secrets.rotationHistory.noCheck")
                : job.credential_valid === true &&
                    (job.verify_mode === "connected" || job.verify_mode === "authenticated") &&
                    ["verified", "retire_pending", "completed"].includes(job.phase)
                  ? t("secrets.rotationHistory.connected")
                  : t("secrets.rotationHistory.unconfirmed")}
            </p>
            {job.retirement_issue === "postgres_session_termination_denied" &&
              ((job.phase === "verified" && !job.terminal) || (job.phase === "retire_pending" && job.terminal)) && (
                <div className="space-y-1 rounded-control border border-status-warning/50 bg-status-warning/10 p-3">
                  <p className="font-semibold">{t("secrets.rotationHistory.sessionDenied")}</p>
                  <p>{t("secrets.rotationHistory.sessionRepair")}</p>
                  <p>{job.terminal ? t("secrets.rotationHistory.sessionStopped") : t("secrets.rotationHistory.sessionRetry")}</p>
                </div>
              )}
            <ApplicationEvidence job={job} />
            {job.phase === "retire_pending" && job.terminal && !/^(connector:|dynamic-lease:)/.test(job.provider) && commandID.test(job.id) && (
              <Can permission="secrets:write">
                <RetryRetirement
                  id={job.id}
                  onAsked={() => {
                    setResult({ state: "loading" });
                    setRequest((n) => n + 1);
                  }}
                />
              </Can>
            )}
            {job.phase === "completed" &&
              job.terminal &&
              job.credential_valid &&
              job.result_version > 0 &&
              adoptionProof(job)?.kind === "checked" &&
              commandID.test(job.id) && (
                <Can permission="audit:read">
                  <RotationProof key={job.id} job={job} />
                </Can>
              )}
            {onPrepare &&
              job.phase === "completed" &&
              job.credential_valid === true &&
              adoptionProof(job) !== null &&
              job.terminal &&
              job.result_version > 0 &&
              job.new_ref &&
              job.new_ref !== "none" &&
              !/^(connector:|dynamic-lease:)/.test(job.provider) && (
                <div className="grid gap-2">
                  <p className="text-muted-foreground">{t("secrets.rotationTerms.previous")}</p>
                  <Button type="button" className="w-fit" variant="outline" onClick={() => onPrepare(job)}>
                    {t("secrets.rotationTerms.next")}
                  </Button>
                </div>
              )}
          </>
        )}
      </div>
    </section>
  );
}

export function SecretRotationHistory({ submitted, onPrepare }: { submitted?: Selected } & Prepare) {
  const { t, formatDateTime } = useTranslation();
  const [selected, setSelected] = useState<Selected | undefined>(submitted);
  const [page, setPage] = useState<Read<SecretStaticRotationList> | null>(null);
  const [query, setQuery] = useState<{ cursor?: string } | null>(null);
  useEffect(() => {
    if (!query) return;
    let current = true;
    async function load(cursor?: string) {
      try {
        const data = await api.secretRotations({ limit: 10, cursor });
        if (current) setPage(Array.isArray(data?.items) ? { state: "ready", data } : { state: "error" });
      } catch {
        if (current) setPage({ state: "error" });
      }
    }
    void load(query.cursor);
    return () => {
      current = false;
    };
  }, [query]);
  function browse(cursor?: string) {
    setSelected(undefined);
    setPage({ state: "loading" });
    setQuery({ cursor });
  }
  return (
    <section aria-label={t("secrets.rotationHistory.title")} className="grid min-w-0 gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="font-semibold">{t("secrets.rotationHistory.title")}</h3>
          <p className="text-sm text-muted-foreground">{t("secrets.rotationHistory.scope")}</p>
        </div>
        <Button type="button" variant="outline" disabled={page?.state === "loading"} onClick={() => browse()}>
          {page ? t("secrets.rotationHistory.latest") : t("secrets.rotationHistory.open")}
        </Button>
      </div>
      {page?.state === "loading" && <p role="status">{t("secrets.rotationHistory.loading")}</p>}
      {page?.state === "error" && <p role="alert">{t("secrets.rotationHistory.noList")}</p>}
      {page?.state === "ready" && (
        <>
          {page.data.items.length === 0 && <p>{t("secrets.rotationHistory.empty")}</p>}
          {page.data.items.map((item) => (
            <div className="flex min-w-0 flex-wrap items-center justify-between gap-3 rounded-control border border-border p-3 text-sm" key={item.id}>
              <div className="min-w-0 break-all">
                <p className="font-medium">
                  {item.key} · {item.provider}
                </p>
                <p className="text-muted-foreground">
                  {formatDateTime(item.created_at, undefined, { timeStyle: "long" })} · {item.id}
                </p>
              </div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                aria-label={t("secrets.rotationHistory.review", { key: item.key })}
                onClick={() => setSelected({ id: item.id, key: item.key, provider: item.provider })}
              >
                {t("secrets.rotationHistory.view")}
              </Button>
            </div>
          ))}
          {page.data.next_cursor && (
            <Button type="button" variant="outline" onClick={() => browse(page.data.next_cursor)}>
              {t("secrets.rotationHistory.older")}
            </Button>
          )}
        </>
      )}
      {selected && <Details key={selected.id} selection={selected} onPrepare={onPrepare} />}
    </section>
  );
}
