import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { useCan } from "@/components/rbac";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type Certificate, type Notification, type IdentityApplicationView } from "@/lib/api";
import { backendLabels, liveBackendReview, observationLifetime } from "@/lib/backendReview";
import { useAuth } from "@/auth/AuthProvider";
import { useApiQuery } from "@/lib/query";

type Snapshot = { original: Certificate; view?: IdentityApplicationView; successor?: Certificate; renewals?: number };
const digest = (s: string | undefined) => (s && /^[a-f0-9]{64}$/i.test(s) ? s.toLowerCase() : "");

// Only follow retained certificate-to-identity bindings. Hostnames are not unique.
// Never send a read to an identity selected by an alert's free-text fields.
async function snapshot(
  tenant: string,
  id: string,
  signal: AbortSignal,
  notice: Notification,
  writable: boolean,
  shared?: { original: Certificate; identity: string },
): Promise<Snapshot> {
  const read = async (key: string) => {
    const row = await api.getCertificate(key, { signal });
    if (row.id !== key || row.tenant_id !== tenant || !digest(row.fingerprint)) throw new Error("certificate");
    return row;
  };
  const original = shared?.original ?? (await read(id));
  const ids = original.identity_ids ?? [];
  if (!shared && ids.length !== 1) return { original };
  const identity = shared?.identity ?? ids[0];
  if (!identity || !ids.includes(identity) || original.tenant_id !== tenant || original.id !== id) throw new Error("identity");
  signal.throwIfAborted();
  const view = shared ? await api.identityApplication(identity, signal) : await api.identityApplication(identity);
  if (view.identity.tenant_id !== tenant || view.identity.id !== identity || view.identity.kind !== "x509_certificate") throw new Error("identity");
  signal.throwIfAborted();
  const current = view.certificate;
  if (!current?.id || current.id === original.id) return { original, view };
  const successor = await read(current.id);
  if (digest(successor.fingerprint) !== digest(current.fingerprint) || !successor.identity_ids?.includes(identity)) throw new Error("certificate");
  const review = view.backend_verification;
  const previous = digest(review?.previous);
  if (
    !previous ||
    previous === digest(original.fingerprint) ||
    !writable ||
    !notice.response?.assigned_to_you ||
    !review?.review_id ||
    successor.identity_ids.length !== 1
  )
    return { original, view, successor };
  // A later certificate must be linked to this warning by the server. A
  // matching DNS name, or a saved decision for an older rollout, is insufficient.
  signal.throwIfAborted();
  const currentNotice = await api.notification(notice.id, { include_renewal_path: true });
  const response = currentNotice.response;
  const path = response?.renewal_path;
  if (
    currentNotice.tenant_id !== tenant ||
    currentNotice.id !== notice.id ||
    currentNotice.certificate_id !== id ||
    !response?.assigned_to_you ||
    response.state !== "accepted" ||
    response.accepted_at !== notice.response.accepted_at ||
    response.recovery?.version !== notice.response.recovery?.version ||
    response.recovery?.state !== notice.response.recovery?.state ||
    !path ||
    path.identity_id !== identity ||
    path.successor_id !== successor.id ||
    path.review_id !== review.review_id ||
    digest(path.original_fingerprint) !== digest(original.fingerprint) ||
    digest(path.current_fingerprint) !== digest(successor.fingerprint) ||
    digest(path.previous_fingerprint) !== previous ||
    previous === digest(successor.fingerprint) ||
    !Number.isSafeInteger(path.renewals) ||
    path.renewals < 2
  )
    return { original, view, successor };
  return { original, view, successor, renewals: path.renewals };
}

function Resolution({ notice, view, successor }: { notice: Notification; view: IdentityApplicationView; successor: Certificate }) {
  const { t } = useTranslation();
  const query = useQueryClient();
  const canWrite = useCan("notifications:write");
  const [result, setResult] = useState<"ready" | "busy" | "saved" | "failed">("ready");
  const [error, setError] = useState("");
  const previous = notice.response?.recovery;
  const review = view.backend_verification?.review_id;
  const fingerprint = digest(successor.fingerprint);
  if (
    !notice.delivered_at ||
    !notice.response?.assigned_to_you ||
    !canWrite ||
    !review ||
    !fingerprint ||
    !view.identity.id ||
    !successor.id ||
    successor.identity_ids?.length !== 1 ||
    (previous && (previous.state !== "reopened" || !previous.version))
  )
    return null;
  if (result === "saved") return <p>{t("notifications.recovery.recorded")}</p>;
  if (result === "failed")
    return (
      <p role="alert" className="text-risk-critical">
        {error}
      </p>
    );
  const selection = {
    identity_id: view.identity.id,
    review_id: review,
    successor_id: successor.id,
    expected_fingerprint: fingerprint,
    ...(previous ? { previous_version: previous.version } : {}),
  };
  async function resolve() {
    if (result !== "ready") return;
    setResult("busy");
    const queryKey = ["alert-center", "detail", notice.id];
    try {
      const updated = await api.resolveExpiryNotice(notice.id, selection);
      const receipt = updated.response?.recovery;
      if (
        updated.id !== notice.id ||
        updated.tenant_id !== notice.tenant_id ||
        updated.certificate_id !== notice.certificate_id ||
        updated.response?.state !== "accepted" ||
        receipt?.state !== "resolved" ||
        !receipt.version ||
        receipt.version === previous?.version ||
        !digest(receipt.evidence_sha256) ||
        receipt.servers !== view.backend_verification?.expected ||
        !Number.isFinite(Date.parse(receipt.resolved_at))
      )
        throw new Error(t("notifications.recovery.refused"));
      setResult("saved");
      query.setQueryData(queryKey, updated);
    } catch (e) {
      setError(e instanceof Error ? e.message : t("notifications.recovery.refused"));
      setResult("failed");
    } finally {
      void query.invalidateQueries({ queryKey });
      void query.invalidateQueries({ queryKey: ["alert-center", "notifications"] });
      void query.invalidateQueries({ queryKey: ["header-alerts"] });
    }
  }
  return (
    <div>
      <Button size="sm" type="button" disabled={result === "busy"} onClick={() => void resolve()}>
        {t(result === "busy" ? "notifications.recovery.resolving" : "notifications.recovery.resolve")}
      </Button>
    </div>
  );
}

// A separate read per linked identity lets the other results survive one
// denied or unavailable application. Keep the fan-out bounded and explicit.
const groupSize = 4;
function SharedApplication({ original, identity, notice, accepted }: { original: Certificate; identity: string; notice: Notification; accepted: number }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const query = useApiQuery(
    ["shared-expiry", notice.tenant_id, user?.subject, user?.permissions, notice.id, accepted, original.id, original.fingerprint, identity],
    ({ signal }) => snapshot(original.tenant_id, original.id, signal, notice, false, { identity, original }),
    { retry: false, gcTime: 0 },
  );
  const data = query.data;
  const view = data?.view;
  if (query.fetching || query.loading) return <li>{t("notifications.recovery.checking")}</li>;
  if (query.errorValue || !data || !view)
    return (
      <li className="grid gap-1">
        <code className="text-xs">{identity}</code>
        <p>{t("notifications.recovery.error")}</p>
      </li>
    );
  return (
    <li className="grid gap-1 rounded-md border p-3">
      <Link
        className="font-medium text-primary underline underline-offset-4"
        to={"/identities?identity=" + encodeURIComponent(identity) + (view.host_pool ? "" : "#backend-verification")}
      >
        {view.identity.name || identity}
      </Link>
      {view.identity.name ? <code className="text-xs text-muted-foreground">{identity}</code> : null}
      <p>
        {t("notifications.center.owner")} · {view.owner?.name || t("notifications.recovery.unknownOwner")}
      </p>
      <Evidence notice={notice} data={data} accepted={accepted} />
    </li>
  );
}

function SharedReview({ original, notice, accepted }: { original: Certificate; notice: Notification; accepted: number }) {
  const { t } = useTranslation();
  const [page, setPage] = useState<number | null>(null);
  const ids = original.identity_ids ?? [];
  if (ids.some((id) => !id || id.trim() !== id) || new Set(ids).size !== ids.length) return <p>{t("notifications.recovery.error")}</p>;
  const offset = (page ?? 0) * groupSize;
  return (
    <>
      <p>{t("notifications.recovery.multiple")}</p>
      {page === null ? (
        <Button type="button" variant="outline" size="sm" onClick={() => setPage(0)}>
          {t("notifications.recovery.shared", { count: String(ids.length) })}
        </Button>
      ) : (
        <div className="grid min-w-0 gap-2">
          {ids.length > groupSize ? (
            <div className="flex flex-wrap items-center gap-2">
              <p>
                {t("notifications.recovery.range", {
                  first: String(offset + 1),
                  last: String(Math.min(offset + groupSize, ids.length)),
                  total: String(ids.length),
                })}
              </p>
              <Button type="button" size="sm" variant="outline" disabled={!page} onClick={() => setPage(page - 1)}>
                {t("notifications.recovery.prev")}
              </Button>
              <Button type="button" size="sm" variant="outline" disabled={offset + groupSize >= ids.length} onClick={() => setPage(page + 1)}>
                {t("notifications.recovery.next")}
              </Button>
            </div>
          ) : null}
          <ul className="grid gap-2">
            {ids.slice(offset, offset + groupSize).map((identity) => (
              <SharedApplication key={identity} original={original} identity={identity} notice={notice} accepted={accepted} />
            ))}
          </ul>
        </div>
      )}
    </>
  );
}

function Evidence({ data, accepted, notice }: { data: Snapshot; accepted: number; notice: Notification }) {
  const { t, formatDateTime } = useTranslation();
  const { original, view, successor } = data;
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const refresh = () => setNow(Date.now());
    const deadlines = [
      Date.parse(successor?.not_after ?? ""),
      ...(view?.backend_verification?.backends ?? []).map((b) => Date.parse(b.checked_at ?? "") + observationLifetime),
    ];
    const end = Math.min(...deadlines.filter((at) => at > now));
    const timer = Number.isFinite(end) ? window.setTimeout(refresh, Math.min(2147483647, Math.max(1, end - Date.now()))) : undefined;
    window.addEventListener("focus", refresh);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", refresh);
    };
  }, [view, successor, now]);
  if (!view) {
    const ids = original.identity_ids ?? [];
    return ids.length > 1 ? <SharedReview original={original} notice={notice} accepted={accepted} /> : <p>{t("notifications.recovery.unbound")}</p>;
  }
  if (view.host_pool) return <p>{t("notifications.recovery.pool")}</p>;
  const check = view.backend_verification;
  if (!view.certificate) return <p>{t("notifications.recovery.unknown")}</p>;
  if (!successor) return <p>{t("notifications.recovery.same")}</p>;
  const until = Date.parse(successor.not_after ?? "");
  if (
    successor.status !== "active" ||
    successor.revocation_pending ||
    view.certificate.status !== "active" ||
    !(until > now && until > Date.parse(original.not_after ?? "")) ||
    !(Date.parse(successor.not_before ?? "") <= now)
  )
    return <p>{t("notifications.recovery.invalid")}</p>;
  if (!check || !check.expected || view.identity.terminal_pending || !["served", "delivered", "issued"].includes(view.inventory_state))
    return <p>{t("notifications.recovery.unknown")}</p>;
  // The preceding leaf may itself be a renewal. Only fresh listener
  // evidence can say which servers have returned to that certificate.
  const rollback = check.direction === "rollback";
  if (
    (!rollback && check.direction !== "replace") ||
    (!data.renewals && digest(check.previous) !== digest(original.fingerprint)) ||
    digest(check.fingerprint) !== digest(rollback ? check.previous : successor.fingerprint) ||
    digest(original.fingerprint) === digest(successor.fingerprint)
  )
    return <p>{t("notifications.recovery.other")}</p>;
  const review = liveBackendReview(check, now);
  if (review.state === "unknown" || !(Date.parse(review.as_of) <= now) || !Number.isFinite(accepted)) return <p>{t("notifications.recovery.unknown")}</p>;
  const missing = review.backends.filter((b) => b.state !== "verified" || !(Date.parse(b.checked_at ?? "") >= accepted) || !digest(b.evidence_digest));
  const verified = Math.min(review.verified, review.expected - missing.length);
  if (rollback && review.state === "rolled_back" && verified === review.expected) {
    return (
      <p>
        {t(data.renewals ? "notifications.recovery.laterRollback" : "notifications.recovery.rollback", {
          expected: String(review.expected),
          time: formatDateTime(review.as_of),
        })}
      </p>
    );
  }
  if (!rollback && review.state === "verified" && verified === review.expected) {
    return (
      <>
        <p>{t("notifications.recovery.verified", { expected: String(review.expected), time: formatDateTime(review.as_of) })}</p>
        {original.identity_ids?.length === 1 ? <Resolution notice={notice} view={view} successor={successor} /> : null}
      </>
    );
  }
  if (verified === review.expected || review.expected - verified !== missing.length) return <p>{t("notifications.recovery.unknown")}</p>;
  return (
    <>
      <p>
        {t(
          rollback
            ? data.renewals
              ? "notifications.recovery.partialLaterRollback"
              : "notifications.recovery.partialRollback"
            : "notifications.recovery.partial",
          {
            verified: String(verified),
            expected: String(review.expected),
          },
        )}
      </p>
      <ul className="list-disc ps-4">
        {missing.map((b) => (
          <li key={b.target_id}>
            <strong>{b.name || b.target_id}</strong> {b.address && b.address !== b.name ? <span>{b.address} </span> : null}
            {b.state !== "verified"
              ? t(backendLabels[b.state as keyof typeof backendLabels] ?? "identities.backends.unknown")
              : Date.parse(b.checked_at ?? "") < accepted
                ? t("notifications.recovery.before")
                : t("identities.backends.proof")}
          </li>
        ))}
      </ul>
    </>
  );
}

export function ExpiryRecovery({ notification: n }: { notification: Notification }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const certs = useCan("certs:read"),
    identities = useCan("identities:read"),
    connectors = useCan("connectors:read");
  const accepted = n.response?.accepted_at ?? n.response?.decided_at;
  const writable = useCan("notifications:write");
  const lookup = useApiQuery(
    [
      "expiry-recovery",
      n.tenant_id,
      user?.subject,
      (user?.permissions ?? []).join("|"),
      n.id,
      n.certificate_id,
      accepted,
      n.response?.recovery?.version,
      n.response?.assigned_to_you,
      writable,
    ],
    ({ signal }) => snapshot(n.tenant_id, n.certificate_id!, signal, n, writable),
    { enabled: false, retry: false, gcTime: 0 },
  );
  if (
    !user ||
    user.tenant_id !== n.tenant_id ||
    !certs ||
    !identities ||
    !connectors ||
    !n.certificate_id ||
    !n.tenant_id ||
    n.kind !== "certificate.expiry" ||
    n.response?.state !== "accepted"
  )
    return null;
  const data = lookup.fetching || lookup.errorValue ? null : lookup.data;
  const link = "text-sm font-medium text-primary underline underline-offset-4";
  return (
    <div className="grid gap-2 wrap-anywhere">
      <Button type="button" variant="outline" size="sm" onClick={lookup.refetch} disabled={lookup.fetching}>
        {t(lookup.fetching ? "notifications.recovery.checking" : "notifications.recovery.check")}
      </Button>
      <div role="status" className="grid gap-2">
        {lookup.errorValue && !lookup.fetching ? <p>{t("notifications.recovery.error")}</p> : null}
        {data ? (
          <>
            {data.renewals ? <p>{t("notifications.recovery.renewals", { count: String(data.renewals) })}</p> : null}
            <Evidence notice={n} data={data} accepted={Date.parse(accepted ?? "")} />
            <Link className={link} to={"/certificates?fingerprint=" + encodeURIComponent(data.original.fingerprint)}>
              {t("notifications.recovery.original")}
            </Link>
            {data.view ? (
              <Link
                className={link}
                to={"/identities?identity=" + encodeURIComponent(data.view.identity.id) + (data.view.host_pool ? "" : "#backend-verification")}
              >
                {t("notifications.recovery.review")}
              </Link>
            ) : null}
          </>
        ) : null}
      </div>
    </div>
  );
}
