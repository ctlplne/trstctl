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

function SingleResolution({ notice, view, successor }: { notice: Notification; view: IdentityApplicationView; successor: Certificate }) {
  const review = view.backend_verification;
  const fingerprint = digest(successor.fingerprint);
  const previous = notice.response?.recovery;
  if (!review?.review_id || !fingerprint || !view.identity.id || !successor.id || successor.identity_ids?.length !== 1) return null;
  return (
    <Resolution
      notice={notice}
      expected={review.expected}
      selection={{
        identity_id: view.identity.id,
        review_id: review.review_id,
        successor_id: successor.id,
        expected_fingerprint: fingerprint,
        ...(previous ? { previous_version: previous.version } : {}),
      }}
    />
  );
}
function Resolution({
  notice,
  expected,
  selection,
  invalidateReview,
}: {
  invalidateReview?: () => void;
  notice: Notification;
  expected: number;
  selection: Parameters<typeof api.resolveExpiryNotice>[1];
}) {
  const { t } = useTranslation();
  const query = useQueryClient();
  const canWrite = useCan("notifications:write");
  const [result, setResult] = useState<"ready" | "busy" | "saved" | "failed">("ready");
  const [error, setError] = useState("");
  const previous = notice.response?.recovery;
  if (!notice.delivered_at || !notice.response?.assigned_to_you || (previous && (previous.state !== "reopened" || !previous.version))) return null;
  if (!canWrite)
    return (
      <div className="grid gap-2">
        <Button size="sm" type="button" disabled>
          {t("notifications.recovery.resolve")}
        </Button>
        <p role="status">{t("notifications.recovery.needs", { permissions: "notifications:write" })}</p>
      </div>
    );
  if (result === "saved") return <p>{t("notifications.recovery.recorded")}</p>;
  if (result === "failed")
    return (
      <p role="alert" className="text-risk-critical">
        {error}
      </p>
    );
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
        receipt.servers !== expected ||
        (selection.shared_evidence_sha256 && receipt.evidence_sha256 !== selection.shared_evidence_sha256) ||
        !Number.isFinite(Date.parse(receipt.resolved_at))
      )
        throw new Error(t("notifications.recovery.refused"));
      setResult("saved");
      query.setQueryData(queryKey, updated);
    } catch (e) {
      invalidateReview?.();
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

type SharedReport = NonNullable<NonNullable<Notification["response"]>["shared_recovery"]>;

function checkedGroup(current: Notification, notice: Notification, original: Certificate): SharedReport | undefined {
  const response = current.response;
  const review = response?.shared_recovery;
  const ids = [...(original.identity_ids ?? [])].sort();
  if (
    !response?.assigned_to_you ||
    response.state !== "accepted" ||
    response.accepted_at !== notice.response?.accepted_at ||
    response.recovery?.version !== notice.response?.recovery?.version ||
    response.recovery?.state !== notice.response?.recovery?.state ||
    current.id !== notice.id ||
    current.tenant_id !== notice.tenant_id ||
    current.certificate_id !== original.id ||
    !review ||
    !digest(review.evidence_sha256) ||
    !(Date.parse(review.valid_until) > Date.now()) ||
    !Array.isArray(review.applications) ||
    review.applications.length !== ids.length ||
    ids.length < 2
  )
    return;
  let servers = 0;
  for (const [i, a] of review.applications.entries()) {
    if (
      a.identity_id !== ids[i] ||
      !a.review_id?.trim() ||
      !a.successor_id ||
      a.successor_id === original.id ||
      !digest(a.current_fingerprint) ||
      digest(a.current_fingerprint) === digest(original.fingerprint) ||
      !Number.isSafeInteger(a.servers) ||
      a.servers < 1 ||
      !Number.isSafeInteger(a.renewals) ||
      a.renewals < 1
    )
      return;
    servers += a.servers;
  }
  if (servers === review.servers) return review;
}

// This request covers the complete set, even when detail reads were paged.
// Keep the checked list visible and invalidate it on change or expiry.
function JointReview({ notice, original }: { notice: Notification; original: Certificate }) {
  const { t, formatDateTime } = useTranslation();
  const writable = useCan("notifications:write");
  const [state, setState] = useState<"idle" | "loading" | "unverified" | "refused" | SharedReport>("idle");
  const previous = notice.response?.recovery;
  const result = typeof state === "object" ? state : undefined;
  useEffect(() => {
    if (!result) return;
    const expire = () => {
      if (Date.now() >= Date.parse(result.valid_until)) setState("unverified");
    };
    const timer = window.setTimeout(expire, Math.max(0, Date.parse(result.valid_until) - Date.now() + 1));
    window.addEventListener("focus", expire);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", expire);
    };
  }, [result]);
  if (
    !writable ||
    !notice.delivered_at ||
    !notice.response?.assigned_to_you ||
    !notice.response.accepted_at ||
    (previous && (previous.state !== "reopened" || !previous.version))
  )
    return null;
  async function check() {
    if (state === "loading") return;
    setState("loading");
    try {
      const current = await api.notification(notice.id, { include_renewal_path: true });
      setState(checkedGroup(current, notice, original) ?? "unverified");
    } catch {
      setState("unverified");
    }
  }
  const first = result?.applications[0];
  return (
    <div className="grid gap-2">
      <Button size="sm" variant="outline" type="button" disabled={state === "loading"} onClick={() => void check()}>
        {t(state === "loading" ? "notifications.recovery.checking" : "notifications.recovery.joint")}
      </Button>
      {state === "refused" ? (
        <p role="alert" className="text-risk-critical">
          {t("notifications.recovery.jointRefused")}
        </p>
      ) : null}
      {state === "unverified" ? <p role="status">{t("notifications.recovery.jointMissing")}</p> : null}
      {result && first ? (
        <div className="grid gap-2 rounded-md border p-3">
          <p>
            {t("notifications.recovery.jointReady", {
              servers: String(result.servers),
              apps: String(result.applications.length),
              until: formatDateTime(result.valid_until),
            })}
          </p>
          <ul className="grid gap-2">
            {result.applications.map((a) => (
              <li key={a.identity_id} className="grid gap-1">
                <Link
                  className="text-primary underline underline-offset-4"
                  to={"/identities?identity=" + encodeURIComponent(a.identity_id) + "#backend-verification"}
                >
                  {a.name || a.identity_id}
                </Link>
                <span>{t("notifications.recovery.jointMember", { servers: String(a.servers), renewals: String(a.renewals) })}</span>
                <code className="break-all text-xs">{a.current_fingerprint}</code>
              </li>
            ))}
          </ul>
          <Resolution
            notice={notice}
            invalidateReview={() => setState("refused")}
            expected={result.servers}
            selection={{
              identity_id: first.identity_id,
              successor_id: first.successor_id,
              review_id: first.review_id,
              expected_fingerprint: first.current_fingerprint,
              shared_evidence_sha256: result.evidence_sha256,
              ...(previous ? { previous_version: previous.version } : {}),
            }}
          />
        </div>
      ) : null}
    </div>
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
          <JointReview key={JSON.stringify([notice.id, accepted, notice.response?.recovery?.version, ids])} notice={notice} original={original} />
        </div>
      )}
    </>
  );
}

type HostPool = NonNullable<IdentityApplicationView["host_pool"]>;

// Each server of an application keeps its own certificate, so each one is checked by itself: its
// newest verified delivery and what its listener presents. The text names the servers that are not
// yet good.
function PoolServers({ pool, original, accepted, notice }: { pool: HostPool; original: Certificate; accepted: number; notice: Notification }) {
  const { t, formatDateTime } = useTranslation();
  const [now] = useState(Date.now);
  if (pool.truncated || pool.members.length === 0) return <p>{t("notifications.recovery.pool")}</p>;
  // The rule of the server, cbom.ExpiryRecoveryPoolScope. The servers renew by themselves, often
  // before somebody accepts the warning, so a fresh reading from before the acceptance counts.
  const showsNew = (m: HostPool["members"][number]) =>
    m.state === "verified" &&
    !!digest(m.fingerprint) &&
    digest(m.fingerprint) !== digest(original.fingerprint) &&
    digest(m.observed_fingerprint) === digest(m.fingerprint);
  const replaced = (m: HostPool["members"][number]) => {
    const seen = Date.parse(m.checked_at ?? "");
    return showsNew(m) && (seen >= accepted || now - seen < observationLifetime);
  };
  const line = (m: HostPool["members"][number]) => {
    const name = m.target_name || m.identity_id;
    if (replaced(m)) return t("notifications.recovery.poolServer.verified", { name, time: formatDateTime(m.checked_at ?? "") });
    if (showsNew(m) && m.checked_at) return t("notifications.recovery.poolServer.stale", { name, time: formatDateTime(m.checked_at) });
    if (m.state === "verified" && digest(m.fingerprint) === digest(original.fingerprint))
      return t("notifications.recovery.poolServer.old", { name });
    if (m.state === "failed") return t("notifications.recovery.poolServer.failed", { name });
    if (m.state === "pending") return t("notifications.recovery.poolServer.pending", { name });
    return t("notifications.recovery.poolServer.unconfirmed", { name });
  };
  const first = pool.members[0];
  const missing = pool.members.filter((m) => !replaced(m)).map((m) => m.target_name || m.identity_id);
  return (
    <>
      <ul className="grid gap-1">
        {pool.members.map((m) => (
          <li key={m.identity_id}>{line(m)}</li>
        ))}
      </ul>
      <p>
        {missing.length === 0
          ? t("notifications.recovery.poolAll", { count: String(pool.members.length) })
          : t("notifications.recovery.poolSome", { names: missing.join(", ") })}
      </p>
      {missing.length === 0 && first?.certificate_id && original.identity_ids?.length === 1 ? (
        <Resolution
          notice={notice}
          expected={pool.members.length}
          selection={{ identity_id: pool.id, review_id: pool.id, successor_id: first.certificate_id, expected_fingerprint: digest(first.fingerprint) }}
        />
      ) : null}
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
  if (view.host_pool) return <PoolServers pool={view.host_pool} original={original} accepted={accepted} notice={notice} />;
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
  if (view.inventory_state === "issuance_unconfirmed") return <p>{t("notifications.recovery.unconfirmed")}</p>;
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
        {original.identity_ids?.length === 1 ? <SingleResolution notice={notice} view={view} successor={successor} /> : null}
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
  if (!user || user.tenant_id !== n.tenant_id || !n.certificate_id || !n.tenant_id || n.kind !== "certificate.expiry" || n.response?.state !== "accepted")
    return null;
  const missing = [certs || "certs:read", identities || "identities:read", connectors || "connectors:read"].filter((p) => typeof p === "string");
  if (missing.length)
    return (
      <div className="grid gap-2">
        <Button type="button" variant="outline" size="sm" disabled>
          {t("notifications.recovery.check")}
        </Button>
        <p role="status">{t("notifications.recovery.needs", { permissions: missing.join(", ") })}</p>
      </div>
    );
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
