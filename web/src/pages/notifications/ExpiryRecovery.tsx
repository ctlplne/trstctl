import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { useCan } from "@/components/rbac";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type Certificate, type Notification, type IdentityApplicationView } from "@/lib/api";
import { backendLabels, liveBackendReview, observationLifetime } from "@/lib/backendReview";
import { useAuth } from "@/auth/AuthProvider";
import { useApiQuery } from "@/lib/query";

type Snapshot = { original: Certificate; view?: IdentityApplicationView; successor?: Certificate };
const digest = (s: string | undefined) => (s && /^[a-f0-9]{64}$/i.test(s) ? s.toLowerCase() : "");

// Only follow retained certificate-to-identity bindings. Hostnames are not unique.
// Never send a read to an identity selected by an alert's free-text fields.
async function snapshot(tenant: string, id: string, signal: AbortSignal): Promise<Snapshot> {
  const read = async (key: string) => {
    const row = await api.getCertificate(key, { signal });
    if (row.id !== key || row.tenant_id !== tenant || !digest(row.fingerprint)) throw new Error("certificate");
    return row;
  };
  const original = await read(id);
  const ids = original.identity_ids ?? [];
  if (ids.length !== 1) return { original };
  const identity = ids[0];
  if (!identity) throw new Error("identity");
  signal.throwIfAborted();
  const view = await api.identityApplication(identity);
  if (view.identity.tenant_id !== tenant || view.identity.id !== identity || view.identity.kind !== "x509_certificate") throw new Error("identity");
  const current = view.certificate;
  if (!current?.id || current.id === original.id) return { original, view };
  const successor = await read(current.id);
  if (digest(successor.fingerprint) !== digest(current.fingerprint) || !successor.identity_ids?.includes(identity)) throw new Error("certificate");
  return { original, view, successor };
}

function Evidence({ data, accepted }: { data: Snapshot; accepted: number }) {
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
    return <p>{t(ids.length ? "notifications.recovery.multiple" : "notifications.recovery.unbound")}</p>;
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
  // A rollback receipt identifies the intended direction. Only fresh listener
  // evidence can say which servers have actually returned to the original.
  const rollback = check.direction === "rollback";
  if (
    (!rollback && check.direction !== "replace") ||
    digest(check.previous) !== digest(original.fingerprint) ||
    digest(check.fingerprint) !== digest(rollback ? original.fingerprint : successor.fingerprint) ||
    digest(original.fingerprint) === digest(successor.fingerprint)
  )
    return <p>{t("notifications.recovery.other")}</p>;
  const review = liveBackendReview(check, now);
  if (review.state === "unknown" || !(Date.parse(review.as_of) <= now) || !Number.isFinite(accepted)) return <p>{t("notifications.recovery.unknown")}</p>;
  const missing = review.backends.filter((b) => b.state !== "verified" || !(Date.parse(b.checked_at ?? "") >= accepted) || !digest(b.evidence_digest));
  const verified = Math.min(review.verified, review.expected - missing.length);
  if (rollback && review.state === "rolled_back" && verified === review.expected) {
    return <p>{t("notifications.recovery.rollback", { expected: String(review.expected), time: formatDateTime(review.as_of) })}</p>;
  }
  if (!rollback && review.state === "verified" && verified === review.expected) {
    return <p>{t("notifications.recovery.verified", { expected: String(review.expected), time: formatDateTime(review.as_of) })}</p>;
  }
  if (verified === review.expected || review.expected - verified !== missing.length) return <p>{t("notifications.recovery.unknown")}</p>;
  return (
    <>
      <p>
        {t(rollback ? "notifications.recovery.partialRollback" : "notifications.recovery.partial", {
          verified: String(verified),
          expected: String(review.expected),
        })}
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
  const lookup = useApiQuery(
    ["expiry-recovery", n.tenant_id, user?.subject, (user?.permissions ?? []).join("|"), n.id, n.certificate_id, accepted],
    ({ signal }) => snapshot(n.tenant_id, n.certificate_id!, signal),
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
            <Evidence data={data} accepted={Date.parse(accepted ?? "")} />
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
