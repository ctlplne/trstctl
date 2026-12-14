import { useState, useEffect, useRef } from "react";
import { useLocation } from "react-router-dom";
import { backendLabels as label, backendReviewLabel, liveBackendReview, observationLifetime } from "@/lib/backendReview";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type IdentityApplicationView } from "@/lib/api";
import { ApiError, newIdempotencyKey } from "@/lib/apiTransport";

type Target = Awaited<ReturnType<typeof api.connectorTargets>>["items"][number];
type Props = { view: IdentityApplicationView; refresh: () => void };

function address(target: Target) {
  const raw = target.config.verify_address;
  return typeof raw === "string" ? raw.trim() : "";
}

function Membership({ view, refresh }: Props) {
  const { t } = useTranslation();
  const review = view.backend_verification;
  const [targets, setTargets] = useState<Target[]>();
  const [selected, setSelected] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [acknowledged, setAcknowledged] = useState(false);
  const [error, setError] = useState("");
  const [key, setKey] = useState("");
  const removed = review?.backends.filter((b) => !selected.includes(b.target_id)) ?? [];
  const open = async () => {
    setBusy(true);
    setError("");
    try {
      const response = await api.connectorTargets();
      if (response.next_cursor) throw new Error();
      const available = response.items.filter((target) => target.enabled && address(target) && target.revision_id);
      const initial = new Set(review?.backends.map((b) => b.target_id) ?? []);
      if (view.destination) initial.add(view.destination.target_id);
      setTargets(available);
      setSelected(available.filter((target) => initial.has(target.id)).map((target) => target.id));
      setAcknowledged(false);
      setKey(newIdempotencyKey());
    } catch {
      setError(t("identities.backends.loadFailed"));
    } finally {
      setBusy(false);
    }
  };
  const save = async () => {
    if (!targets || busy || !key) return;
    setBusy(true);
    setError("");
    try {
      await api.reviewApplicationBackends(
        view.identity.id,
        {
          previous_review_id: review?.review_id,
          backends: targets.filter((target) => selected.includes(target.id)).map((target) => ({ target_id: target.id, revision: target.revision_id })),
        },
        key,
      );
      setTargets(undefined);
      refresh();
    } catch {
      setError(t("identities.backends.failed"));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="mt-3 space-y-2">
      {!targets ? (
        <Button type="button" variant="outline" disabled={busy} onClick={open}>
          {busy ? t("identities.backends.loading") : t("identities.backends.review")}
        </Button>
      ) : (
        <fieldset className="space-y-2" disabled={busy}>
          <legend>{t("identities.backends.select")}</legend>
          {targets.length === 0 && <p>{t("identities.backends.none")}</p>}
          <div className="max-h-64 space-y-1 overflow-auto">
            {targets.map((target) => (
              <label key={target.id} className="flex items-start gap-2 py-1">
                <Checkbox
                  checked={selected.includes(target.id)}
                  disabled={target.id === view.destination?.target_id}
                  onChange={(e) => {
                    setSelected(e.currentTarget.checked ? [...selected, target.id] : selected.filter((id) => id !== target.id));
                    setAcknowledged(false);
                    setError("");
                    setKey(newIdempotencyKey());
                  }}
                />
                <span className="break-all">
                  {target.name} · {address(target)}
                  <span className="block text-xs text-muted-foreground">
                    {t("identities.backends.revision")} {target.revision_id}
                  </span>
                </span>
              </label>
            ))}
          </div>
          {removed.length > 0 && (
            <div className="rounded border border-border p-2">
              <p>{t("identities.backends.removedLabel")}</p>
              <ul>
                {removed.map((b) => (
                  <li key={b.target_id}>
                    {b.name} · {b.address}
                  </li>
                ))}
              </ul>
              <label>
                <Checkbox checked={acknowledged} onChange={(e) => setAcknowledged(e.currentTarget.checked)} /> {t("identities.backends.removeAck")}
              </label>
            </div>
          )}
          <p>{t("identities.backends.selected", { count: String(selected.length) })}</p>
          <div className="flex flex-wrap gap-2">
            <Button type="button" disabled={selected.length === 0 || selected.length > 100 || (removed.length > 0 && !acknowledged)} onClick={save}>
              {t("identities.backends.save")}
            </Button>
            <Button
              type="button"
              variant="outline"
              onClick={() => {
                setTargets(undefined);
                setError("");
              }}
            >
              {t("identities.backends.cancel")}
            </Button>
          </div>
        </fieldset>
      )}
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
    </div>
  );
}

// The parent already reads the application every ten seconds. A queued
// request cannot update a verdict. Only newer relay evidence can do that.
function Recheck({ view, refresh }: Props) {
  const { t, formatDateTime } = useTranslation();
  const review = view.backend_verification;
  const [receipt, setReceipt] = useState<Awaited<ReturnType<typeof api.verifyApplicationBackends>>>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const key = useRef("");
  if (!review?.fingerprint || !review.review_id || !review.expected || review.expected !== review.backends.length) return null;
  if (review.backends.some((b) => b.revision_changed)) return <p>{t("identities.backends.reviewChanged")}</p>;
  const fingerprint = review.fingerprint;
  const now = Date.parse(review.as_of);
  const queued = Date.parse(receipt?.queued_at ?? "");
  const recent = review.backends.filter((b) => {
    const checked = Date.parse(b.checked_at ?? "");
    return checked > queued && checked <= now && b.agent && b.evidence_digest;
  }).length;
  const pending = !!receipt && recent < receipt.expected;
  const delayed = pending && now - queued >= 120_000;
  const request = async () => {
    if (busy || (pending && !delayed)) return;
    setBusy(true);
    setError("");
    key.current ||= newIdempotencyKey();
    try {
      const accepted = await api.verifyApplicationBackends(view.identity.id, { review_id: review.review_id, expected_fingerprint: fingerprint }, key.current);
      if (!accepted.request_id || accepted.expected !== review.expected || !Number.isFinite(Date.parse(accepted.queued_at))) throw new Error();
      key.current = "";
      setReceipt(accepted);
      refresh();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        key.current = "";
        setError(t("identities.backends.recheckConflict"));
        refresh();
      } else {
        setError(t("identities.backends.recheckFailed"));
      }
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-2">
      <Button type="button" variant="outline" disabled={busy || (pending && !delayed)} onClick={request}>
        {t("identities.backends.recheck")}
      </Button>
      {receipt && (
        <p role="status" className="text-sm">
          {t("identities.backends.progress", { time: formatDateTime(receipt.queued_at), recent: String(recent), expected: String(receipt.expected) })}{" "}
          {pending ? t(delayed ? "identities.backends.delayed" : "identities.backends.pending") : t("identities.backends.readings")}
        </p>
      )}
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
    </div>
  );
}

export function ApplicationBackends({ view, refresh }: Props) {
  const { t, formatDateTime } = useTranslation();
  const { hash } = useLocation();
  const section = useRef<HTMLElement>(null);
  const visible = !!(view.backend_verification || view.can_review_backends || hash === "#backend-verification");
  // The target arrives asynchronously inside the identity drawer.
  useEffect(() => {
    if (visible && hash === "#backend-verification") section.current?.focus();
  }, [hash, visible, view.identity.id]);
  // The detailed view can stay mounted through a missed poll. Schedule
  // only the next expiry, never another read or a second polling loop.
  const [now, setNow] = useState(Date.now);
  const check = view.backend_verification;
  useEffect(() => {
    if (!check) return;
    const deadline = Math.min(
      ...check.backends
        .filter((b) => b.state === "verified")
        .map((b) => Date.parse(b.checked_at ?? "") + observationLifetime)
        .filter((at) => at > Math.max(now, Date.parse(check.as_of))),
    );
    if (!Number.isFinite(deadline)) return;
    const timer = window.setTimeout(() => setNow(Date.now()), Math.min(observationLifetime, Math.max(0, deadline - Date.now())));
    return () => window.clearTimeout(timer);
  }, [check, now]);
  if (!visible) return null;
  const verification = check && liveBackendReview(check, now);
  return (
    <section
      ref={section}
      id="backend-verification"
      tabIndex={-1}
      aria-label={t("identities.backends.heading")}
      className="mt-4 space-y-2 rounded-md border border-border p-4"
    >
      <h4 className="font-semibold">{t("identities.backends.heading")}</h4>
      <p className="text-xs text-muted-foreground">{t("identities.backends.scope")}</p>
      {!verification ? (
        <p>{t(view.can_review_backends ? "identities.backends.needsReview" : "identities.backends.incomplete")}</p>
      ) : (
        <>
          <div role="status" className="flex flex-wrap justify-between gap-2">
            <strong>{t("identities.backends.count", { verified: String(verification.verified), expected: String(verification.expected) })}</strong>
            <span>{t(backendReviewLabel(verification))}</span>
          </div>
          <div>
            {t("identities.backends.desired")}
            <code className="block break-all text-xs">{verification.fingerprint || t("identities.backends.unknown")}</code>
          </div>
          {verification.previous && verification.direction !== "rollback" && (
            <div>
              {t("identities.backends.prior")}
              <code className="block break-all text-xs">{verification.previous}</code>
            </div>
          )}
          {view.can_review_backends && (
            <Recheck
              key={JSON.stringify([view.identity.id, verification.review_id, verification.fingerprint, verification.direction, verification.started_at])}
              view={view}
              refresh={refresh}
            />
          )}
          <ul className="divide-y divide-border">
            {verification.backends.map((b) => (
              <li key={b.target_id} className="space-y-1 py-3">
                <div className="flex flex-wrap justify-between gap-2">
                  <strong className="break-all">{b.name || b.target_id}</strong>
                  <span>{t(label[b.state as keyof typeof label] ?? "identities.backends.unknown")}</span>
                </div>
                <p className="break-all text-xs text-muted-foreground">{b.address}</p>
                {b.observed_fingerprint && (
                  <div>
                    {t("identities.backends.observed")}
                    <code className="block break-all text-xs">{b.observed_fingerprint}</code>
                  </div>
                )}
                {b.checked_at && (
                  <p className="text-xs text-muted-foreground">
                    {t("identities.backends.checked", { time: formatDateTime(b.checked_at), agent: b.agent || t("identities.backends.unknown") })}
                  </p>
                )}
                {b.next_action && <p>{b.next_action}</p>}
                {b.evidence_digest && (
                  <details className="text-xs">
                    <summary>{t("identities.backends.receipt")}</summary>
                    <code className="break-all">{b.evidence_digest}</code>
                  </details>
                )}
              </li>
            ))}
          </ul>
          <p className="break-all text-xs text-muted-foreground">{t("identities.backends.checkpoint", { id: verification.review_id })}</p>
        </>
      )}
      {view.can_review_backends && <Membership key={verification?.review_id ?? view.identity.id} view={view} refresh={refresh} />}
    </section>
  );
}
