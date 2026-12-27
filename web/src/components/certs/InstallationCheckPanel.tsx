// SPDX-License-Identifier: BUSL-1.1

import { useEffect, useMemo, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { StatusBadge } from "@/components/StatusBadge";
import { formatDateTime } from "@/i18n/format";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type DeploymentTarget, type InstallationCheck, type InstallationCheckPreview } from "@/lib/api";
import { ApiError, newIdempotencyKey } from "@/lib/apiTransport";
import type { InstallationRenewalKey } from "@/lib/installationCheckApi";
import { who } from "@/lib/people";

type Props = {
  identityId: string;
  identityStatus: string;
  boundTargetId?: string;
  canWrite: boolean;
  canIssue: boolean;
  onChanged?: () => void;
};

const pollMilliseconds = 2000;
const pollLimit = 90;

function hostAgentTarget(target: DeploymentTarget): boolean {
  const config = target.config ?? {};
  return config.executor === "agent" && typeof config.required_agent_id === "string" && config.required_agent_id !== "";
}

function errorText(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return String(error);
}

function statusTone(status: string): "success" | "warning" | "critical" | "neutral" {
  if (status === "verified") return "success";
  if (status === "failed") return "critical";
  if (status === "queued") return "warning";
  return "neutral";
}

// A certificate the requester installed by hand is issued but unproven. This
// panel asks the destination's enrolled host agent, read-only, whether the
// installed files hold this leaf with its own key and whether the listener
// serves it. A host-generated key choice then starts managed renewal.
export function InstallationCheckPanel({ identityId, identityStatus, boundTargetId, canWrite, canIssue, onChanged }: Props) {
  const { t } = useTranslation();
  const statusLabel = (status: string) => {
    if (status === "verified") return t("installationCheck.status.verified");
    if (status === "failed") return t("installationCheck.status.failed");
    if (status === "queued") return t("installationCheck.status.queued");
    return t("installationCheck.status.none");
  };
  const keyLabel = (value: string) => (value === "host_generated" ? t("installationCheck.key.host_generated") : t("installationCheck.key.unchanged"));
  const [targets, setTargets] = useState<DeploymentTarget[] | null>(null);
  const [targetId, setTargetId] = useState(boundTargetId ?? "");
  const [renewalKey, setRenewalKey] = useState<InstallationRenewalKey>("unchanged");
  const [preview, setPreview] = useState<InstallationCheckPreview | null>(null);
  const [current, setCurrent] = useState<InstallationCheck | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const requestKey = useRef(newIdempotencyKey());
  const polls = useRef(0);

  useEffect(() => {
    let live = true;
    // Both reads are optional context: a failure leaves the panel usable and
    // never breaks the certificate drawer around it.
    Promise.resolve()
      .then(() => api.connectorTargets())
      .then((list) => live && setTargets(list.items ?? []))
      .catch(() => live && setTargets([]));
    Promise.resolve()
      .then(() => api.getInstallationCheck(identityId))
      .then((check) => {
        if (!live) return;
        setCurrent(check);
        // Start from the operator's recorded choice, not the safer default.
        setRenewalKey(check.renewal_key);
      })
      .catch((e: unknown) => {
        if (live && e instanceof ApiError && e.status !== 404) setError(errorText(e));
      });
    return () => {
      live = false;
    };
  }, [identityId]);

  useEffect(() => {
    if (current?.status !== "queued") return;
    polls.current = 0;
    const timer = window.setInterval(() => {
      polls.current += 1;
      if (polls.current > pollLimit) {
        window.clearInterval(timer);
        return;
      }
      api
        .getInstallationCheck(identityId)
        .then((check) => {
          setCurrent(check);
          if (check.status !== "queued") {
            window.clearInterval(timer);
            onChanged?.();
          }
        })
        .catch(() => undefined);
    }, pollMilliseconds);
    return () => window.clearInterval(timer);
  }, [current?.status, identityId, onChanged]);

  const hostTargets = useMemo(() => (targets ?? []).filter(hostAgentTarget), [targets]);
  const bound = boundTargetId !== undefined && boundTargetId !== "" && boundTargetId === targetId;

  const resetReview = () => {
    setPreview(null);
    setError(null);
    requestKey.current = newIdempotencyKey();
  };

  const bind = async () => {
    if (!targetId) return;
    setBusy(true);
    setError(null);
    try {
      await api.bindIdentityConnectorTarget(identityId, { target_id: targetId });
      onChanged?.();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const review = async () => {
    if (!targetId) return;
    setBusy(true);
    resetReview();
    try {
      setPreview(await api.previewInstallationCheck(identityId, targetId, renewalKey));
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const run = async () => {
    if (!preview?.ready || !preview.review_sha256) return;
    setBusy(true);
    setError(null);
    try {
      const check = await api.requestInstallationCheck(
        identityId,
        { target_id: targetId, renewal_key: renewalKey, review_sha256: preview.review_sha256 },
        requestKey.current,
      );
      setCurrent(check);
      setPreview(null);
      requestKey.current = newIdempotencyKey();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const chosen = preview?.renewal_key_options.find((option) => option.value === renewalKey);
  const issueBlocked = renewalKey === "host_generated" && !canIssue;

  return (
    <section className="grid gap-3 rounded-md border p-3 text-sm" aria-labelledby={`installation-${identityId}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id={`installation-${identityId}`} className="font-medium">
          {t("installationCheck.title")}
        </h3>
        <StatusBadge
          vocabulary="lifecycle"
          value={current?.status ?? "none"}
          tone={statusTone(current?.status ?? "none")}
          label={statusLabel(current?.status ?? "none")}
        />
      </div>
      <p className="text-muted-foreground">{t("installationCheck.intro", { status: identityStatus })}</p>

      {current && (
        <div className="grid gap-1 rounded-md bg-muted p-2" data-testid="installation-check-result">
          <p>{current.explanation}</p>
          {current.next_step && <p className="font-medium">{current.next_step}</p>}
          <dl className="grid grid-cols-1 gap-x-3 gap-y-1 text-xs sm:grid-cols-2">
            <div>
              <dt className="text-muted-foreground">{t("installationCheck.listener")}</dt>
              <dd dir="ltr">
                {current.verify_address} · {current.server_name}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t("installationCheck.renewalKey")}</dt>
              <dd>{keyLabel(current.renewal_key)}</dd>
            </div>
            {current.observed_at && (
              <div>
                <dt className="text-muted-foreground">{t("installationCheck.observedAt")}</dt>
                <dd>{formatDateTime(current.observed_at)}</dd>
              </div>
            )}
            {current.evidence_digest && (
              <div className="min-w-0">
                <dt className="text-muted-foreground">{t("installationCheck.evidence")}</dt>
                <dd className="break-all font-mono" dir="ltr">
                  {current.evidence_digest}
                </dd>
              </div>
            )}
            <div>
              <dt className="text-muted-foreground">{t("installationCheck.managed")}</dt>
              <dd>{current.managed_renewal ? t("installationCheck.managed.on") : t("installationCheck.managed.off")}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">{t("installationCheck.requestedBy")}</dt>
              <dd>{who(current.requested_by, current.requested_by_person)}</dd>
            </div>
          </dl>
        </div>
      )}

      {!canWrite ? (
        <p className="text-muted-foreground">{t("installationCheck.noWrite")}</p>
      ) : (
        <div className="grid gap-3">
          <label className="grid gap-1">
            <span className="font-medium">{t("installationCheck.destination")}</span>
            <select
              className="rounded-md border bg-background p-2"
              value={targetId}
              onChange={(event) => {
                setTargetId(event.target.value);
                resetReview();
              }}
            >
              <option value="">{t("installationCheck.destination.choose")}</option>
              {hostTargets.map((target) => (
                <option key={target.id} value={target.id}>
                  {target.name} · {target.connector}
                </option>
              ))}
            </select>
            {targets !== null && hostTargets.length === 0 && <span className="text-muted-foreground">{t("installationCheck.destination.none")}</span>}
          </label>
          {targetId && !bound && (
            <div className="grid gap-2 rounded-md border border-dashed p-2">
              <p>{t("installationCheck.bind.explain")}</p>
              <div>
                <Button type="button" variant="outline" disabled={busy} onClick={bind}>
                  {t("installationCheck.bind.action")}
                </Button>
              </div>
            </div>
          )}
          <fieldset className="grid gap-2">
            <legend className="font-medium">{t("installationCheck.renewalKey.question")}</legend>
            {(["unchanged", "host_generated"] as const).map((value) => (
              <label key={value} className="flex items-start gap-2">
                <input
                  type="radio"
                  name={`renewal-key-${identityId}`}
                  value={value}
                  checked={renewalKey === value}
                  className="mt-1"
                  onChange={() => {
                    setRenewalKey(value);
                    resetReview();
                  }}
                />
                <span className="grid">
                  {value === "host_generated" ? t("installationCheck.key.host_generated") : t("installationCheck.key.unchanged")}
                  <small className="text-muted-foreground">
                    {value === "host_generated" ? t("installationCheck.key.host_generated.help") : t("installationCheck.key.unchanged.help")}
                  </small>
                </span>
              </label>
            ))}
          </fieldset>
          {issueBlocked && <p className="text-muted-foreground">{t("installationCheck.issueRequired")}</p>}
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" disabled={busy || !targetId || issueBlocked} onClick={review}>
              {t("installationCheck.review")}
            </Button>
          </div>
        </div>
      )}

      {preview && (
        <div className="grid gap-2 rounded-md border p-2" data-testid="installation-check-preview">
          {preview.ready ? (
            <>
              <p className="font-medium">{t("installationCheck.review.ready")}</p>
              <dl className="grid grid-cols-1 gap-x-3 gap-y-1 text-xs sm:grid-cols-2">
                <div className="min-w-0">
                  <dt className="text-muted-foreground">{t("installationCheck.fingerprint")}</dt>
                  <dd className="break-all font-mono" dir="ltr">
                    {preview.fingerprint}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">{t("installationCheck.destination")}</dt>
                  <dd>
                    {preview.target_name} · {preview.connector}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">{t("installationCheck.listener")}</dt>
                  <dd dir="ltr">
                    {preview.verify_address} · {preview.server_name}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">{t("installationCheck.keyOrigin")}</dt>
                  <dd>{preview.key_origin || t("installationCheck.keyOrigin.unknown")}</dd>
                </div>
              </dl>
              <ul className="list-disc ps-5">
                {preview.checks.map((check) => (
                  <li key={check}>{check}</li>
                ))}
              </ul>
              {chosen && (
                <p className="rounded-md bg-muted p-2">
                  <span className="font-medium">{chosen.label}. </span>
                  {chosen.consequence}
                </p>
              )}
              <div>
                <Button type="button" disabled={busy} onClick={run}>
                  {t("installationCheck.run")}
                </Button>
              </div>
            </>
          ) : (
            <>
              <p className="font-medium">{t("installationCheck.review.blocked")}</p>
              <ul className="list-disc ps-5">
                {preview.reasons.map((reason) => (
                  <li key={reason}>{reason}</li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
    </section>
  );
}
