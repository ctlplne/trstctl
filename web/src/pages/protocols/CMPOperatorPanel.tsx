import { useEffect, useRef, useState } from "react";
import { ShowMore, useShowMore } from "@/components/ShowMore";
import { ErrorState } from "@/components/StatePrimitives";
import { EnrollmentSetup } from "./EnrollmentSetup";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type CMPQualification, type EnrollmentDiagnostic } from "@/lib/api";

const previewChecks = [
  { id: "mount", titleKey: "protocols.cmpCheck.mountPreview" as const, detailKey: "protocols.cmpCheck.mountPreviewDetail" as const },
  { id: "trust", titleKey: "protocols.cmpCheck.trustPreview" as const, detailKey: "protocols.cmpCheck.trustPreviewDetail" as const },
  { id: "issue", titleKey: "protocols.cmpCheck.issuePreview" as const, detailKey: "protocols.cmpCheck.issuePreviewDetail" as const },
  { id: "capacity", titleKey: "protocols.cmpCheck.capacityPreview" as const, detailKey: "protocols.cmpCheck.capacityPreviewDetail" as const },
];

const requiredChecks = [
  "configured",
  "endpoint-mounted",
  "tenant-binding",
  "ra-transport",
  "client-trust",
  "issuing-path",
  "profile-policy",
  "bounded-capacity",
];

function isCMPQualification(value: unknown): value is CMPQualification {
  if (typeof value !== "object" || value === null) return false;
  const result = value as Partial<CMPQualification>;
  const checks = result.checks;
  if (
    typeof result.checked_at !== "string" ||
    !Number.isFinite(Date.parse(result.checked_at)) ||
    typeof result.ready !== "boolean" ||
    result.effect_free !== true ||
    result.endpoint !== "/cmp" ||
    typeof result.profile !== "string" ||
    !result.profile.trim() ||
    (result.binding_mode !== "subject-bound" && result.binding_mode !== "registration-authority") ||
    typeof result.client_trust_anchor_count !== "number" ||
    !Number.isSafeInteger(result.client_trust_anchor_count) ||
    result.client_trust_anchor_count < 0 ||
    !Array.isArray(checks) ||
    checks.length === 0 ||
    !checks.every(
      (check) =>
        typeof check === "object" &&
        check !== null &&
        requiredChecks.includes(check.id) &&
        typeof check.label === "string" &&
        check.label.trim() &&
        typeof check.passed === "boolean" &&
        typeof check.detail === "string" &&
        check.detail.trim() &&
        (check.passed || (typeof check.recovery === "string" && check.recovery.trim())),
    ) ||
    new Set(checks.map((check) => check.id)).size !== checks.length ||
    ![result.preview_writes, result.preview_external_effects, result.preview_signer_calls].every((list) => Array.isArray(list) && list.length === 0) ||
    ![result.proof, result.blockers].every((list) => Array.isArray(list) && list.every((entry) => typeof entry === "string" && entry.trim())) ||
    !result.proof?.length ||
    !result.blockers
  )
    return false;

  // A single failed prerequisite can block enrollment. A positive verdict
  // needs every distinct check, no blockers and an approved trust anchor.
  if (!result.ready) return result.blockers.length > 0 && checks.some((check) => !check.passed);
  return (
    result.blockers.length === 0 && checks.length === requiredChecks.length && checks.every((check) => check.passed) && result.client_trust_anchor_count > 0
  );
}

export function CMPOperatorPanel({ diagnostics }: { diagnostics: EnrollmentDiagnostic[] }) {
  const { formatDateTime, t } = useTranslation();
  const [result, setResult] = useState<CMPQualification | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const receiptsMore = useShowMore(
    diagnostics.filter((item) => item.protocol.toLowerCase() === "cmp"),
    5,
  );
  const cmpDiagnostics = receiptsMore.visible;

  const actionRef = useRef<HTMLButtonElement>(null);
  const feedbackRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const feedback = feedbackRef.current;
    // A slow response must not pull an operator back from a different task.
    if (!feedback || (document.activeElement !== document.body && document.activeElement !== actionRef.current)) return;
    feedback.focus({ preventScroll: true });
    feedback.scrollIntoView?.({ block: "start" });
  }, [result, error]);

  async function runCheck() {
    setRunning(true);
    setResult(null);
    setError(null);
    try {
      const next = await api.cmpQualification();
      if (!isCMPQualification(next)) throw new Error(t("protocols.cmpCheck.invalidResult"));
      setResult(next);
    } catch (cause) {
      setResult(null);
      setError(cause instanceof Error ? cause.message : t("protocols.cmpCheck.failedBody"));
    } finally {
      setRunning(false);
    }
  }

  return (
    <Card
      id="cmp-operator-panel"
      role="region"
      aria-labelledby="cmp-operator-heading"
      aria-label={t("protocols.cmpCheck.region")}
      className="min-w-0 scroll-mt-24"
    >
      <CardHeader className="flex-row flex-wrap items-start justify-between gap-3 space-y-0">
        <div className="min-w-0 max-w-3xl">
          <CardTitle id="cmp-operator-heading">{t("protocols.cmpCheck.heading")}</CardTitle>
          <p className="mt-1 text-body text-muted-foreground">{t("protocols.cmpCheck.description")}</p>
        </div>
      </CardHeader>

      <CardContent className="grid min-w-0 gap-5">
        <EnrollmentSetup method="CMP" />
        <a className="w-fit text-sm font-medium text-primary underline" href="#cmp-receipt">
          {t("enrollReceipt.jump", { method: "CMP" })}
        </a>
        <div className="grid gap-3 border-y border-border py-4">
          <div>
            <p className="text-sm font-semibold">{t("protocols.cmpCheck.previewHeading")}</p>
            <p className="mt-1 text-caption text-muted-foreground">{t("protocols.cmpCheck.safePreview")}</p>
          </div>
          <ol className="grid gap-2 md:grid-cols-2">
            {previewChecks.map((check, index) => (
              <li key={check.id} className="grid min-w-0 grid-cols-[1.5rem_minmax(0,1fr)] gap-1 border-s-2 border-border ps-3">
                <span className="text-caption font-medium text-muted-foreground" aria-hidden="true">
                  {index + 1}
                </span>
                <div className="min-w-0">
                  <p className="text-sm font-medium">{t(check.titleKey)}</p>
                  <p className="mt-1 text-caption text-muted-foreground">{t(check.detailKey)}</p>
                </div>
              </li>
            ))}
          </ol>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Button ref={actionRef} type="button" disabled={running || typeof api.cmpQualification !== "function"} onClick={() => void runCheck()}>
            {running ? t("protocols.cmpCheck.running") : result ? t("protocols.cmpCheck.runAgain") : t("protocols.cmpCheck.run")}
          </Button>
          <p className="max-w-3xl text-caption text-muted-foreground">{t("protocols.cmpCheck.clientBoundary")}</p>
        </div>

        {error ? (
          <div ref={feedbackRef} role="region" aria-label={t("protocols.cmpCheck.failedTitle")} tabIndex={-1} className="scroll-mt-24">
            <ErrorState title={t("protocols.cmpCheck.failedTitle")}>{error}</ErrorState>
          </div>
        ) : null}

        {result ? (
          <div
            ref={feedbackRef}
            role="status"
            aria-live="polite"
            aria-label={result.ready ? t("protocols.cmpCheck.ready") : t("protocols.cmpCheck.blocked")}
            tabIndex={-1}
            className="grid scroll-mt-24 gap-4"
          >
            <StatusBadge
              value={result.ready ? "ready" : "blocked"}
              label={result.ready ? t("protocols.cmpCheck.ready") : t("protocols.cmpCheck.blocked")}
              tone={result.ready ? "success" : "warning"}
            />
            <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <RuntimeFact label={t("protocols.cmpCheck.endpoint")} value={result.endpoint} />
              <RuntimeFact label={t("protocols.cmpCheck.profile")} value={result.profile} />
              <RuntimeFact label={t("protocols.cmpCheck.binding")} value={bindingLabel(result.binding_mode, t)} />
              <RuntimeFact label={t("protocols.cmpCheck.anchors")} value={t("protocols.cmpCheck.anchorCount", { count: result.client_trust_anchor_count })} />
            </dl>

            <ul className="grid gap-2" aria-label={t("protocols.cmpCheck.resultsLabel")}>
              {[...result.checks]
                .sort((a, b) => Number(a.passed) - Number(b.passed))
                .map((check) => (
                  <li key={check.id} className="grid min-w-0 gap-2 border-s-2 border-border ps-3 sm:grid-cols-[minmax(0,1fr)_auto]">
                    <div className="min-w-0">
                      <p className="text-sm font-medium">{check.label}</p>
                      <p className="mt-1 text-caption text-muted-foreground">{check.detail}</p>
                      {!check.passed && check.recovery ? <p className="mt-1 text-sm text-status-warning">{check.recovery}</p> : null}
                    </div>
                    <StatusBadge
                      value={check.passed ? "passed" : "failed"}
                      label={check.passed ? t("protocols.cmpCheck.passed") : t("protocols.cmpCheck.failed")}
                      tone={check.passed ? "success" : "critical"}
                    />
                  </li>
                ))}
            </ul>

            <div className="rounded-control border border-status-success/30 bg-status-success/5 px-3 py-2 text-caption text-muted-foreground">
              {t("protocols.cmpCheck.effectProof")}
            </div>
          </div>
        ) : null}

        <div className="grid gap-3 border-t border-border pt-4">
          <div>
            <p className="text-sm font-semibold">{t("protocols.cmpCheck.receiptsHeading")}</p>
            <p className="mt-1 text-caption text-muted-foreground">{t("protocols.cmpCheck.receiptsDescription")}</p>
          </div>
          {cmpDiagnostics.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("protocols.cmpCheck.noReceipts")}</p>
          ) : (
            <ul className="grid gap-2" aria-label={t("protocols.cmpCheck.receiptsLabel")}>
              {cmpDiagnostics.map((receipt, index) => (
                <li key={receipt.id} {...receiptsMore.itemProps(index)} className="ui-panel grid gap-1 p-3 text-sm">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium">{receipt.summary}</span>
                    <span className="text-caption text-muted-foreground">{formatDateTime(receipt.observed_at)}</span>
                  </div>
                  {receipt.operation_ref ? <code className="break-all text-xs text-muted-foreground">{receipt.operation_ref}</code> : null}
                  <p className="text-caption text-muted-foreground">
                    {receipt.actionable && receipt.remediation ? receipt.remediation : t("protocols.cmpCheck.unknownRecovery")}
                  </p>
                </li>
              ))}
            </ul>
          )}
          <ShowMore state={receiptsMore} />
        </div>
      </CardContent>
    </Card>
  );
}

function RuntimeFact({ label, value }: { label: string; value: string }) {
  return (
    <div className="ui-panel p-3">
      <dt className="text-caption font-medium text-muted-foreground">{label}</dt>
      <dd className="mt-1 break-all text-sm font-medium">{value}</dd>
    </div>
  );
}

function bindingLabel(mode: CMPQualification["binding_mode"], t: ReturnType<typeof useTranslation>["t"]): string {
  return mode === "registration-authority" ? t("protocols.cmpCheck.bindingRA") : t("protocols.cmpCheck.bindingSubject");
}
